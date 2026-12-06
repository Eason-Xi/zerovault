use axum::{
    extract::{ConnectInfo, FromRequestParts, State},
    http::{request::Parts, StatusCode},
    Json,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use uuid::Uuid;
use zv_core::crypto::{
    canonicalize_email, decode_salt_b64, CipherEnvelope, KdfParams, AEAD_ALGORITHM,
    ENVELOPE_VERSION, NONCE_LEN,
};

use crate::auth::{
    compute_pseudo_salt, generate_refresh_token, hash_refresh_token, AuthUser,
};
use crate::error::ApiError;
use crate::state::AppState;
use crate::storage::{DeviceRecord, RefreshOutcome, UserRecord};

/// 安全提取客户端 IP 地址（优先真实 SocketAddr，兼容测试无 ConnectInfo 场景）
pub struct ClientIp(pub String);

impl<S: Send + Sync> FromRequestParts<S> for ClientIp {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        if let Some(ConnectInfo(addr)) = parts.extensions.get::<ConnectInfo<SocketAddr>>() {
            return Ok(Self(addr.ip().to_string()));
        }
        Ok(Self("127.0.0.1".to_string()))
    }
}

fn norm_email(raw: &str) -> Result<String, ApiError> {
    canonicalize_email(raw).map_err(|e| ApiError::bad_request("INVALID_EMAIL", e.to_string()))
}

fn validate_envelope(env: &CipherEnvelope) -> Result<(), ApiError> {
    if env.v != ENVELOPE_VERSION || env.alg != AEAD_ALGORITHM {
        return Err(ApiError::bad_request(
            "INVALID_ENVELOPE",
            "信封版本或算法不受支持",
        ));
    }
    let nonce = URL_SAFE_NO_PAD
        .decode(env.nonce.trim())
        .map_err(|_| ApiError::bad_request("INVALID_ENVELOPE", "信封 nonce 编码无效"))?;
    if nonce.len() != NONCE_LEN {
        return Err(ApiError::bad_request(
            "INVALID_ENVELOPE",
            "信封 nonce 必须为 24 字节",
        ));
    }
    let ct = URL_SAFE_NO_PAD
        .decode(env.ct.trim())
        .map_err(|_| ApiError::bad_request("INVALID_ENVELOPE", "信封 ct 编码无效"))?;
    if ct.len() < 16 {
        return Err(ApiError::bad_request(
            "INVALID_ENVELOPE",
            "信封 ct 长度不足认证标签长度",
        ));
    }
    Ok(())
}

fn sanitize_device_meta(device_name: Option<String>, platform: Option<String>) -> (String, String) {
    let name = device_name
        .map(|s| s.trim().chars().take(64).collect::<String>())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "Unknown Device".to_string());
    let plat = platform
        .map(|s| s.trim().chars().take(32).collect::<String>())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".to_string());
    (name, plat)
}

#[derive(Deserialize)]
pub struct PreloginRequest {
    pub email: String,
}

#[derive(Serialize)]
pub struct PreloginResponse {
    pub kdf: KdfParams,
    pub kdf_salt: String,
}

/// 预登录参数查询：未知邮箱返回基于服务端密钥的确定性伪 Salt，杜绝账号枚举
pub async fn prelogin(
    State(state): State<AppState>,
    ClientIp(ip): ClientIp,
    Json(req): Json<PreloginRequest>,
) -> Result<Json<PreloginResponse>, ApiError> {
    let email = norm_email(&req.email)?;
    state.rate_limiter.check_auth("prelogin", &ip, Some(&email))?;

    if let Some(user) = state.storage.find_user_by_email(&email).await? {
        return Ok(Json(PreloginResponse {
            kdf: user.kdf,
            kdf_salt: user.kdf_salt,
        }));
    }

    let pseudo = compute_pseudo_salt(&state.prelogin_pepper, &email);
    Ok(Json(PreloginResponse {
        kdf: KdfParams::default_production(),
        kdf_salt: pseudo,
    }))
}

#[derive(Deserialize)]
pub struct RegisterRequest {
    pub user_id: Uuid,
    pub email: String,
    pub kdf: KdfParams,
    pub kdf_salt: String,
    pub auth_verifier: String,
    pub recovery_auth_verifier: String,
    pub master_wrapped_vault_key: CipherEnvelope,
    pub recovery_wrapped_vault_key: CipherEnvelope,
    #[serde(default)]
    pub device_name: Option<String>,
    #[serde(default)]
    pub platform: Option<String>,
}

#[derive(Serialize)]
pub struct AuthSessionResponse {
    pub user_id: Uuid,
    pub device_id: Uuid,
    pub access_token: String,
    pub expires_in: i64,
    pub refresh_token: String,
    pub refresh_expires_at: DateTime<Utc>,
}

/// 注册新账号（零知识凭证，服务端二次加盐哈希存储）
pub async fn register(
    State(state): State<AppState>,
    ClientIp(ip): ClientIp,
    Json(req): Json<RegisterRequest>,
) -> Result<(StatusCode, Json<AuthSessionResponse>), ApiError> {
    if !state.config.allow_registration {
        return Err(ApiError::forbidden(
            "REGISTRATION_DISABLED",
            "当前服务端已关闭新用户注册",
        ));
    }

    let email = norm_email(&req.email)?;
    state.rate_limiter.check_auth("register", &ip, Some(&email))?;

    req.kdf
        .validate(state.config.kdf_policy)
        .map_err(|e| ApiError::bad_request("INVALID_KDF_PARAMS", e.to_string()))?;
    decode_salt_b64(&req.kdf_salt)
        .map_err(|e| ApiError::bad_request("INVALID_KDF_SALT", e.to_string()))?;
    if req.auth_verifier.trim() == req.recovery_auth_verifier.trim() {
        return Err(ApiError::bad_request(
            "INVALID_VERIFIER",
            "主密码认证凭证与恢复码认证凭证不能相同",
        ));
    }
    validate_envelope(&req.master_wrapped_vault_key)?;
    validate_envelope(&req.recovery_wrapped_vault_key)?;

    let auth_verifier_hash = state.verifier.hash_verifier(&req.auth_verifier)?;
    let recovery_auth_verifier_hash = state
        .verifier
        .hash_verifier(&req.recovery_auth_verifier)?;

    let now = Utc::now();
    let device_id = Uuid::new_v4();
    let (device_name, platform) = sanitize_device_meta(req.device_name, req.platform);
    let (refresh_token, refresh_token_hash) = generate_refresh_token()?;
    let refresh_expires_at = now + Duration::days(state.config.refresh_token_ttl_days);

    let user = UserRecord {
        id: req.user_id,
        email,
        kdf: req.kdf,
        kdf_salt: req.kdf_salt,
        auth_verifier_hash,
        recovery_auth_verifier_hash,
        master_wrapped_vault_key: req.master_wrapped_vault_key,
        recovery_wrapped_vault_key: req.recovery_wrapped_vault_key,
        current_revision: 0,
        created_at: now,
        updated_at: now,
    };

    let device = DeviceRecord {
        id: device_id,
        user_id: req.user_id,
        device_name,
        platform,
        refresh_token_hash,
        refresh_expires_at,
        revoked: false,
        created_at: now,
        last_seen_at: now,
    };

    state.storage.create_user_with_device(user, device).await?;
    let (access_token, expires_in) =
        state
            .jwt
            .issue(req.user_id, device_id, state.config.access_token_ttl_secs)?;

    Ok((
        StatusCode::CREATED,
        Json(AuthSessionResponse {
            user_id: req.user_id,
            device_id,
            access_token,
            expires_in,
            refresh_token,
            refresh_expires_at,
        }),
    ))
}

#[derive(Deserialize)]
pub struct LoginRequest {
    pub email: String,
    pub auth_verifier: String,
    #[serde(default)]
    pub device_name: Option<String>,
    #[serde(default)]
    pub platform: Option<String>,
}

#[derive(Serialize)]
pub struct LoginResponse {
    pub user_id: Uuid,
    pub device_id: Uuid,
    pub access_token: String,
    pub expires_in: i64,
    pub refresh_token: String,
    pub refresh_expires_at: DateTime<Utc>,
    pub kdf: KdfParams,
    pub kdf_salt: String,
    pub master_wrapped_vault_key: CipherEnvelope,
}

/// 登录认证并签发设备会话令牌与封装后 VaultKey
pub async fn login(
    State(state): State<AppState>,
    ClientIp(ip): ClientIp,
    Json(req): Json<LoginRequest>,
) -> Result<Json<LoginResponse>, ApiError> {
    let email = norm_email(&req.email)?;
    state.rate_limiter.check_auth("login", &ip, Some(&email))?;

    let Some(user) = state.storage.find_user_by_email(&email).await? else {
        state.verifier.verify_dummy(&req.auth_verifier);
        return Err(ApiError::unauthorized(
            "INVALID_CREDENTIALS",
            "邮箱或认证凭证无效",
        ));
    };

    if !state
        .verifier
        .verify_verifier(&req.auth_verifier, &user.auth_verifier_hash)?
    {
        return Err(ApiError::unauthorized(
            "INVALID_CREDENTIALS",
            "邮箱或认证凭证无效",
        ));
    }

    let now = Utc::now();
    let device_id = Uuid::new_v4();
    let (device_name, platform) = sanitize_device_meta(req.device_name, req.platform);
    let (refresh_token, refresh_token_hash) = generate_refresh_token()?;
    let refresh_expires_at = now + Duration::days(state.config.refresh_token_ttl_days);

    let device = DeviceRecord {
        id: device_id,
        user_id: user.id,
        device_name,
        platform,
        refresh_token_hash,
        refresh_expires_at,
        revoked: false,
        created_at: now,
        last_seen_at: now,
    };

    state.storage.create_device(device).await?;
    let (access_token, expires_in) =
        state
            .jwt
            .issue(user.id, device_id, state.config.access_token_ttl_secs)?;

    Ok(Json(LoginResponse {
        user_id: user.id,
        device_id,
        access_token,
        expires_in,
        refresh_token,
        refresh_expires_at,
        kdf: user.kdf,
        kdf_salt: user.kdf_salt,
        master_wrapped_vault_key: user.master_wrapped_vault_key,
    }))
}

#[derive(Deserialize)]
pub struct RefreshRequest {
    pub refresh_token: String,
}

/// Refresh Token 轮换；若检测到旧 token 重放则立即撤销该设备会话
pub async fn refresh(
    State(state): State<AppState>,
    ClientIp(ip): ClientIp,
    Json(req): Json<RefreshRequest>,
) -> Result<Json<AuthSessionResponse>, ApiError> {
    state.rate_limiter.check_auth("refresh", &ip, None)?;

    if req.refresh_token.trim().is_empty() {
        return Err(ApiError::unauthorized("INVALID_REFRESH_TOKEN", "刷新令牌不能为空"));
    }

    let old_hash = hash_refresh_token(&req.refresh_token);
    let (new_raw, new_hash) = generate_refresh_token()?;
    let now = Utc::now();
    let new_expires_at = now + Duration::days(state.config.refresh_token_ttl_days);

    match state
        .storage
        .rotate_refresh_token(&old_hash, &new_hash, new_expires_at, now)
        .await?
    {
        RefreshOutcome::Rotated {
            user_id,
            device_id,
            new_refresh_expires_at,
        } => {
            let (access_token, expires_in) =
                state
                    .jwt
                    .issue(user_id, device_id, state.config.access_token_ttl_secs)?;
            Ok(Json(AuthSessionResponse {
                user_id,
                device_id,
                access_token,
                expires_in,
                refresh_token: new_raw,
                refresh_expires_at: new_refresh_expires_at,
            }))
        }
        RefreshOutcome::Reused { user_id, device_id } => {
            tracing::warn!(%user_id, %device_id, "refresh_token_reuse_detected");
            Err(ApiError::unauthorized(
                "REFRESH_TOKEN_REUSED",
                "检测到刷新令牌重放，当前设备会话已被立即撤销",
            ))
        }
        RefreshOutcome::Invalid => Err(ApiError::unauthorized(
            "INVALID_REFRESH_TOKEN",
            "刷新令牌无效、已过期或设备已注销",
        )),
    }
}

#[derive(Serialize)]
pub struct LogoutResponse {
    pub revoked: bool,
}

/// 登出当前设备会话
pub async fn logout(
    State(state): State<AppState>,
    auth: AuthUser,
) -> Result<Json<LogoutResponse>, ApiError> {
    let revoked = state
        .storage
        .revoke_device(auth.user_id, auth.device_id)
        .await?;
    Ok(Json(LogoutResponse { revoked }))
}

#[derive(Deserialize)]
pub struct RotatePasswordRequest {
    pub old_auth_verifier: String,
    pub new_kdf: KdfParams,
    pub new_kdf_salt: String,
    pub new_auth_verifier: String,
    pub new_master_wrapped_vault_key: CipherEnvelope,
}

#[derive(Serialize)]
pub struct RotatePasswordResponse {
    pub rotated: bool,
}

/// 已登录状态下修改主密码：验证旧凭证并原子更新封装密钥，撤销其他设备会话
pub async fn rotate_password(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(req): Json<RotatePasswordRequest>,
) -> Result<Json<RotatePasswordResponse>, ApiError> {
    let user = state
        .storage
        .find_user_by_id(auth.user_id)
        .await?
        .ok_or_else(|| ApiError::unauthorized("USER_NOT_FOUND", "用户不存在"))?;

    if !state
        .verifier
        .verify_verifier(&req.old_auth_verifier, &user.auth_verifier_hash)?
    {
        return Err(ApiError::unauthorized(
            "INVALID_CREDENTIALS",
            "原主密码认证凭证校验失败",
        ));
    }

    req.new_kdf
        .validate(state.config.kdf_policy)
        .map_err(|e| ApiError::bad_request("INVALID_KDF_PARAMS", e.to_string()))?;
    decode_salt_b64(&req.new_kdf_salt)
        .map_err(|e| ApiError::bad_request("INVALID_KDF_SALT", e.to_string()))?;
    validate_envelope(&req.new_master_wrapped_vault_key)?;

    let new_auth_hash = state.verifier.hash_verifier(&req.new_auth_verifier)?;
    state
        .storage
        .rotate_password_atomic(
            auth.user_id,
            auth.device_id,
            req.new_kdf,
            req.new_kdf_salt,
            new_auth_hash,
            req.new_master_wrapped_vault_key,
            Utc::now(),
        )
        .await?;

    Ok(Json(RotatePasswordResponse { rotated: true }))
}

#[derive(Deserialize)]
pub struct RecoverChallengeRequest {
    pub email: String,
    pub recovery_auth_verifier: String,
}

#[derive(Serialize)]
pub struct RecoverChallengeResponse {
    pub user_id: Uuid,
    pub recovery_wrapped_vault_key: CipherEnvelope,
}

/// 恢复流程第一步：验证恢复认证凭证并返回恢复封装的 VaultKey
pub async fn recover_challenge(
    State(state): State<AppState>,
    ClientIp(ip): ClientIp,
    Json(req): Json<RecoverChallengeRequest>,
) -> Result<Json<RecoverChallengeResponse>, ApiError> {
    let email = norm_email(&req.email)?;
    state
        .rate_limiter
        .check_auth("recover_challenge", &ip, Some(&email))?;

    let Some(user) = state.storage.find_user_by_email(&email).await? else {
        state.verifier.verify_dummy(&req.recovery_auth_verifier);
        return Err(ApiError::unauthorized(
            "INVALID_RECOVERY_CREDENTIALS",
            "邮箱或恢复码凭证无效",
        ));
    };

    if !state
        .verifier
        .verify_verifier(&req.recovery_auth_verifier, &user.recovery_auth_verifier_hash)?
    {
        return Err(ApiError::unauthorized(
            "INVALID_RECOVERY_CREDENTIALS",
            "邮箱或恢复码凭证无效",
        ));
    }

    Ok(Json(RecoverChallengeResponse {
        user_id: user.id,
        recovery_wrapped_vault_key: user.recovery_wrapped_vault_key,
    }))
}

#[derive(Deserialize)]
pub struct RecoverCompleteRequest {
    pub email: String,
    pub recovery_auth_verifier: String,
    pub new_kdf: KdfParams,
    pub new_kdf_salt: String,
    pub new_auth_verifier: String,
    pub new_master_wrapped_vault_key: CipherEnvelope,
}

#[derive(Serialize)]
pub struct RecoverCompleteResponse {
    pub recovered: bool,
}

/// 恢复流程第二步：提交新主密码认证材料，原子重置主密码并撤销所有旧会话
pub async fn recover_complete(
    State(state): State<AppState>,
    ClientIp(ip): ClientIp,
    Json(req): Json<RecoverCompleteRequest>,
) -> Result<Json<RecoverCompleteResponse>, ApiError> {
    let email = norm_email(&req.email)?;
    state
        .rate_limiter
        .check_auth("recover_complete", &ip, Some(&email))?;

    let Some(user) = state.storage.find_user_by_email(&email).await? else {
        state.verifier.verify_dummy(&req.recovery_auth_verifier);
        return Err(ApiError::unauthorized(
            "INVALID_RECOVERY_CREDENTIALS",
            "邮箱或恢复码凭证无效",
        ));
    };

    if !state
        .verifier
        .verify_verifier(&req.recovery_auth_verifier, &user.recovery_auth_verifier_hash)?
    {
        return Err(ApiError::unauthorized(
            "INVALID_RECOVERY_CREDENTIALS",
            "邮箱或恢复码凭证无效",
        ));
    }

    req.new_kdf
        .validate(state.config.kdf_policy)
        .map_err(|e| ApiError::bad_request("INVALID_KDF_PARAMS", e.to_string()))?;
    decode_salt_b64(&req.new_kdf_salt)
        .map_err(|e| ApiError::bad_request("INVALID_KDF_SALT", e.to_string()))?;
    validate_envelope(&req.new_master_wrapped_vault_key)?;

    let new_auth_hash = state.verifier.hash_verifier(&req.new_auth_verifier)?;
    state
        .storage
        .recover_password_atomic(
            user.id,
            req.new_kdf,
            req.new_kdf_salt,
            new_auth_hash,
            req.new_master_wrapped_vault_key,
            Utc::now(),
        )
        .await?;

    Ok(Json(RecoverCompleteResponse { recovered: true }))
}
