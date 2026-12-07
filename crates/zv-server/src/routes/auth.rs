use std::net::{IpAddr, SocketAddr};

use axum::{
    extract::{ConnectInfo, FromRequestParts, State},
    http::{request::Parts, StatusCode},
    Json,
};
use chrono::{DateTime, Duration, Utc};
use ipnet::Ipv6Net;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use uuid::Uuid;
use zv_core::crypto::{canonicalize_email, decode_salt_b64, CipherEnvelope, KdfParams};

use crate::auth::{
    compute_pseudo_salt, generate_refresh_token, hash_refresh_token, AuthUser, ServerVerifier,
};
use crate::error::ApiError;
use crate::extractors::ApiJson;
use crate::state::AppState;
use crate::storage::{validate_wrapped_key_envelope, DeviceRecord, RefreshOutcome, UserRecord};

/// 对两段任意长度秘密执行基于 SHA-256 摘要的长度无关常量时间比对
fn constant_time_secret_eq(expected: &[u8], provided: &[u8]) -> bool {
    let h_exp = Sha256::digest(expected);
    let h_pro = Sha256::digest(provided);
    bool::from(h_exp.as_slice().ct_eq(h_pro.as_slice()))
}

/// 将客户端 IP 转换为限流键标识：IPv6 非回环地址统一聚合至 `/64` 子网前缀，防止单子网海量地址池绕过限流
pub fn normalize_rate_limit_ip(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => {
            if v6.is_loopback() {
                v6.to_string()
            } else if let Some(v4) = v6.to_ipv4_mapped() {
                v4.to_string()
            } else {
                Ipv6Net::new(v6, 64)
                    .map(|net| net.trunc().to_string())
                    .unwrap_or_else(|_| v6.to_string())
            }
        }
    }
}

/// 安全提取客户端 IP 限流标识（仅当直连来源命中 ZV_TRUSTED_PROXIES 且通过可选 ZV_PROXY_SECRET 鉴权时解析 X-Forwarded-For）
pub struct ClientIp(pub String);

impl FromRequestParts<AppState> for ClientIp {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let peer_ip = parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map(|ConnectInfo(addr)| addr.ip());

        let Some(peer) = peer_ip else {
            return Ok(Self("127.0.0.1".to_string()));
        };

        let is_trusted_proxy = state
            .config
            .trusted_proxies
            .iter()
            .any(|net| net.contains(&peer));

        let proxy_secret_ok = match &state.config.proxy_secret {
            Some(secret) => parts
                .headers
                .get("x-zv-proxy-secret")
                .and_then(|v| v.as_bytes().into())
                .is_some_and(|provided: &[u8]| constant_time_secret_eq(secret, provided)),
            None => true,
        };

        if is_trusted_proxy && proxy_secret_ok {
            if let Some(xff) = parts
                .headers
                .get("x-forwarded-for")
                .and_then(|v| v.to_str().ok())
            {
                for raw in xff.split(',').rev() {
                    if let Ok(ip) = raw.trim().parse::<IpAddr>() {
                        if !state
                            .config
                            .trusted_proxies
                            .iter()
                            .any(|net| net.contains(&ip))
                        {
                            return Ok(Self(normalize_rate_limit_ip(ip)));
                        }
                    }
                }
            }
        }

        Ok(Self(normalize_rate_limit_ip(peer)))
    }
}

fn norm_email(raw: &str) -> Result<String, ApiError> {
    canonicalize_email(raw).map_err(|e| ApiError::bad_request("INVALID_EMAIL", e.to_string()))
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
    ApiJson(req): ApiJson<PreloginRequest>,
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
    pub registration_code: Option<String>,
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
    ApiJson(req): ApiJson<RegisterRequest>,
) -> Result<(StatusCode, Json<AuthSessionResponse>), ApiError> {
    if !state.config.allow_registration {
        return Err(ApiError::forbidden(
            "REGISTRATION_DISABLED",
            "当前服务端已关闭新用户注册",
        ));
    }

    let email = norm_email(&req.email)?;
    state.rate_limiter.check_auth("register", &ip, Some(&email))?;

    if let Some(expected) = &state.config.registration_code {
        let provided = req.registration_code.as_deref().unwrap_or_default();
        if provided.is_empty() || !constant_time_secret_eq(expected, provided.as_bytes()) {
            return Err(ApiError::forbidden(
                "INVALID_REGISTRATION_CODE",
                "注册邀请码缺失或无效",
            ));
        }
    }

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
    validate_wrapped_key_envelope(&req.master_wrapped_vault_key)?;
    validate_wrapped_key_envelope(&req.recovery_wrapped_vault_key)?;

    let auth_verifier_hash = state.verifier.hash_verifier(&req.auth_verifier).await?;
    let recovery_auth_verifier_hash = state
        .verifier
        .hash_verifier(&req.recovery_auth_verifier)
        .await?;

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

/// 登录认证并签发设备会话令牌与封装后 VaultKey（格式校验前置，杜绝 400 vs 401 账号枚举）
pub async fn login(
    State(state): State<AppState>,
    ClientIp(ip): ClientIp,
    ApiJson(req): ApiJson<LoginRequest>,
) -> Result<Json<LoginResponse>, ApiError> {
    let email = norm_email(&req.email)?;
    // 先于查库执行格式校验，消除 400 vs 401 枚举 Oracle
    let _ = ServerVerifier::decode_verifier_bytes(&req.auth_verifier)?;
    state.rate_limiter.check_auth("login", &ip, Some(&email))?;

    let Some(user) = state.storage.find_user_by_email(&email).await? else {
        state.verifier.verify_dummy(&req.auth_verifier).await?;
        return Err(ApiError::unauthorized(
            "INVALID_CREDENTIALS",
            "邮箱或认证凭证无效",
        ));
    };

    if !state
        .verifier
        .verify_verifier(&req.auth_verifier, &user.auth_verifier_hash)
        .await?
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

/// Refresh Token 轮换；若检测到旧 token 重放则立即撤销该设备会话并断开其活跃 WebSocket
pub async fn refresh(
    State(state): State<AppState>,
    ClientIp(ip): ClientIp,
    ApiJson(req): ApiJson<RefreshRequest>,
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
            state.ws_hub.disconnect_device(user_id, device_id);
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

/// 登出当前设备会话并立即关闭其活跃 WebSocket 连接
pub async fn logout(
    State(state): State<AppState>,
    auth: AuthUser,
) -> Result<Json<LogoutResponse>, ApiError> {
    let revoked = state
        .storage
        .revoke_device(auth.user_id, auth.device_id)
        .await?;
    state.ws_hub.disconnect_device(auth.user_id, auth.device_id);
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

/// 已登录状态下修改主密码：限流保护、验证旧凭证且新凭证不得等同恢复凭证，原子更新并踢断其他设备会话与 WS
pub async fn rotate_password(
    State(state): State<AppState>,
    ClientIp(ip): ClientIp,
    auth: AuthUser,
    ApiJson(req): ApiJson<RotatePasswordRequest>,
) -> Result<Json<RotatePasswordResponse>, ApiError> {
    state
        .rate_limiter
        .check_auth("rotate_password", &ip, Some(&auth.user_id.to_string()))?;

    let _ = ServerVerifier::decode_verifier_bytes(&req.old_auth_verifier)?;
    let _ = ServerVerifier::decode_verifier_bytes(&req.new_auth_verifier)?;
    req.new_kdf
        .validate(state.config.kdf_policy)
        .map_err(|e| ApiError::bad_request("INVALID_KDF_PARAMS", e.to_string()))?;
    decode_salt_b64(&req.new_kdf_salt)
        .map_err(|e| ApiError::bad_request("INVALID_KDF_SALT", e.to_string()))?;
    validate_wrapped_key_envelope(&req.new_master_wrapped_vault_key)?;

    let user = state
        .storage
        .find_user_by_id(auth.user_id)
        .await?
        .ok_or_else(|| ApiError::unauthorized("USER_NOT_FOUND", "用户不存在"))?;

    if !state
        .verifier
        .verify_verifier(&req.old_auth_verifier, &user.auth_verifier_hash)
        .await?
    {
        return Err(ApiError::unauthorized(
            "INVALID_CREDENTIALS",
            "原主密码认证凭证校验失败",
        ));
    }

    if state
        .verifier
        .verify_verifier(&req.new_auth_verifier, &user.recovery_auth_verifier_hash)
        .await?
    {
        return Err(ApiError::bad_request(
            "INVALID_VERIFIER",
            "新主密码认证凭证不能与恢复码认证凭证相同",
        ));
    }

    let new_auth_hash = state.verifier.hash_verifier(&req.new_auth_verifier).await?;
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

    state
        .ws_hub
        .disconnect_other_devices(auth.user_id, auth.device_id);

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

/// 恢复流程第一步：前置格式校验防枚举，验证恢复凭证并返回恢复封装的 VaultKey
pub async fn recover_challenge(
    State(state): State<AppState>,
    ClientIp(ip): ClientIp,
    ApiJson(req): ApiJson<RecoverChallengeRequest>,
) -> Result<Json<RecoverChallengeResponse>, ApiError> {
    let email = norm_email(&req.email)?;
    let _ = ServerVerifier::decode_verifier_bytes(&req.recovery_auth_verifier)?;
    state
        .rate_limiter
        .check_auth("recover_challenge", &ip, Some(&email))?;

    let Some(user) = state.storage.find_user_by_email(&email).await? else {
        state
            .verifier
            .verify_dummy(&req.recovery_auth_verifier)
            .await?;
        return Err(ApiError::unauthorized(
            "INVALID_RECOVERY_CREDENTIALS",
            "邮箱或恢复码凭证无效",
        ));
    };

    if !state
        .verifier
        .verify_verifier(
            &req.recovery_auth_verifier,
            &user.recovery_auth_verifier_hash,
        )
        .await?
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
    #[serde(default)]
    pub new_recovery_auth_verifier: Option<String>,
    #[serde(default)]
    pub new_recovery_wrapped_vault_key: Option<CipherEnvelope>,
}

#[derive(Serialize)]
pub struct RecoverCompleteResponse {
    pub recovered: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub recovery_rotated: bool,
}

/// 恢复流程第二步：前置所有格式校验防枚举，原子重置主密码（可选同步轮换恢复码）并撤销全部设备及活跃 WebSocket
pub async fn recover_complete(
    State(state): State<AppState>,
    ClientIp(ip): ClientIp,
    ApiJson(req): ApiJson<RecoverCompleteRequest>,
) -> Result<Json<RecoverCompleteResponse>, ApiError> {
    let email = norm_email(&req.email)?;
    let _ = ServerVerifier::decode_verifier_bytes(&req.recovery_auth_verifier)?;
    let _ = ServerVerifier::decode_verifier_bytes(&req.new_auth_verifier)?;
    if req.new_auth_verifier.trim() == req.recovery_auth_verifier.trim() {
        return Err(ApiError::bad_request(
            "INVALID_VERIFIER",
            "新主密码认证凭证不能与恢复码认证凭证相同",
        ));
    }

    let rotating_recovery = match (
        &req.new_recovery_auth_verifier,
        &req.new_recovery_wrapped_vault_key,
    ) {
        (Some(new_rec_ver), Some(new_rec_wrap)) => {
            let _ = ServerVerifier::decode_verifier_bytes(new_rec_ver)?;
            if new_rec_ver.trim() == req.new_auth_verifier.trim()
                || new_rec_ver.trim() == req.recovery_auth_verifier.trim()
            {
                return Err(ApiError::bad_request(
                    "INVALID_VERIFIER",
                    "新恢复码认证凭证不能与主密码凭证或旧恢复码凭证相同",
                ));
            }
            validate_wrapped_key_envelope(new_rec_wrap)?;
            Some((new_rec_ver.clone(), new_rec_wrap.clone()))
        }
        (None, None) => None,
        _ => {
            return Err(ApiError::bad_request(
                "INVALID_VERIFIER",
                "轮换恢复码时必须同时提供 new_recovery_auth_verifier 与 new_recovery_wrapped_vault_key",
            ));
        }
    };

    req.new_kdf
        .validate(state.config.kdf_policy)
        .map_err(|e| ApiError::bad_request("INVALID_KDF_PARAMS", e.to_string()))?;
    decode_salt_b64(&req.new_kdf_salt)
        .map_err(|e| ApiError::bad_request("INVALID_KDF_SALT", e.to_string()))?;
    validate_wrapped_key_envelope(&req.new_master_wrapped_vault_key)?;

    state
        .rate_limiter
        .check_auth("recover_complete", &ip, Some(&email))?;

    let Some(user) = state.storage.find_user_by_email(&email).await? else {
        state
            .verifier
            .verify_dummy(&req.recovery_auth_verifier)
            .await?;
        return Err(ApiError::unauthorized(
            "INVALID_RECOVERY_CREDENTIALS",
            "邮箱或恢复码凭证无效",
        ));
    };

    if !state
        .verifier
        .verify_verifier(
            &req.recovery_auth_verifier,
            &user.recovery_auth_verifier_hash,
        )
        .await?
    {
        return Err(ApiError::unauthorized(
            "INVALID_RECOVERY_CREDENTIALS",
            "邮箱或恢复码凭证无效",
        ));
    }

    let new_auth_hash = state.verifier.hash_verifier(&req.new_auth_verifier).await?;
    let new_recovery = if let Some((new_rec_ver, new_rec_wrap)) = rotating_recovery {
        let new_rec_hash = state.verifier.hash_verifier(&new_rec_ver).await?;
        Some((new_rec_hash, new_rec_wrap))
    } else {
        None
    };
    let recovery_rotated = new_recovery.is_some();

    state
        .storage
        .recover_password_atomic(
            user.id,
            req.new_kdf,
            req.new_kdf_salt,
            new_auth_hash,
            req.new_master_wrapped_vault_key,
            new_recovery,
            Utc::now(),
        )
        .await?;

    state.ws_hub.disconnect_user(user.id);

    Ok(Json(RecoverCompleteResponse {
        recovered: true,
        recovery_rotated,
    }))
}

#[derive(Deserialize)]
pub struct RotateRecoveryRequest {
    pub auth_verifier: String,
    pub new_recovery_auth_verifier: String,
    pub new_recovery_wrapped_vault_key: CipherEnvelope,
}

#[derive(Serialize)]
pub struct RotateRecoveryResponse {
    pub recovery_rotated: bool,
}

/// 已登录状态下轮换恢复码：验证当前主密码凭证并原子替换恢复凭证，使泄露的旧恢复码立即失效
pub async fn rotate_recovery(
    State(state): State<AppState>,
    ClientIp(ip): ClientIp,
    auth: AuthUser,
    ApiJson(req): ApiJson<RotateRecoveryRequest>,
) -> Result<Json<RotateRecoveryResponse>, ApiError> {
    state
        .rate_limiter
        .check_auth("rotate_recovery", &ip, Some(&auth.user_id.to_string()))?;

    let _ = ServerVerifier::decode_verifier_bytes(&req.auth_verifier)?;
    let _ = ServerVerifier::decode_verifier_bytes(&req.new_recovery_auth_verifier)?;
    if req.auth_verifier.trim() == req.new_recovery_auth_verifier.trim() {
        return Err(ApiError::bad_request(
            "INVALID_VERIFIER",
            "新恢复码认证凭证不能与主密码认证凭证相同",
        ));
    }
    validate_wrapped_key_envelope(&req.new_recovery_wrapped_vault_key)?;

    let user = state
        .storage
        .find_user_by_id(auth.user_id)
        .await?
        .ok_or_else(|| ApiError::unauthorized("USER_NOT_FOUND", "用户不存在"))?;

    if !state
        .verifier
        .verify_verifier(&req.auth_verifier, &user.auth_verifier_hash)
        .await?
    {
        return Err(ApiError::unauthorized(
            "INVALID_CREDENTIALS",
            "主密码认证凭证校验失败",
        ));
    }

    if state
        .verifier
        .verify_verifier(
            &req.new_recovery_auth_verifier,
            &user.recovery_auth_verifier_hash,
        )
        .await?
    {
        return Err(ApiError::bad_request(
            "INVALID_VERIFIER",
            "新恢复码认证凭证不能与当前恢复码相同",
        ));
    }

    let new_rec_hash = state
        .verifier
        .hash_verifier(&req.new_recovery_auth_verifier)
        .await?;
    state
        .storage
        .rotate_recovery_atomic(
            auth.user_id,
            new_rec_hash,
            req.new_recovery_wrapped_vault_key,
            Utc::now(),
        )
        .await?;

    Ok(Json(RotateRecoveryResponse {
        recovery_rotated: true,
    }))
}
