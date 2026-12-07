use std::fmt;
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use tauri::State;
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};
use zv_core::audit::{audit_vault as core_audit_vault, AuditReport};
use zv_core::crypto::{
    decrypt_vault_record, derive_login_material, derive_recovery_material, encrypt_vault_record,
    prepare_registration, recover_and_reset_password, recover_and_rotate_recovery_key,
    rotate_master_password, rotate_recovery_key, unwrap_vault_key_with_master,
    unwrap_vault_key_with_recovery, CipherEnvelope, KdfParams, KdfPolicy, MasterWrapKey,
    PasswordRotationPayload, RecoveryResetPayload, RecoveryRotationPayload, RecoveryWrapKey,
    RegistrationBundle, VaultKey,
};
use zv_core::generator::{
    generate_passphrase as core_gen_passphrase, generate_password as core_gen_password,
    PassphraseOptions, PassphraseResult, PasswordOptions,
};
use zv_core::models::{RecordScope, UriMatchMode, VaultItem};
use zv_core::totp::{
    generate_totp, generate_totp_at, parse_otpauth_uri, parse_totp_input, to_otpauth_uri, TotpCode,
    TotpConfig,
};
use zv_core::transfer::{
    export_bitwarden_json as core_export_bw, export_zvbak as core_export_zvbak,
    import_bitwarden_json as core_import_bw, import_csv as core_import_csv,
    import_zvbak as core_import_zvbak, VaultExportData,
};
use zv_core::uri::{find_matching_logins, match_uri as core_match_uri};

use crate::error::{DesktopError, DesktopResult};
use crate::AppState;

/// Rust 侧可选驻留的已解封 VaultKey 守卫（锁屏、登出或退出时立即清零）
#[derive(Default)]
pub struct SessionKeyGuard {
    inner: Mutex<SessionSecrets>,
}

#[derive(Default)]
struct SessionSecrets {
    key: Option<VaultKey>,
    handle: Option<(String, Uuid)>,
    epoch: u64,
}

impl SessionKeyGuard {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn clear(&self) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.key = None;
            guard.handle = None;
            guard.epoch += 1;
        }
    }

    #[cfg(target_os = "macos")]
    pub fn epoch(&self) -> u64 {
        self.inner.lock().unwrap().epoch
    }

    #[cfg(target_os = "macos")]
    pub fn while_current<T>(
        &self,
        epoch: u64,
        action: impl FnOnce() -> DesktopResult<T>,
    ) -> DesktopResult<T> {
        let guard = self.inner.lock().unwrap();
        if guard.epoch != epoch {
            return Err(DesktopError::new(
                "LOCAL_UNLOCK_STALE",
                "会话已变化，请重新操作",
            ));
        }
        action()
    }

    #[cfg(target_os = "macos")]
    pub fn accept_local_key(&self, epoch: u64, user: Uuid, key: VaultKey) -> DesktopResult<String> {
        let mut guard = self.inner.lock().unwrap();
        if guard.epoch != epoch {
            return Err(DesktopError::new(
                "LOCAL_UNLOCK_STALE",
                "会话已变化，请重新解锁",
            ));
        }
        let handle = format!("native:{}", Uuid::new_v4());
        guard.handle = Some((handle.clone(), user));
        guard.key = Some(key);
        guard.epoch += 1;
        Ok(handle)
    }

    fn resolve(&self, value: &str, user: Uuid) -> DesktopResult<VaultKey> {
        if !value.starts_with("native:") {
            return Ok(VaultKey::from_base64url(value)?);
        }
        let guard = self.inner.lock().unwrap();
        match (&guard.handle, &guard.key) {
            (Some((handle, owner)), Some(key)) if handle == value && *owner == user => {
                Ok(key.clone())
            }
            _ => Err(DesktopError::new(
                "LOCAL_UNLOCK_STALE",
                "原生解锁会话已失效",
            )),
        }
    }

    pub fn is_unlocked(&self) -> bool {
        self.inner.lock().map(|g| g.key.is_some()).unwrap_or(false)
    }
}

impl fmt::Debug for SessionKeyGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SessionKeyGuard([REDACTED])")
    }
}

async fn run_blocking<F, T>(f: F) -> DesktopResult<T>
where
    F: FnOnce() -> DesktopResult<T> + Send + 'static,
    T: Send + 'static,
{
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| DesktopError::internal(format!("密码学后台线程异常中断: {e}")))?
}

// ==================== 请求与响应 DTO ====================

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct PrepareRegisterRequest {
    pub email: String,
    pub master_password: String,
    #[serde(default)]
    #[zeroize(skip)]
    pub kdf: Option<KdfParams>,
}

impl fmt::Debug for PrepareRegisterRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PrepareRegisterRequest")
            .field("email", &self.email)
            .field("master_password", &"[REDACTED]")
            .finish()
    }
}

#[derive(Serialize, Zeroize, ZeroizeOnDrop)]
pub struct PrepareRegisterResponse {
    #[zeroize(skip)]
    pub bundle: RegistrationBundle,
    pub vault_key_b64: String,
    pub recovery_key_formatted: String,
}

impl fmt::Debug for PrepareRegisterResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PrepareRegisterResponse([REDACTED])")
    }
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct DeriveLoginKeysRequest {
    pub master_password: String,
    pub kdf_salt: String,
    #[zeroize(skip)]
    pub kdf: KdfParams,
}

impl fmt::Debug for DeriveLoginKeysRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeriveLoginKeysRequest")
            .field("master_password", &"[REDACTED]")
            .finish()
    }
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct DeriveLoginKeysResponse {
    pub auth_verifier: String,
    pub master_wrap_key_b64: String,
}

impl fmt::Debug for DeriveLoginKeysResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DeriveLoginKeysResponse([REDACTED])")
    }
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct UnwrapVaultKeyRequest {
    #[zeroize(skip)]
    pub user_id: Uuid,
    pub wrap_key_b64: String,
    #[zeroize(skip)]
    pub envelope: CipherEnvelope,
    #[serde(default)]
    #[zeroize(skip)]
    pub is_recovery: bool,
}

impl fmt::Debug for UnwrapVaultKeyRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnwrapVaultKeyRequest")
            .field("user_id", &self.user_id)
            .field("wrap_key_b64", &"[REDACTED]")
            .field("is_recovery", &self.is_recovery)
            .finish()
    }
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct UnwrapVaultKeyResponse {
    pub vault_key_b64: String,
}

impl fmt::Debug for UnwrapVaultKeyResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "UnwrapVaultKeyResponse([REDACTED])")
    }
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct PrepareRotatePasswordRequest {
    #[zeroize(skip)]
    pub user_id: Uuid,
    pub vault_key_b64: String,
    pub old_auth_verifier: String,
    pub new_master_password: String,
    #[serde(default)]
    #[zeroize(skip)]
    pub new_kdf: Option<KdfParams>,
}

impl fmt::Debug for PrepareRotatePasswordRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PrepareRotatePasswordRequest")
            .field("user_id", &self.user_id)
            .field("secrets", &"[REDACTED]")
            .finish()
    }
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct DeriveRecoveryKeysRequest {
    pub recovery_key: String,
}

impl fmt::Debug for DeriveRecoveryKeysRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DeriveRecoveryKeysRequest([REDACTED])")
    }
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct DeriveRecoveryKeysResponse {
    pub recovery_auth_verifier: String,
    pub recovery_wrap_key_b64: String,
}

impl fmt::Debug for DeriveRecoveryKeysResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DeriveRecoveryKeysResponse([REDACTED])")
    }
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct PrepareRecoveryCompleteRequest {
    #[zeroize(skip)]
    pub user_id: Uuid,
    pub recovery_key: String,
    #[zeroize(skip)]
    pub recovery_wrapped_vault_key: CipherEnvelope,
    pub new_master_password: String,
    #[serde(default)]
    #[zeroize(skip)]
    pub new_kdf: Option<KdfParams>,
    #[serde(default)]
    #[zeroize(skip)]
    pub rotate_recovery_key: bool,
}

impl fmt::Debug for PrepareRecoveryCompleteRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PrepareRecoveryCompleteRequest")
            .field("user_id", &self.user_id)
            .field("secrets", &"[REDACTED]")
            .finish()
    }
}

#[derive(Serialize, Zeroize, ZeroizeOnDrop)]
pub struct PrepareRecoveryCompleteResponse {
    #[zeroize(skip)]
    pub payload: RecoveryResetPayload,
    pub vault_key_b64: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub new_recovery_key_formatted: Option<String>,
}

impl fmt::Debug for PrepareRecoveryCompleteResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PrepareRecoveryCompleteResponse([REDACTED])")
    }
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct PrepareRotateRecoveryRequest {
    #[zeroize(skip)]
    pub user_id: Uuid,
    pub vault_key_b64: String,
    pub auth_verifier: String,
}

impl fmt::Debug for PrepareRotateRecoveryRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PrepareRotateRecoveryRequest")
            .field("user_id", &self.user_id)
            .field("secrets", &"[REDACTED]")
            .finish()
    }
}

#[derive(Serialize, Zeroize, ZeroizeOnDrop)]
pub struct PrepareRotateRecoveryResponse {
    #[zeroize(skip)]
    pub payload: RecoveryRotationPayload,
    pub recovery_key_formatted: String,
}

impl fmt::Debug for PrepareRotateRecoveryResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PrepareRotateRecoveryResponse([REDACTED])")
    }
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct EncryptRecordRequest {
    pub vault_key_b64: String,
    #[zeroize(skip)]
    pub user_id: Uuid,
    #[zeroize(skip)]
    pub record_id: Uuid,
    #[zeroize(skip)]
    pub record_scope: RecordScope,
    #[zeroize(skip)]
    pub data: serde_json::Value,
}

impl fmt::Debug for EncryptRecordRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EncryptRecordRequest")
            .field("user_id", &self.user_id)
            .field("record_id", &self.record_id)
            .field("record_scope", &self.record_scope)
            .field("vault_key_b64", &"[REDACTED]")
            .finish()
    }
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct DecryptRecordRequest {
    pub vault_key_b64: String,
    #[zeroize(skip)]
    pub user_id: Uuid,
    #[zeroize(skip)]
    pub record_id: Uuid,
    #[zeroize(skip)]
    pub record_scope: RecordScope,
    #[zeroize(skip)]
    pub envelope: CipherEnvelope,
}

impl fmt::Debug for DecryptRecordRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DecryptRecordRequest")
            .field("user_id", &self.user_id)
            .field("record_id", &self.record_id)
            .field("record_scope", &self.record_scope)
            .field("vault_key_b64", &"[REDACTED]")
            .finish()
    }
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct TotpGenerateRequest {
    pub input: String,
    #[serde(default)]
    #[zeroize(skip)]
    pub unix_secs: Option<u64>,
}

impl fmt::Debug for TotpGenerateRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TotpGenerateRequest([REDACTED])")
    }
}

#[derive(Deserialize)]
pub struct AuditVaultRequest {
    pub items: Vec<VaultItem>,
    pub current_year: i32,
    pub current_month: u32,
}

#[derive(Deserialize)]
pub struct MatchUriRequest {
    pub stored_uri: String,
    pub target_url: String,
    #[serde(default)]
    pub match_mode: UriMatchMode,
}

#[derive(Deserialize)]
pub struct FindMatchingItemsRequest {
    pub items: Vec<VaultItem>,
    pub target_url: String,
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct ExportZvbakRequest {
    #[zeroize(skip)]
    pub data: VaultExportData,
    pub backup_password: String,
    #[serde(default)]
    #[zeroize(skip)]
    pub kdf: Option<KdfParams>,
}

impl fmt::Debug for ExportZvbakRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ExportZvbakRequest([REDACTED])")
    }
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct ImportZvbakRequest {
    pub zvbak_json: String,
    pub backup_password: String,
}

impl fmt::Debug for ImportZvbakRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ImportZvbakRequest([REDACTED])")
    }
}

// ==================== 纯业务逻辑（支持直接单测验证） ====================

pub fn prepare_register_impl(req: PrepareRegisterRequest) -> DesktopResult<PrepareRegisterResponse> {
    let kdf = req.kdf.clone().unwrap_or_default();
    let out = prepare_registration(&req.email, &req.master_password, kdf, KdfPolicy::Production)?;
    Ok(PrepareRegisterResponse {
        bundle: out.bundle,
        vault_key_b64: out.vault_key.to_base64url(),
        recovery_key_formatted: out.recovery_key_formatted,
    })
}

pub fn derive_login_keys_impl(req: DeriveLoginKeysRequest) -> DesktopResult<DeriveLoginKeysResponse> {
    let mat = derive_login_material(
        &req.master_password,
        &req.kdf_salt,
        &req.kdf,
        KdfPolicy::Production,
    )?;
    Ok(DeriveLoginKeysResponse {
        auth_verifier: mat.auth_verifier,
        master_wrap_key_b64: mat.master_wrap_key.to_base64url(),
    })
}

pub fn unwrap_vault_key_core(req: &UnwrapVaultKeyRequest) -> DesktopResult<VaultKey> {
    let vk = if req.is_recovery {
        let rk = RecoveryWrapKey::from_base64url(&req.wrap_key_b64)?;
        unwrap_vault_key_with_recovery(req.user_id, &rk, &req.envelope)?
    } else {
        let mk = MasterWrapKey::from_base64url(&req.wrap_key_b64)?;
        unwrap_vault_key_with_master(req.user_id, &mk, &req.envelope)?
    };
    Ok(vk)
}

fn prepare_rotate_password_impl(
    guard: &SessionKeyGuard,
    req: PrepareRotatePasswordRequest,
) -> DesktopResult<PasswordRotationPayload> {
    let vault_key = guard.resolve(&req.vault_key_b64, req.user_id)?;
    let new_kdf = req.new_kdf.clone().unwrap_or_default();
    let payload = rotate_master_password(
        req.user_id,
        &vault_key,
        req.old_auth_verifier.clone(),
        &req.new_master_password,
        new_kdf,
        KdfPolicy::Production,
    )?;
    Ok(payload)
}

pub fn derive_recovery_keys_impl(
    req: DeriveRecoveryKeysRequest,
) -> DesktopResult<DeriveRecoveryKeysResponse> {
    let (auth, wrap) = derive_recovery_material(&req.recovery_key)?;
    Ok(DeriveRecoveryKeysResponse {
        recovery_auth_verifier: auth.to_base64url(),
        recovery_wrap_key_b64: wrap.to_base64url(),
    })
}

pub fn prepare_recovery_complete_impl(
    req: PrepareRecoveryCompleteRequest,
) -> DesktopResult<PrepareRecoveryCompleteResponse> {
    let new_kdf = req.new_kdf.clone().unwrap_or_default();
    let (payload, vault_key, new_recovery_key_formatted) = if req.rotate_recovery_key {
        let (p, vk, rk) = recover_and_rotate_recovery_key(
            req.user_id,
            &req.recovery_key,
            &req.recovery_wrapped_vault_key,
            &req.new_master_password,
            new_kdf,
            KdfPolicy::Production,
        )?;
        (p, vk, Some(rk))
    } else {
        let (p, vk) = recover_and_reset_password(
            req.user_id,
            &req.recovery_key,
            &req.recovery_wrapped_vault_key,
            &req.new_master_password,
            new_kdf,
            KdfPolicy::Production,
        )?;
        (p, vk, None)
    };
    Ok(PrepareRecoveryCompleteResponse {
        payload,
        vault_key_b64: vault_key.to_base64url(),
        new_recovery_key_formatted,
    })
}

fn prepare_rotate_recovery_impl(
    guard: &SessionKeyGuard,
    req: PrepareRotateRecoveryRequest,
) -> DesktopResult<PrepareRotateRecoveryResponse> {
    let vault_key = guard.resolve(&req.vault_key_b64, req.user_id)?;
    let mut out = rotate_recovery_key(req.user_id, &vault_key, req.auth_verifier.clone())?;
    let resp = PrepareRotateRecoveryResponse {
        payload: out.payload.clone(),
        recovery_key_formatted: out.recovery_key_formatted.clone(),
    };
    out.zeroize_sensitive();
    Ok(resp)
}

fn encrypt_record_impl(
    guard: &SessionKeyGuard,
    req: EncryptRecordRequest,
) -> DesktopResult<CipherEnvelope> {
    let vault_key = guard.resolve(&req.vault_key_b64, req.user_id)?;
    let envelope = encrypt_vault_record(
        &vault_key,
        req.user_id,
        req.record_id,
        req.record_scope,
        &req.data,
    )?;
    Ok(envelope)
}

fn decrypt_record_impl(
    guard: &SessionKeyGuard,
    req: DecryptRecordRequest,
) -> DesktopResult<serde_json::Value> {
    let vault_key = guard.resolve(&req.vault_key_b64, req.user_id)?;
    let value: serde_json::Value = decrypt_vault_record(
        &vault_key,
        req.user_id,
        req.record_id,
        req.record_scope,
        &req.envelope,
    )?;
    Ok(value)
}

pub fn totp_generate_impl(req: TotpGenerateRequest) -> DesktopResult<TotpCode> {
    let cfg = parse_totp_input(&req.input)?;
    let code = match req.unix_secs {
        Some(ts) => generate_totp_at(&cfg, ts)?,
        None => generate_totp(&cfg)?,
    };
    Ok(code)
}

// ==================== Tauri IPC 命令 ====================

#[tauri::command]
pub async fn crypto_prepare_register(
    req: PrepareRegisterRequest,
) -> DesktopResult<PrepareRegisterResponse> {
    run_blocking(move || prepare_register_impl(req)).await
}

#[tauri::command]
pub async fn crypto_derive_login_keys(
    req: DeriveLoginKeysRequest,
) -> DesktopResult<DeriveLoginKeysResponse> {
    run_blocking(move || derive_login_keys_impl(req)).await
}

#[tauri::command]
pub fn crypto_unwrap_vault_key(
    req: UnwrapVaultKeyRequest,
) -> DesktopResult<UnwrapVaultKeyResponse> {
    let vk = unwrap_vault_key_core(&req)?;
    let b64 = vk.to_base64url();
    Ok(UnwrapVaultKeyResponse { vault_key_b64: b64 })
}

#[tauri::command]
pub async fn crypto_prepare_rotate_password(
    req: PrepareRotatePasswordRequest,
    app: tauri::AppHandle,
) -> DesktopResult<PasswordRotationPayload> {
    use tauri::Manager;
    run_blocking(move || prepare_rotate_password_impl(&app.state::<AppState>().session_key, req))
        .await
}

#[tauri::command]
pub fn crypto_derive_recovery_keys(
    req: DeriveRecoveryKeysRequest,
) -> DesktopResult<DeriveRecoveryKeysResponse> {
    derive_recovery_keys_impl(req)
}

#[tauri::command]
pub async fn crypto_prepare_recovery_complete(
    req: PrepareRecoveryCompleteRequest,
) -> DesktopResult<PrepareRecoveryCompleteResponse> {
    run_blocking(move || prepare_recovery_complete_impl(req)).await
}

#[tauri::command]
pub fn crypto_prepare_rotate_recovery(
    req: PrepareRotateRecoveryRequest,
    state: State<'_, AppState>,
) -> DesktopResult<PrepareRotateRecoveryResponse> {
    prepare_rotate_recovery_impl(&state.session_key, req)
}

#[tauri::command]
pub fn crypto_encrypt_record(
    req: EncryptRecordRequest,
    state: State<'_, AppState>,
) -> DesktopResult<CipherEnvelope> {
    encrypt_record_impl(&state.session_key, req)
}

#[tauri::command]
pub fn crypto_decrypt_record(
    req: DecryptRecordRequest,
    state: State<'_, AppState>,
) -> DesktopResult<serde_json::Value> {
    decrypt_record_impl(&state.session_key, req)
}

#[tauri::command]
pub fn crypto_totp_generate(req: TotpGenerateRequest) -> DesktopResult<TotpCode> {
    totp_generate_impl(req)
}

#[tauri::command]
pub fn crypto_totp_parse_uri(uri: String) -> DesktopResult<TotpConfig> {
    Ok(parse_otpauth_uri(&uri)?)
}

#[tauri::command]
pub fn crypto_totp_build_uri(config: TotpConfig) -> DesktopResult<String> {
    Ok(to_otpauth_uri(&config)?)
}

#[tauri::command]
pub fn crypto_generate_password(options: Option<PasswordOptions>) -> DesktopResult<String> {
    let opts = options.unwrap_or_default();
    let pw = Zeroizing::new(core_gen_password(&opts)?);
    Ok(pw.as_str().to_string())
}

#[tauri::command]
pub fn crypto_generate_passphrase(
    options: Option<PassphraseOptions>,
) -> DesktopResult<PassphraseResult> {
    let opts = options.unwrap_or_default();
    Ok(core_gen_passphrase(&opts)?)
}

#[tauri::command]
pub fn crypto_audit_vault(req: AuditVaultRequest) -> AuditReport {
    core_audit_vault(&req.items, req.current_year, req.current_month)
}

#[tauri::command]
pub fn crypto_match_uri(req: MatchUriRequest) -> bool {
    core_match_uri(&req.stored_uri, &req.target_url, req.match_mode)
}

#[tauri::command]
pub fn crypto_find_matching_items(req: FindMatchingItemsRequest) -> Vec<VaultItem> {
    find_matching_logins(&req.items, &req.target_url)
        .into_iter()
        .cloned()
        .collect()
}

#[tauri::command]
pub async fn crypto_export_zvbak(req: ExportZvbakRequest) -> DesktopResult<String> {
    run_blocking(move || {
        let kdf = req.kdf.clone().unwrap_or_default();
        Ok(core_export_zvbak(
            &req.data,
            &req.backup_password,
            kdf,
            KdfPolicy::Production,
        )?)
    })
    .await
}

#[tauri::command]
pub async fn crypto_import_zvbak(req: ImportZvbakRequest) -> DesktopResult<VaultExportData> {
    run_blocking(move || {
        Ok(core_import_zvbak(
            &req.zvbak_json,
            &req.backup_password,
            KdfPolicy::Production,
        )?)
    })
    .await
}

#[tauri::command]
pub fn crypto_export_bitwarden_json(data: VaultExportData) -> DesktopResult<String> {
    Ok(core_export_bw(&data)?)
}

#[tauri::command]
pub fn crypto_import_bitwarden_json(json: String) -> DesktopResult<VaultExportData> {
    Ok(core_import_bw(&json)?)
}

#[tauri::command]
pub fn crypto_import_csv(csv: String) -> DesktopResult<VaultExportData> {
    Ok(core_import_csv(&csv)?)
}

#[tauri::command]
pub async fn desktop_clear_session_secrets(state: State<'_, AppState>) -> DesktopResult<()> {
    state.session_key.clear();
    state.clipboard.clear_if_matching().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    use chrono::Utc;
    use data_encoding::BASE32_NOPAD;
    use zv_core::crypto::derive_master_subkeys;
    use zv_core::models::{Folder, ItemData, LoginUri};

    const VECTORS_V1: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../crates/zv-core/tests/vectors/v1.json"
    ));

    #[derive(Deserialize)]
    struct GoldenVectors {
        kdf: KdfVector,
        hkdf: HkdfVector,
        recovery: RecoveryVector,
        vault_key_wrap: VaultKeyWrapVector,
        vault_record: VaultRecordVector,
        totp_rfc6238: Vec<TotpVector>,
    }

    #[derive(Deserialize)]
    struct KdfVector {
        params: KdfParams,
        password: String,
        salt_hex: String,
        expected_master_key_hex: String,
    }

    #[derive(Deserialize)]
    struct HkdfVector {
        master_key_hex: String,
        expected_server_auth_key_hex: String,
        expected_master_wrap_key_hex: String,
        expected_recovery_auth_key_hex: String,
        expected_recovery_wrap_key_hex: String,
    }

    #[derive(Deserialize)]
    struct RecoveryVector {
        expected_formatted: String,
    }

    #[derive(Deserialize)]
    struct VaultKeyWrapVector {
        user_id: Uuid,
        master_wrap_key_hex: String,
        vault_key_hex: String,
        expected_envelope: CipherEnvelope,
    }

    #[derive(Deserialize)]
    struct VaultRecordVector {
        user_id: Uuid,
        record_id: Uuid,
        scope: RecordScope,
        vault_key_hex: String,
        plaintext: String,
        expected_envelope: CipherEnvelope,
    }

    #[derive(Deserialize)]
    struct TotpVector {
        algorithm: String,
        digits: u32,
        period: u64,
        secret_ascii: String,
        unix_secs: u64,
        expected: String,
    }

    #[test]
    fn golden_vectors_v1_byte_identical() {
        let vectors: GoldenVectors =
            serde_json::from_str(VECTORS_V1).expect("解析黄金测试向量 v1.json 失败");

        // 1. KDF + HKDF 黄金向量（通过 derive_login_keys_impl 直接验证生产路径）
        let salt_bytes = hex::decode(&vectors.kdf.salt_hex).unwrap();
        let salt_b64 = URL_SAFE_NO_PAD.encode(&salt_bytes);
        let login_keys = derive_login_keys_impl(DeriveLoginKeysRequest {
            master_password: vectors.kdf.password.clone(),
            kdf_salt: salt_b64,
            kdf: vectors.kdf.params.clone(),
        })
        .expect("derive_login_keys_impl 失败");

        let auth_bytes = URL_SAFE_NO_PAD
            .decode(&login_keys.auth_verifier)
            .expect("auth_verifier Base64url 无填充解码失败");
        let wrap_bytes = URL_SAFE_NO_PAD
            .decode(&login_keys.master_wrap_key_b64)
            .expect("master_wrap_key_b64 Base64url 无填充解码失败");

        assert_eq!(
            hex::encode(auth_bytes),
            vectors.hkdf.expected_server_auth_key_hex
        );
        assert_eq!(
            hex::encode(wrap_bytes),
            vectors.hkdf.expected_master_wrap_key_hex
        );

        // 同时验证给定 MasterKey 字节派生的子密钥一致
        let mk_raw: [u8; 32] = hex::decode(&vectors.hkdf.master_key_hex)
            .unwrap()
            .try_into()
            .unwrap();
        assert_eq!(
            vectors.hkdf.master_key_hex,
            vectors.kdf.expected_master_key_hex
        );
        let (sa, mw) = derive_master_subkeys(&zv_core::crypto::MasterKey::from_bytes(mk_raw))
            .expect("HKDF 派生失败");
        assert_eq!(sa.to_base64url(), login_keys.auth_verifier);
        assert_eq!(mw.to_base64url(), login_keys.master_wrap_key_b64);

        // 2. RecoveryKey 格式化解析与子密钥派生黄金向量
        let rec_keys = derive_recovery_keys_impl(DeriveRecoveryKeysRequest {
            recovery_key: vectors.recovery.expected_formatted.clone(),
        })
        .expect("derive_recovery_keys_impl 失败");
        assert_eq!(
            hex::encode(
                URL_SAFE_NO_PAD
                    .decode(&rec_keys.recovery_auth_verifier)
                    .unwrap()
            ),
            vectors.hkdf.expected_recovery_auth_key_hex
        );
        assert_eq!(
            hex::encode(
                URL_SAFE_NO_PAD
                    .decode(&rec_keys.recovery_wrap_key_b64)
                    .unwrap()
            ),
            vectors.hkdf.expected_recovery_wrap_key_hex
        );

        // 3. VaultKey 解封黄金向量 + AAD 篡改拒绝
        let master_wrap_b64 =
            URL_SAFE_NO_PAD.encode(hex::decode(&vectors.vault_key_wrap.master_wrap_key_hex).unwrap());
        let unwrapped_vk = unwrap_vault_key_core(&UnwrapVaultKeyRequest {
            user_id: vectors.vault_key_wrap.user_id,
            wrap_key_b64: master_wrap_b64.clone(),
            envelope: vectors.vault_key_wrap.expected_envelope.clone(),
            is_recovery: false,
        })
        .expect("解封黄金 VaultKey 失败");
        assert_eq!(
            hex::encode(unwrapped_vk.as_bytes()),
            vectors.vault_key_wrap.vault_key_hex
        );

        // 篡改 user_id（AAD 不匹配）或 is_recovery 标志必失败
        assert!(unwrap_vault_key_core(&UnwrapVaultKeyRequest {
            user_id: Uuid::new_v4(),
            wrap_key_b64: master_wrap_b64.clone(),
            envelope: vectors.vault_key_wrap.expected_envelope.clone(),
            is_recovery: false,
        })
        .is_err());
        assert!(unwrap_vault_key_core(&UnwrapVaultKeyRequest {
            user_id: vectors.vault_key_wrap.user_id,
            wrap_key_b64: master_wrap_b64,
            envelope: vectors.vault_key_wrap.expected_envelope.clone(),
            is_recovery: true,
        })
        .is_err());

        // 4. VaultRecord 解密黄金向量 + AAD 篡改拒绝 + 往返一致性
        let record_vk_b64 =
            URL_SAFE_NO_PAD.encode(hex::decode(&vectors.vault_record.vault_key_hex).unwrap());
        let decrypted = decrypt_record_impl(
            &SessionKeyGuard::new(),
            DecryptRecordRequest {
                vault_key_b64: record_vk_b64.clone(),
                user_id: vectors.vault_record.user_id,
                record_id: vectors.vault_record.record_id,
                record_scope: vectors.vault_record.scope,
                envelope: vectors.vault_record.expected_envelope.clone(),
            },
        )
        .expect("解密黄金 VaultRecord 失败");
        let expected_json: serde_json::Value =
            serde_json::from_str(&vectors.vault_record.plaintext).unwrap();
        assert_eq!(decrypted, expected_json);

        // 篡改 record_scope / record_id / user_id（AAD 不匹配）必失败
        assert!(decrypt_record_impl(
            &SessionKeyGuard::new(),
            DecryptRecordRequest {
                vault_key_b64: record_vk_b64.clone(),
                user_id: vectors.vault_record.user_id,
                record_id: vectors.vault_record.record_id,
                record_scope: RecordScope::Folder,
                envelope: vectors.vault_record.expected_envelope.clone(),
            }
        )
        .is_err());
        assert!(decrypt_record_impl(
            &SessionKeyGuard::new(),
            DecryptRecordRequest {
                vault_key_b64: record_vk_b64.clone(),
                user_id: vectors.vault_record.user_id,
                record_id: Uuid::new_v4(),
                record_scope: vectors.vault_record.scope,
                envelope: vectors.vault_record.expected_envelope.clone(),
            }
        )
        .is_err());

        // 加密-解密往返
        let re_encrypted = encrypt_record_impl(
            &SessionKeyGuard::new(),
            EncryptRecordRequest {
                vault_key_b64: record_vk_b64.clone(),
                user_id: vectors.vault_record.user_id,
                record_id: vectors.vault_record.record_id,
                record_scope: RecordScope::Item,
                data: expected_json.clone(),
            },
        )
        .unwrap();
        assert!(!re_encrypted.nonce.contains('='));
        assert!(!re_encrypted.ct.contains('='));
        let re_decrypted = decrypt_record_impl(
            &SessionKeyGuard::new(),
            DecryptRecordRequest {
                vault_key_b64: record_vk_b64,
                user_id: vectors.vault_record.user_id,
                record_id: vectors.vault_record.record_id,
                record_scope: RecordScope::Item,
                envelope: re_encrypted,
            },
        )
        .unwrap();
        assert_eq!(re_decrypted, expected_json);

        // 5. RFC 6238 TOTP 全 12 组测试向量
        for tv in &vectors.totp_rfc6238 {
            let secret_b32 = BASE32_NOPAD.encode(tv.secret_ascii.as_bytes());
            let uri = format!(
                "otpauth://totp/ZeroVault:test?secret={secret_b32}&algorithm={}&digits={}&period={}",
                tv.algorithm.to_ascii_uppercase(),
                tv.digits,
                tv.period
            );
            let parsed = parse_otpauth_uri(&uri).expect("解析 otpauth URI 失败");
            let built = to_otpauth_uri(&parsed).expect("构建 otpauth URI 失败");
            let out = totp_generate_impl(TotpGenerateRequest {
                input: built,
                unix_secs: Some(tv.unix_secs),
            })
            .expect("生成 TOTP 失败");
            assert_eq!(out.code, tv.expected, "TOTP 向量不匹配: ts={}", tv.unix_secs);
        }
    }

    #[test]
    fn full_lifecycle_and_features_roundtrip() {
        // 测试生产策略下完整的注册 -> 解封 -> 记录加解密 -> 改密 -> 恢复 -> 导出导入流程
        let reg = prepare_register_impl(PrepareRegisterRequest {
            email: " Alice@Example.COM ".to_string(),
            master_password: "Correct-Horse-Battery-99!".to_string(),
            kdf: None,
        })
        .expect("注册材料生成失败");
        assert_eq!(reg.bundle.email, "alice@example.com");
        assert!(reg.recovery_key_formatted.starts_with("ZV1-"));

        // 验证登录派生 + 解封能拿回相同 VaultKey
        let login = derive_login_keys_impl(DeriveLoginKeysRequest {
            master_password: "Correct-Horse-Battery-99!".to_string(),
            kdf_salt: reg.bundle.kdf_salt.clone(),
            kdf: reg.bundle.kdf.clone(),
        })
        .unwrap();
        assert_eq!(login.auth_verifier, reg.bundle.auth_verifier);

        let unwrapped = unwrap_vault_key_core(&UnwrapVaultKeyRequest {
            user_id: reg.bundle.user_id,
            wrap_key_b64: login.master_wrap_key_b64.clone(),
            envelope: reg.bundle.master_wrapped_vault_key.clone(),
            is_recovery: false,
        })
        .unwrap();
        assert_eq!(unwrapped.to_base64url(), reg.vault_key_b64);

        // 改密并验证新密码可解封原 VaultKey
        let rotated = prepare_rotate_password_impl(
            &SessionKeyGuard::new(),
            PrepareRotatePasswordRequest {
                user_id: reg.bundle.user_id,
                vault_key_b64: reg.vault_key_b64.clone(),
                old_auth_verifier: login.auth_verifier.clone(),
                new_master_password: "New-Strong-Password-2026!".to_string(),
                new_kdf: None,
            },
        )
        .unwrap();
        let login2 = derive_login_keys_impl(DeriveLoginKeysRequest {
            master_password: "New-Strong-Password-2026!".to_string(),
            kdf_salt: rotated.new_kdf_salt.clone(),
            kdf: rotated.new_kdf.clone(),
        })
        .unwrap();
        let unwrapped2 = unwrap_vault_key_core(&UnwrapVaultKeyRequest {
            user_id: reg.bundle.user_id,
            wrap_key_b64: login2.master_wrap_key_b64.clone(),
            envelope: rotated.new_master_wrapped_vault_key,
            is_recovery: false,
        })
        .unwrap();
        assert_eq!(unwrapped2.to_base64url(), reg.vault_key_b64);

        // 恢复码重置并验证仍还原同一 VaultKey
        let recovered = prepare_recovery_complete_impl(PrepareRecoveryCompleteRequest {
            user_id: reg.bundle.user_id,
            recovery_key: reg.recovery_key_formatted.clone(),
            recovery_wrapped_vault_key: reg.bundle.recovery_wrapped_vault_key.clone(),
            new_master_password: "Recovered-Password-888!".to_string(),
            new_kdf: None,
            rotate_recovery_key: false,
        })
        .unwrap();
        assert_eq!(recovered.vault_key_b64, reg.vault_key_b64);

        // SessionKeyGuard 清理验证
        let guard = SessionKeyGuard::new();
        assert!(!guard.is_unlocked());
        #[cfg(target_os = "macos")]
        {
            let epoch = guard.epoch();
            let user = reg.bundle.user_id;
            let handle = guard
                .accept_local_key(epoch, user, unwrapped2.clone())
                .unwrap();
            assert!(guard.is_unlocked());
            assert_eq!(
                guard.resolve(&handle, user).unwrap().as_bytes(),
                unwrapped2.as_bytes()
            );
            let rotated_rec = prepare_rotate_recovery_impl(
                &guard,
                PrepareRotateRecoveryRequest {
                    user_id: user,
                    vault_key_b64: handle.clone(),
                    auth_verifier: login2.auth_verifier.clone(),
                },
            )
            .unwrap();
            assert!(rotated_rec.recovery_key_formatted.starts_with("ZV1-"));
            assert!(guard.resolve(&handle, Uuid::new_v4()).is_err());
            let recovery = prepare_rotate_recovery_impl(
                &guard,
                PrepareRotateRecoveryRequest {
                    user_id: user,
                    vault_key_b64: handle.clone(),
                    auth_verifier: login2.auth_verifier.clone(),
                },
            )
            .unwrap();
            assert!(recovery.recovery_key_formatted.starts_with("ZV1-"));
            guard.clear();
            assert!(!guard.is_unlocked());
            assert!(guard.resolve(&handle, user).is_err());
            assert!(guard
                .accept_local_key(epoch, user, unwrapped2.clone())
                .is_err());
        }

        // 密码/助记词生成、URI 匹配、安全审计、Bitwarden & CSV & zvbak 导入导出
        let pw = crypto_generate_password(None).unwrap();
        assert_eq!(pw.len(), 20);
        let phrase = crypto_generate_passphrase(None).unwrap();
        assert!(phrase.entropy_bits > 60.0);

        let now = Utc::now();
        let item = VaultItem {
            id: Uuid::new_v4(),
            name: "GitHub".to_string(),
            folder_id: None,
            tags: vec![],
            favorite: true,
            custom_fields: vec![],
            notes: None,
            data: ItemData::Login {
                username: Some("alice".to_string()),
                password: Some("123456".to_string()),
                uris: vec![LoginUri {
                    uri: "https://github.com".to_string(),
                    match_mode: Some(UriMatchMode::Domain),
                }],
                totp: None,
                password_history: vec![],
            },
            created_at: now,
            updated_at: now,
            deleted_at: None,
        };
        assert!(crypto_match_uri(MatchUriRequest {
            stored_uri: "https://github.com".to_string(),
            target_url: "https://gist.github.com/alice".to_string(),
            match_mode: UriMatchMode::Domain,
        }));
        let matches = crypto_find_matching_items(FindMatchingItemsRequest {
            items: vec![item.clone()],
            target_url: "https://gist.github.com/login".to_string(),
        });
        assert_eq!(matches.len(), 1);

        let audit = crypto_audit_vault(AuditVaultRequest {
            items: vec![item.clone()],
            current_year: 2026,
            current_month: 12,
        });
        assert_eq!(audit.weak_passwords.len(), 1);

        let export = VaultExportData {
            exported_at: now,
            folders: vec![Folder {
                id: Uuid::new_v4(),
                name: "工作".to_string(),
                created_at: now,
                updated_at: now,
                deleted_at: None,
            }],
            items: vec![item],
        };
        let bw = crypto_export_bitwarden_json(export.clone()).unwrap();
        let imported_bw = crypto_import_bitwarden_json(bw).unwrap();
        assert_eq!(imported_bw.items.len(), 1);

        let zvbak = core_export_zvbak(
            &export,
            "Backup-Pass-2026!",
            KdfParams::default_production(),
            KdfPolicy::Production,
        )
        .unwrap();
        let imported_zv = core_import_zvbak(&zvbak, "Backup-Pass-2026!", KdfPolicy::Production).unwrap();
        assert_eq!(imported_zv.items.len(), 1);

        let csv_data = crypto_import_csv("name,url,username,password,note\nTest,https://example.com,u,p,n\n".to_string()).unwrap();
        assert_eq!(csv_data.items.len(), 1);
    }

    #[test]
    fn debug_redacts_secrets() {
        let req = PrepareRegisterRequest {
            email: "alice@example.com".to_string(),
            master_password: "SuperSecretMasterPassword!".to_string(),
            kdf: None,
        };
        let dbg = format!("{req:?}");
        assert!(!dbg.contains("SuperSecretMasterPassword"));
        assert!(dbg.contains("[REDACTED]"));

        let login_resp = DeriveLoginKeysResponse {
            auth_verifier: "secret-auth-verifier".to_string(),
            master_wrap_key_b64: "secret-wrap-key".to_string(),
        };
        let login_dbg = format!("{login_resp:?}");
        assert!(!login_dbg.contains("secret-auth-verifier"));
        assert!(!login_dbg.contains("secret-wrap-key"));
        assert!(login_dbg.contains("[REDACTED]"));

        let unwrap_resp = UnwrapVaultKeyResponse {
            vault_key_b64: "secret-vault-key".to_string(),
        };
        let unwrap_dbg = format!("{unwrap_resp:?}");
        assert!(!unwrap_dbg.contains("secret-vault-key"));
        assert!(unwrap_dbg.contains("[REDACTED]"));

        let rec_resp = DeriveRecoveryKeysResponse {
            recovery_auth_verifier: "secret-rec-auth".to_string(),
            recovery_wrap_key_b64: "secret-rec-wrap".to_string(),
        };
        let rec_dbg = format!("{rec_resp:?}");
        assert!(!rec_dbg.contains("secret-rec-auth"));
        assert!(!rec_dbg.contains("secret-rec-wrap"));
        assert!(rec_dbg.contains("[REDACTED]"));

        let totp_req = TotpGenerateRequest {
            input: "JBSWY3DPEHPK3PXP".to_string(),
            unix_secs: Some(123456),
        };
        let totp_dbg = format!("{totp_req:?}");
        assert!(!totp_dbg.contains("JBSWY3DPEHPK3PXP"));
        assert!(totp_dbg.contains("[REDACTED]"));
    }
}
