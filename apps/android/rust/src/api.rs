//! 纯 Rust JSON API 层（无 JNI 依赖，供 JNI 桥接与主机端测试共同复用）
//!
//! 统一返回标准 JSON 信封：
//! - 成功：`{"ok":true,"data":...}`
//! - 失败：`{"ok":false,"error":{"code":"...","message":"..."}}`

use std::fmt;

use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};
use zv_core::audit::{audit_vault as core_audit_vault, AuditReport};
use zv_core::crypto::{
    decrypt_vault_record, derive_login_material, derive_recovery_material, encrypt_vault_record,
    parse_recovery_key, prepare_registration, recover_and_reset_password,
    recover_and_rotate_recovery_key, rotate_master_password, rotate_recovery_key,
    unwrap_vault_key_with_master, unwrap_vault_key_with_recovery, CipherEnvelope, KdfParams,
    KdfPolicy, MasterWrapKey, RecoveryResetPayload, RecoveryRotationPayload, RecoveryWrapKey,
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
use zv_core::ZvError;

use crate::android_uri::{find_matching_logins_android, match_uri_android};
use crate::pin::{
    unwrap_vault_key_with_pin as core_unwrap_pin, wrap_vault_key_with_pin as core_wrap_pin,
    PinWrappedVaultKey, SensitivePin,
};

// 服务端限制单条记录的密文与认证标签合计至多 256 KiB。
const MAX_RECORD_CT_B64: usize = (256 * 1024 * 4_usize).div_ceil(3);

fn validate_record_size(envelope: &CipherEnvelope) -> std::result::Result<(), String> {
    if envelope.ct.len() > MAX_RECORD_CT_B64 {
        return Err(err_code_json("ENVELOPE_TOO_LARGE", "记录密文超过 256 KiB"));
    }
    Ok(())
}

#[derive(Serialize)]
struct ErrorDetail {
    code: &'static str,
    message: String,
}

#[derive(Serialize)]
struct OkEnvelope<T: Serialize> {
    ok: bool,
    data: T,
}

#[derive(Serialize)]
struct ErrEnvelope {
    ok: bool,
    error: ErrorDetail,
}

pub fn ok_json<T: Serialize>(data: &T) -> String {
    serde_json::to_string(&OkEnvelope { ok: true, data })
        .unwrap_or_else(|e| err_code_json("SERIALIZATION_ERROR", format!("响应序列化失败: {e}")))
}

pub fn err_json(err: ZvError) -> String {
    err_code_json(err.code(), err.to_string())
}

pub fn err_code_json(code: &'static str, message: impl Into<String>) -> String {
    serde_json::to_string(&ErrEnvelope {
        ok: false,
        error: ErrorDetail {
            code,
            message: message.into(),
        },
    })
    .unwrap_or_else(|_| {
        r#"{"ok":false,"error":{"code":"SERIALIZATION_ERROR","message":"unknown"}}"#.to_string()
    })
}

fn parse_json<T: for<'de> Deserialize<'de>>(raw: &str) -> std::result::Result<T, String> {
    serde_json::from_str(raw)
        .map_err(|_| err_code_json("SERIALIZATION_ERROR", "请求 JSON 格式不符合接口约定"))
}

fn wrap_result<T: Serialize>(res: std::result::Result<T, String>) -> String {
    match res {
        Ok(val) => ok_json(&val),
        Err(err_envelope) => err_envelope,
    }
}

#[derive(Deserialize, ZeroizeOnDrop)]
struct PrepareRegisterRequest {
    #[zeroize(skip)]
    email: String,
    master_password: String,
    #[serde(default)]
    #[zeroize(skip)]
    kdf: Option<KdfParams>,
}

#[derive(Serialize, ZeroizeOnDrop)]
struct PrepareRegisterResponse {
    #[zeroize(skip)]
    bundle: RegistrationBundle,
    vault_key_b64: String,
    recovery_key_formatted: String,
}

impl fmt::Debug for PrepareRegisterResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PrepareRegisterResponse")
            .field("bundle", &self.bundle)
            .field("vault_key_b64", &"[REDACTED]")
            .field("recovery_key_formatted", &"[REDACTED]")
            .finish()
    }
}

pub fn prepare_register(raw_json: &str) -> String {
    wrap_result((|| {
        let mut req: PrepareRegisterRequest = parse_json(raw_json)?;
        let kdf = req.kdf.take().unwrap_or_default();
        let out_res =
            prepare_registration(&req.email, &req.master_password, kdf, KdfPolicy::Production);
        req.master_password.zeroize();
        let mut out = out_res.map_err(err_json)?;
        let resp = PrepareRegisterResponse {
            bundle: out.bundle.clone(),
            vault_key_b64: out.vault_key.to_base64url(),
            recovery_key_formatted: out.recovery_key_formatted.clone(),
        };
        out.zeroize_sensitive();
        Ok(resp)
    })())
}

#[derive(Deserialize, ZeroizeOnDrop)]
struct DeriveLoginKeysRequest {
    master_password: String,
    #[zeroize(skip)]
    kdf_salt: String,
    #[zeroize(skip)]
    kdf: KdfParams,
}

#[derive(Serialize, ZeroizeOnDrop)]
struct DeriveLoginKeysResponse {
    auth_verifier: String,
    master_wrap_key_b64: String,
}

pub fn derive_login_keys(raw_json: &str) -> String {
    wrap_result((|| {
        let mut req: DeriveLoginKeysRequest = parse_json(raw_json)?;
        let mat_res = derive_login_material(
            &req.master_password,
            &req.kdf_salt,
            &req.kdf,
            KdfPolicy::Production,
        );
        req.master_password.zeroize();
        let mut mat = mat_res.map_err(err_json)?;
        let resp = DeriveLoginKeysResponse {
            auth_verifier: std::mem::take(&mut mat.auth_verifier),
            master_wrap_key_b64: mat.master_wrap_key.to_base64url(),
        };
        mat.zeroize_sensitive();
        Ok(resp)
    })())
}

#[derive(Deserialize, ZeroizeOnDrop)]
struct UnwrapVaultKeyRequest {
    #[zeroize(skip)]
    user_id: Uuid,
    wrap_key_b64: String,
    #[zeroize(skip)]
    envelope: CipherEnvelope,
    #[serde(default)]
    #[zeroize(skip)]
    is_recovery: bool,
}

#[derive(Serialize, ZeroizeOnDrop)]
struct UnwrapVaultKeyResponse {
    vault_key_b64: String,
}

pub fn unwrap_vault_key(raw_json: &str) -> String {
    wrap_result((|| {
        let mut req: UnwrapVaultKeyRequest = parse_json(raw_json)?;
        let vk_res = if req.is_recovery {
            RecoveryWrapKey::from_base64url(&req.wrap_key_b64)
                .and_then(|rk| unwrap_vault_key_with_recovery(req.user_id, &rk, &req.envelope))
        } else {
            MasterWrapKey::from_base64url(&req.wrap_key_b64)
                .and_then(|mk| unwrap_vault_key_with_master(req.user_id, &mk, &req.envelope))
        };
        req.wrap_key_b64.zeroize();
        let vk = vk_res.map_err(err_json)?;
        Ok(UnwrapVaultKeyResponse {
            vault_key_b64: vk.to_base64url(),
        })
    })())
}

#[derive(Deserialize, ZeroizeOnDrop)]
struct PrepareRotatePasswordRequest {
    #[zeroize(skip)]
    user_id: Uuid,
    vault_key_b64: String,
    old_auth_verifier: String,
    new_master_password: String,
    #[serde(default)]
    #[zeroize(skip)]
    new_kdf: Option<KdfParams>,
}

pub fn prepare_rotate_password(raw_json: &str) -> String {
    wrap_result((|| {
        let mut req: PrepareRotatePasswordRequest = parse_json(raw_json)?;
        let vk_res = VaultKey::from_base64url(&req.vault_key_b64);
        req.vault_key_b64.zeroize();
        let vault_key = vk_res.map_err(err_json)?;
        let new_kdf = req.new_kdf.take().unwrap_or_default();
        let payload_res = rotate_master_password(
            req.user_id,
            &vault_key,
            std::mem::take(&mut req.old_auth_verifier),
            &req.new_master_password,
            new_kdf,
            KdfPolicy::Production,
        );
        req.new_master_password.zeroize();
        payload_res.map_err(err_json)
    })())
}

#[derive(Deserialize, ZeroizeOnDrop)]
struct DeriveRecoveryKeysRequest {
    recovery_key: String,
}

#[derive(Serialize, ZeroizeOnDrop)]
struct DeriveRecoveryKeysResponse {
    recovery_auth_verifier: String,
    recovery_wrap_key_b64: String,
}

pub fn derive_recovery_keys(raw_json: &str) -> String {
    wrap_result((|| {
        let mut req: DeriveRecoveryKeysRequest = parse_json(raw_json)?;
        let res = derive_recovery_material(&req.recovery_key);
        req.recovery_key.zeroize();
        let (auth, wrap) = res.map_err(err_json)?;
        Ok(DeriveRecoveryKeysResponse {
            recovery_auth_verifier: auth.to_base64url(),
            recovery_wrap_key_b64: wrap.to_base64url(),
        })
    })())
}

#[derive(Deserialize, ZeroizeOnDrop)]
struct VerifyRecoveryKeyRequest {
    recovery_key: String,
}

#[derive(Serialize)]
struct VerifyRecoveryKeyResponse {
    valid: bool,
}

pub fn verify_recovery_key(raw_json: &str) -> String {
    wrap_result((|| {
        let mut req: VerifyRecoveryKeyRequest = parse_json(raw_json)?;
        let valid = parse_recovery_key(&req.recovery_key).is_ok();
        req.recovery_key.zeroize();
        Ok(VerifyRecoveryKeyResponse { valid })
    })())
}

#[derive(Deserialize, ZeroizeOnDrop)]
struct PrepareRecoveryCompleteRequest {
    #[zeroize(skip)]
    user_id: Uuid,
    recovery_key: String,
    #[zeroize(skip)]
    recovery_wrapped_vault_key: CipherEnvelope,
    new_master_password: String,
    #[serde(default)]
    #[zeroize(skip)]
    new_kdf: Option<KdfParams>,
    #[serde(default)]
    #[zeroize(skip)]
    rotate_recovery_key: bool,
}

#[derive(Serialize, ZeroizeOnDrop)]
struct PrepareRecoveryCompleteResponse {
    #[zeroize(skip)]
    payload: RecoveryResetPayload,
    vault_key_b64: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    new_recovery_key_formatted: Option<String>,
}

pub fn prepare_recovery_complete(raw_json: &str) -> String {
    wrap_result((|| {
        let mut req: PrepareRecoveryCompleteRequest = parse_json(raw_json)?;
        let new_kdf = req.new_kdf.take().unwrap_or_default();
        let res = if req.rotate_recovery_key {
            recover_and_rotate_recovery_key(
                req.user_id,
                &req.recovery_key,
                &req.recovery_wrapped_vault_key,
                &req.new_master_password,
                new_kdf,
                KdfPolicy::Production,
            )
            .map(|(p, vk, rk)| (p, vk, Some(rk)))
        } else {
            recover_and_reset_password(
                req.user_id,
                &req.recovery_key,
                &req.recovery_wrapped_vault_key,
                &req.new_master_password,
                new_kdf,
                KdfPolicy::Production,
            )
            .map(|(p, vk)| (p, vk, None))
        };
        req.recovery_key.zeroize();
        req.new_master_password.zeroize();
        let (payload, vault_key, new_recovery_key_formatted) = res.map_err(err_json)?;
        Ok(PrepareRecoveryCompleteResponse {
            payload,
            vault_key_b64: vault_key.to_base64url(),
            new_recovery_key_formatted,
        })
    })())
}

#[derive(Deserialize, ZeroizeOnDrop)]
struct PrepareRotateRecoveryRequest {
    #[zeroize(skip)]
    user_id: Uuid,
    vault_key_b64: String,
    auth_verifier: String,
}

#[derive(Serialize, ZeroizeOnDrop)]
struct PrepareRotateRecoveryResponse {
    #[zeroize(skip)]
    payload: RecoveryRotationPayload,
    recovery_key_formatted: String,
}

pub fn prepare_rotate_recovery(raw_json: &str) -> String {
    wrap_result((|| {
        let mut req: PrepareRotateRecoveryRequest = parse_json(raw_json)?;
        let vk_res = VaultKey::from_base64url(&req.vault_key_b64);
        req.vault_key_b64.zeroize();
        let vault_key = vk_res.map_err(err_json)?;
        let mut out = rotate_recovery_key(
            req.user_id,
            &vault_key,
            std::mem::take(&mut req.auth_verifier),
        )
        .map_err(err_json)?;
        let resp = PrepareRotateRecoveryResponse {
            payload: out.payload.clone(),
            recovery_key_formatted: out.recovery_key_formatted.clone(),
        };
        out.zeroize_sensitive();
        Ok(resp)
    })())
}

#[derive(Deserialize, ZeroizeOnDrop)]
struct EncryptRecordRequest {
    vault_key_b64: String,
    #[zeroize(skip)]
    user_id: Uuid,
    #[zeroize(skip)]
    record_id: Uuid,
    #[zeroize(skip)]
    record_scope: RecordScope,
    #[zeroize(skip)]
    data: serde_json::Value,
}

pub fn encrypt_record(raw_json: &str) -> String {
    wrap_result((|| {
        let mut req: EncryptRecordRequest = parse_json(raw_json)?;
        let vk_res = VaultKey::from_base64url(&req.vault_key_b64);
        req.vault_key_b64.zeroize();
        let vault_key = vk_res.map_err(err_json)?;
        let envelope = encrypt_vault_record(
            &vault_key,
            req.user_id,
            req.record_id,
            req.record_scope,
            &req.data,
        )
        .map_err(err_json)?;
        validate_record_size(&envelope)?;
        Ok(envelope)
    })())
}

#[derive(Deserialize, ZeroizeOnDrop)]
struct DecryptRecordRequest {
    vault_key_b64: String,
    #[zeroize(skip)]
    user_id: Uuid,
    #[zeroize(skip)]
    record_id: Uuid,
    #[zeroize(skip)]
    record_scope: RecordScope,
    #[zeroize(skip)]
    envelope: CipherEnvelope,
}

pub fn decrypt_record(raw_json: &str) -> String {
    wrap_result((|| {
        let mut req: DecryptRecordRequest = parse_json(raw_json)?;
        validate_record_size(&req.envelope)?;
        let vk_res = VaultKey::from_base64url(&req.vault_key_b64);
        req.vault_key_b64.zeroize();
        let vault_key = vk_res.map_err(err_json)?;
        let value: serde_json::Value = decrypt_vault_record(
            &vault_key,
            req.user_id,
            req.record_id,
            req.record_scope,
            &req.envelope,
        )
        .map_err(err_json)?;
        Ok(value)
    })())
}

#[derive(Deserialize, ZeroizeOnDrop)]
struct WrapVaultKeyWithPinRequest {
    #[zeroize(skip)]
    user_id: Uuid,
    #[zeroize(skip)]
    device_id: Uuid,
    vault_key_b64: String,
    pin: String,
    #[serde(default)]
    #[zeroize(skip)]
    kdf: Option<KdfParams>,
}

pub fn wrap_vault_key_with_pin(raw_json: &str) -> String {
    wrap_result((|| {
        let mut req: WrapVaultKeyWithPinRequest = parse_json(raw_json)?;
        let vk_res = VaultKey::from_base64url(&req.vault_key_b64);
        req.vault_key_b64.zeroize();
        let vault_key = vk_res.map_err(err_json)?;
        let pin = SensitivePin::new(std::mem::take(&mut req.pin));
        let kdf = req.kdf.take().unwrap_or_default();
        core_wrap_pin(
            req.user_id,
            req.device_id,
            &vault_key,
            &pin,
            kdf,
            KdfPolicy::Production,
        )
        .map_err(err_json)
    })())
}

#[derive(Deserialize, ZeroizeOnDrop)]
struct UnwrapVaultKeyWithPinRequest {
    #[zeroize(skip)]
    user_id: Uuid,
    #[zeroize(skip)]
    device_id: Uuid,
    pin: String,
    #[zeroize(skip)]
    wrapped: PinWrappedVaultKey,
}

pub fn unwrap_vault_key_with_pin(raw_json: &str) -> String {
    wrap_result((|| {
        let mut req: UnwrapVaultKeyWithPinRequest = parse_json(raw_json)?;
        let pin = SensitivePin::new(std::mem::take(&mut req.pin));
        let vk = core_unwrap_pin(
            req.user_id,
            req.device_id,
            &pin,
            &req.wrapped,
            KdfPolicy::Production,
        )
        .map_err(err_json)?;
        Ok(UnwrapVaultKeyResponse {
            vault_key_b64: vk.to_base64url(),
        })
    })())
}

#[derive(Deserialize, ZeroizeOnDrop)]
struct TotpGenerateRequest {
    input: String,
    #[serde(default)]
    #[zeroize(skip)]
    unix_secs: Option<u64>,
}

pub fn totp_generate(raw_json: &str) -> String {
    wrap_result((|| {
        let mut req: TotpGenerateRequest = parse_json(raw_json)?;
        let cfg_res = parse_totp_input(&req.input);
        req.input.zeroize();
        let cfg = cfg_res.map_err(err_json)?;
        let code: TotpCode = match req.unix_secs {
            Some(ts) => generate_totp_at(&cfg, ts).map_err(err_json)?,
            None => generate_totp(&cfg).map_err(err_json)?,
        };
        Ok(code)
    })())
}

pub fn totp_parse_uri(uri: &str) -> String {
    wrap_result(parse_otpauth_uri(uri).map_err(err_json))
}

pub fn totp_build_uri(cfg_json: &str) -> String {
    wrap_result((|| {
        let cfg: TotpConfig = parse_json(cfg_json)?;
        let uri = Zeroizing::new(to_otpauth_uri(&cfg).map_err(err_json)?);
        Ok(serde_json::json!({ "uri": uri.as_str() }))
    })())
}

pub fn generate_password(opts_json: &str) -> String {
    wrap_result((|| {
        let opts: PasswordOptions = if opts_json.trim().is_empty() {
            PasswordOptions::default()
        } else {
            parse_json(opts_json)?
        };
        let pw = Zeroizing::new(core_gen_password(&opts).map_err(err_json)?);
        Ok(serde_json::json!({ "password": pw.as_str() }))
    })())
}

pub fn generate_passphrase(opts_json: &str) -> String {
    wrap_result((|| {
        let opts: PassphraseOptions = if opts_json.trim().is_empty() {
            PassphraseOptions::default()
        } else {
            parse_json(opts_json)?
        };
        let res: PassphraseResult = core_gen_passphrase(&opts).map_err(err_json)?;
        Ok(res)
    })())
}

#[derive(Deserialize)]
struct AuditVaultRequest {
    items: Vec<VaultItem>,
    current_year: i32,
    current_month: u32,
}

pub fn audit_vault(raw_json: &str) -> String {
    wrap_result((|| {
        let req: AuditVaultRequest = parse_json(raw_json)?;
        let report: AuditReport = core_audit_vault(&req.items, req.current_year, req.current_month);
        Ok(report)
    })())
}

#[derive(Deserialize)]
struct MatchUriRequest {
    stored_uri: String,
    target_url: String,
    #[serde(default)]
    match_mode: UriMatchMode,
}

pub fn match_uri(raw_json: &str) -> String {
    wrap_result((|| {
        let req: MatchUriRequest = parse_json(raw_json)?;
        let matched = match_uri_android(&req.stored_uri, &req.target_url, req.match_mode);
        Ok(serde_json::json!({ "matched": matched }))
    })())
}

#[derive(Deserialize)]
struct FindMatchingItemsRequest {
    items: Vec<VaultItem>,
    target_url: String,
}

pub fn find_matching_items(raw_json: &str) -> String {
    wrap_result((|| {
        let req: FindMatchingItemsRequest = parse_json(raw_json)?;
        let matched: Vec<VaultItem> = find_matching_logins_android(&req.items, &req.target_url)
            .into_iter()
            .cloned()
            .collect();
        Ok(matched)
    })())
}

#[derive(Deserialize, ZeroizeOnDrop)]
struct ExportZvbakRequest {
    #[zeroize(skip)]
    data: VaultExportData,
    backup_password: String,
    #[serde(default)]
    #[zeroize(skip)]
    kdf: Option<KdfParams>,
}

pub fn export_zvbak(raw_json: &str) -> String {
    wrap_result((|| {
        let mut req: ExportZvbakRequest = parse_json(raw_json)?;
        let kdf = req.kdf.take().unwrap_or_default();
        let res = core_export_zvbak(&req.data, &req.backup_password, kdf, KdfPolicy::Production);
        req.backup_password.zeroize();
        let zvbak_json = res.map_err(err_json)?;
        Ok(serde_json::json!({ "zvbak_json": zvbak_json }))
    })())
}

#[derive(Deserialize, ZeroizeOnDrop)]
struct ImportZvbakRequest {
    #[zeroize(skip)]
    zvbak_json: String,
    backup_password: String,
}

pub fn import_zvbak(raw_json: &str) -> String {
    wrap_result((|| {
        let mut req: ImportZvbakRequest = parse_json(raw_json)?;
        let res = core_import_zvbak(&req.zvbak_json, &req.backup_password, KdfPolicy::Production);
        req.backup_password.zeroize();
        res.map_err(err_json)
    })())
}

pub fn export_bitwarden_json(data_json: &str) -> String {
    wrap_result((|| {
        let data: VaultExportData = parse_json(data_json)?;
        let bw_json = core_export_bw(&data).map_err(err_json)?;
        Ok(serde_json::json!({ "bitwarden_json": bw_json }))
    })())
}

pub fn import_bitwarden_json(json_str: &str) -> String {
    wrap_result(core_import_bw(json_str).map_err(err_json))
}

pub fn import_csv(csv_str: &str) -> String {
    wrap_result(core_import_csv(csv_str).map_err(err_json))
}

pub fn export_csv(data_json: &str) -> String {
    wrap_result((|| {
        let data: VaultExportData = parse_json(data_json)?;
        let csv = crate::csv_export::export_csv(&data).map_err(err_json)?;
        Ok(serde_json::json!({ "csv": csv }))
    })())
}
