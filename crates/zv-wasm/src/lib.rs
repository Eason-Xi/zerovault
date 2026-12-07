//! ZeroVault WebAssembly 跨端绑定
//!
//! 为 Stage 2（Web PWA / Chrome MV3 Extension / Tauri WebView）提供统一的
//! JSON-in / JSON-out 零知识密码学与本地业务接口。

use wasm_bindgen::prelude::*;

/// 纯 Rust JSON API 层（可直接在主机端和 WASM 目标下测试复用）
pub mod api {
    use serde::{Deserialize, Serialize};
    use uuid::Uuid;
    use zeroize::{Zeroize, Zeroizing};
    use zv_core::audit::{audit_vault as core_audit_vault, AuditReport};
    use zv_core::crypto::{
        decrypt_vault_record, derive_login_material, derive_recovery_material,
        encrypt_vault_record, prepare_registration, recover_and_reset_password,
        recover_and_rotate_recovery_key, rotate_master_password, rotate_recovery_key,
        unwrap_vault_key_with_master, unwrap_vault_key_with_recovery, CipherEnvelope, KdfParams,
        KdfPolicy, MasterWrapKey, RecoveryWrapKey, RegistrationBundle, VaultKey,
    };
    use zv_core::generator::{
        generate_passphrase as core_gen_passphrase, generate_password as core_gen_password,
        PassphraseOptions, PassphraseResult, PasswordOptions,
    };
    use zv_core::models::{RecordScope, UriMatchMode, VaultItem};
    use zv_core::totp::{
        generate_totp, generate_totp_at, parse_otpauth_uri, parse_totp_input, to_otpauth_uri,
        TotpCode, TotpConfig,
    };
    use zv_core::transfer::{
        export_bitwarden_json as core_export_bw, export_zvbak as core_export_zvbak,
        import_bitwarden_json as core_import_bw, import_csv as core_import_csv,
        import_zvbak as core_import_zvbak, VaultExportData,
    };
    use zv_core::uri::{find_matching_logins, match_uri as core_match_uri};
    use zv_core::ZvError;

    #[derive(Serialize)]
    struct WasmErrorPayload {
        code: &'static str,
        message: String,
    }

    pub fn err_json(err: ZvError) -> String {
        let payload = WasmErrorPayload {
            code: err.code(),
            message: err.to_string(),
        };
        serde_json::to_string(&payload)
            .unwrap_or_else(|_| r#"{"code":"SERIALIZATION_ERROR","message":"unknown"}"#.to_string())
    }

    fn parse_json<T: for<'de> Deserialize<'de>>(raw: &str) -> Result<T, String> {
        serde_json::from_str(raw).map_err(|e| err_json(ZvError::SerializationError(e)))
    }

    fn to_json<T: Serialize>(val: &T) -> Result<String, String> {
        serde_json::to_string(val).map_err(|e| err_json(ZvError::SerializationError(e)))
    }

    #[derive(Deserialize)]
    pub struct PrepareRegisterRequest {
        pub email: String,
        pub master_password: String,
        #[serde(default)]
        pub kdf: Option<KdfParams>,
    }

    #[derive(Serialize)]
    pub struct PrepareRegisterResponse {
        pub bundle: RegistrationBundle,
        pub vault_key_b64: String,
        pub recovery_key_formatted: String,
    }

    pub fn prepare_register_with_policy(raw_json: &str, policy: KdfPolicy) -> Result<String, String> {
        let mut req: PrepareRegisterRequest = parse_json(raw_json)?;
        let kdf = req.kdf.take().unwrap_or_default();
        let out_res = prepare_registration(&req.email, &req.master_password, kdf, policy);
        req.master_password.zeroize();
        let out = out_res.map_err(err_json)?;
        let resp = PrepareRegisterResponse {
            bundle: out.bundle,
            vault_key_b64: out.vault_key.to_base64url(),
            recovery_key_formatted: out.recovery_key_formatted,
        };
        let encoded = to_json(&resp);
        drop(resp);
        encoded
    }

    pub fn prepare_register(raw_json: &str) -> Result<String, String> {
        prepare_register_with_policy(raw_json, KdfPolicy::Production)
    }

    #[derive(Deserialize)]
    pub struct DeriveLoginKeysRequest {
        pub master_password: String,
        pub kdf_salt: String,
        pub kdf: KdfParams,
    }

    #[derive(Serialize)]
    pub struct DeriveLoginKeysResponse {
        pub auth_verifier: String,
        pub master_wrap_key_b64: String,
    }

    pub fn derive_login_keys_with_policy(
        raw_json: &str,
        policy: KdfPolicy,
    ) -> Result<String, String> {
        let mut req: DeriveLoginKeysRequest = parse_json(raw_json)?;
        let mat_res = derive_login_material(&req.master_password, &req.kdf_salt, &req.kdf, policy);
        req.master_password.zeroize();
        let mut mat = mat_res.map_err(err_json)?;
        let resp = DeriveLoginKeysResponse {
            auth_verifier: std::mem::take(&mut mat.auth_verifier),
            master_wrap_key_b64: mat.master_wrap_key.to_base64url(),
        };
        mat.zeroize_sensitive();
        to_json(&resp)
    }

    pub fn derive_login_keys(raw_json: &str) -> Result<String, String> {
        derive_login_keys_with_policy(raw_json, KdfPolicy::Production)
    }

    #[derive(Deserialize)]
    pub struct UnwrapVaultKeyRequest {
        pub user_id: Uuid,
        pub wrap_key_b64: String,
        pub envelope: CipherEnvelope,
        #[serde(default)]
        pub is_recovery: bool,
    }

    #[derive(Serialize)]
    pub struct UnwrapVaultKeyResponse {
        pub vault_key_b64: String,
    }

    pub fn unwrap_vault_key(raw_json: &str) -> Result<String, String> {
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
        let resp = UnwrapVaultKeyResponse {
            vault_key_b64: vk.to_base64url(),
        };
        to_json(&resp)
    }

    #[derive(Deserialize)]
    pub struct PrepareRotatePasswordRequest {
        pub user_id: Uuid,
        pub vault_key_b64: String,
        pub old_auth_verifier: String,
        pub new_master_password: String,
        #[serde(default)]
        pub new_kdf: Option<KdfParams>,
    }

    pub fn prepare_rotate_password_with_policy(
        raw_json: &str,
        policy: KdfPolicy,
    ) -> Result<String, String> {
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
            policy,
        );
        req.new_master_password.zeroize();
        let payload = payload_res.map_err(err_json)?;
        to_json(&payload)
    }

    pub fn prepare_rotate_password(raw_json: &str) -> Result<String, String> {
        prepare_rotate_password_with_policy(raw_json, KdfPolicy::Production)
    }

    #[derive(Deserialize)]
    pub struct DeriveRecoveryKeysRequest {
        pub recovery_key: String,
    }

    #[derive(Serialize)]
    pub struct DeriveRecoveryKeysResponse {
        pub recovery_auth_verifier: String,
        pub recovery_wrap_key_b64: String,
    }

    pub fn derive_recovery_keys(raw_json: &str) -> Result<String, String> {
        let mut req: DeriveRecoveryKeysRequest = parse_json(raw_json)?;
        let res = derive_recovery_material(&req.recovery_key);
        req.recovery_key.zeroize();
        let (auth, wrap) = res.map_err(err_json)?;
        let resp = DeriveRecoveryKeysResponse {
            recovery_auth_verifier: auth.to_base64url(),
            recovery_wrap_key_b64: wrap.to_base64url(),
        };
        to_json(&resp)
    }

    #[derive(Deserialize)]
    pub struct PrepareRecoveryCompleteRequest {
        pub user_id: Uuid,
        pub recovery_key: String,
        pub recovery_wrapped_vault_key: CipherEnvelope,
        pub new_master_password: String,
        #[serde(default)]
        pub new_kdf: Option<KdfParams>,
        #[serde(default)]
        pub rotate_recovery_key: bool,
    }

    #[derive(Serialize)]
    pub struct PrepareRecoveryCompleteResponse {
        pub payload: zv_core::crypto::RecoveryResetPayload,
        pub vault_key_b64: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        pub new_recovery_key_formatted: Option<String>,
    }

    pub fn prepare_recovery_complete_with_policy(
        raw_json: &str,
        policy: KdfPolicy,
    ) -> Result<String, String> {
        let mut req: PrepareRecoveryCompleteRequest = parse_json(raw_json)?;
        let new_kdf = req.new_kdf.take().unwrap_or_default();
        let res = if req.rotate_recovery_key {
            recover_and_rotate_recovery_key(
                req.user_id,
                &req.recovery_key,
                &req.recovery_wrapped_vault_key,
                &req.new_master_password,
                new_kdf,
                policy,
            )
            .map(|(p, vk, rk)| (p, vk, Some(rk)))
        } else {
            recover_and_reset_password(
                req.user_id,
                &req.recovery_key,
                &req.recovery_wrapped_vault_key,
                &req.new_master_password,
                new_kdf,
                policy,
            )
            .map(|(p, vk)| (p, vk, None))
        };
        req.recovery_key.zeroize();
        req.new_master_password.zeroize();
        let (payload, vault_key, new_recovery_key_formatted) = res.map_err(err_json)?;
        let resp = PrepareRecoveryCompleteResponse {
            payload,
            vault_key_b64: vault_key.to_base64url(),
            new_recovery_key_formatted,
        };
        to_json(&resp)
    }

    pub fn prepare_recovery_complete(raw_json: &str) -> Result<String, String> {
        prepare_recovery_complete_with_policy(raw_json, KdfPolicy::Production)
    }

    #[derive(Deserialize)]
    pub struct PrepareRotateRecoveryRequest {
        pub user_id: Uuid,
        pub vault_key_b64: String,
        pub auth_verifier: String,
    }

    #[derive(Serialize)]
    pub struct PrepareRotateRecoveryResponse {
        pub payload: zv_core::crypto::RecoveryRotationPayload,
        pub recovery_key_formatted: String,
    }

    pub fn prepare_rotate_recovery(raw_json: &str) -> Result<String, String> {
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
        to_json(&resp)
    }

    #[derive(Deserialize)]
    pub struct EncryptRecordRequest {
        pub vault_key_b64: String,
        pub user_id: Uuid,
        pub record_id: Uuid,
        pub record_scope: RecordScope,
        pub data: serde_json::Value,
    }

    pub fn encrypt_record(raw_json: &str) -> Result<String, String> {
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
        to_json(&envelope)
    }

    #[derive(Deserialize)]
    pub struct DecryptRecordRequest {
        pub vault_key_b64: String,
        pub user_id: Uuid,
        pub record_id: Uuid,
        pub record_scope: RecordScope,
        pub envelope: CipherEnvelope,
    }

    pub fn decrypt_record(raw_json: &str) -> Result<String, String> {
        let mut req: DecryptRecordRequest = parse_json(raw_json)?;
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
        to_json(&value)
    }

    #[derive(Deserialize)]
    pub struct TotpGenerateRequest {
        pub input: String,
        #[serde(default)]
        pub unix_secs: Option<u64>,
    }

    pub fn totp_generate(raw_json: &str) -> Result<String, String> {
        let req: TotpGenerateRequest = parse_json(raw_json)?;
        let cfg = parse_totp_input(&req.input).map_err(err_json)?;
        let code: TotpCode = match req.unix_secs {
            Some(ts) => generate_totp_at(&cfg, ts).map_err(err_json)?,
            None => generate_totp(&cfg).map_err(err_json)?,
        };
        to_json(&code)
    }

    pub fn totp_parse_uri(uri: &str) -> Result<String, String> {
        let cfg = parse_otpauth_uri(uri).map_err(err_json)?;
        to_json(&cfg)
    }

    pub fn totp_build_uri(cfg_json: &str) -> Result<String, String> {
        let cfg: TotpConfig = parse_json(cfg_json)?;
        to_otpauth_uri(&cfg).map_err(err_json)
    }

    pub fn generate_password(opts_json: &str) -> Result<String, String> {
        let opts: PasswordOptions = if opts_json.trim().is_empty() {
            PasswordOptions::default()
        } else {
            parse_json(opts_json)?
        };
        let pw = Zeroizing::new(core_gen_password(&opts).map_err(err_json)?);
        to_json(&serde_json::json!({ "password": pw.as_str() }))
    }

    pub fn generate_passphrase(opts_json: &str) -> Result<String, String> {
        let opts: PassphraseOptions = if opts_json.trim().is_empty() {
            PassphraseOptions::default()
        } else {
            parse_json(opts_json)?
        };
        let res: PassphraseResult = core_gen_passphrase(&opts).map_err(err_json)?;
        to_json(&res)
    }

    #[derive(Deserialize)]
    pub struct AuditVaultRequest {
        pub items: Vec<VaultItem>,
        pub current_year: i32,
        pub current_month: u32,
    }

    pub fn audit_vault(raw_json: &str) -> Result<String, String> {
        let req: AuditVaultRequest = parse_json(raw_json)?;
        let report: AuditReport =
            core_audit_vault(&req.items, req.current_year, req.current_month);
        to_json(&report)
    }

    #[derive(Deserialize)]
    pub struct MatchUriRequest {
        pub stored_uri: String,
        pub target_url: String,
        #[serde(default)]
        pub match_mode: UriMatchMode,
    }

    pub fn match_uri(raw_json: &str) -> Result<String, String> {
        let req: MatchUriRequest = parse_json(raw_json)?;
        let matched = core_match_uri(&req.stored_uri, &req.target_url, req.match_mode);
        to_json(&serde_json::json!({ "matched": matched }))
    }

    #[derive(Deserialize)]
    pub struct FindMatchingItemsRequest {
        pub items: Vec<VaultItem>,
        pub target_url: String,
    }

    pub fn find_matching_items(raw_json: &str) -> Result<String, String> {
        let req: FindMatchingItemsRequest = parse_json(raw_json)?;
        let matched: Vec<&VaultItem> = find_matching_logins(&req.items, &req.target_url);
        to_json(&matched)
    }

    #[derive(Deserialize)]
    pub struct ExportZvbakRequest {
        pub data: VaultExportData,
        pub backup_password: String,
        #[serde(default)]
        pub kdf: Option<KdfParams>,
    }

    pub fn export_zvbak_with_policy(raw_json: &str, policy: KdfPolicy) -> Result<String, String> {
        let mut req: ExportZvbakRequest = parse_json(raw_json)?;
        let kdf = req.kdf.take().unwrap_or_default();
        let res = core_export_zvbak(&req.data, &req.backup_password, kdf, policy);
        req.backup_password.zeroize();
        res.map_err(err_json)
    }

    pub fn export_zvbak(raw_json: &str) -> Result<String, String> {
        export_zvbak_with_policy(raw_json, KdfPolicy::Production)
    }

    #[derive(Deserialize)]
    pub struct ImportZvbakRequest {
        pub zvbak_json: String,
        pub backup_password: String,
    }

    pub fn import_zvbak_with_policy(raw_json: &str, policy: KdfPolicy) -> Result<String, String> {
        let mut req: ImportZvbakRequest = parse_json(raw_json)?;
        let res = core_import_zvbak(&req.zvbak_json, &req.backup_password, policy);
        req.backup_password.zeroize();
        let data = res.map_err(err_json)?;
        to_json(&data)
    }

    pub fn import_zvbak(raw_json: &str) -> Result<String, String> {
        import_zvbak_with_policy(raw_json, KdfPolicy::Production)
    }

    pub fn export_bitwarden_json(data_json: &str) -> Result<String, String> {
        let data: VaultExportData = parse_json(data_json)?;
        core_export_bw(&data).map_err(err_json)
    }

    pub fn import_bitwarden_json(json_str: &str) -> Result<String, String> {
        let data = core_import_bw(json_str).map_err(err_json)?;
        to_json(&data)
    }

    pub fn import_csv(csv_str: &str) -> Result<String, String> {
        let data = core_import_csv(csv_str).map_err(err_json)?;
        to_json(&data)
    }
}

fn to_js_err(err_json: String) -> JsValue {
    JsValue::from_str(&err_json)
}

#[wasm_bindgen]
pub fn prepare_register(req_json: &str) -> Result<String, JsValue> {
    api::prepare_register(req_json).map_err(to_js_err)
}

#[wasm_bindgen]
pub fn derive_login_keys(req_json: &str) -> Result<String, JsValue> {
    api::derive_login_keys(req_json).map_err(to_js_err)
}

#[wasm_bindgen]
pub fn unwrap_vault_key(req_json: &str) -> Result<String, JsValue> {
    api::unwrap_vault_key(req_json).map_err(to_js_err)
}

#[wasm_bindgen]
pub fn prepare_rotate_password(req_json: &str) -> Result<String, JsValue> {
    api::prepare_rotate_password(req_json).map_err(to_js_err)
}

#[wasm_bindgen]
pub fn derive_recovery_keys(req_json: &str) -> Result<String, JsValue> {
    api::derive_recovery_keys(req_json).map_err(to_js_err)
}

#[wasm_bindgen]
pub fn prepare_recovery_complete(req_json: &str) -> Result<String, JsValue> {
    api::prepare_recovery_complete(req_json).map_err(to_js_err)
}

#[wasm_bindgen]
pub fn prepare_rotate_recovery(req_json: &str) -> Result<String, JsValue> {
    api::prepare_rotate_recovery(req_json).map_err(to_js_err)
}

#[wasm_bindgen]
pub fn encrypt_record(req_json: &str) -> Result<String, JsValue> {
    api::encrypt_record(req_json).map_err(to_js_err)
}

#[wasm_bindgen]
pub fn decrypt_record(req_json: &str) -> Result<String, JsValue> {
    api::decrypt_record(req_json).map_err(to_js_err)
}

#[wasm_bindgen]
pub fn totp_generate(req_json: &str) -> Result<String, JsValue> {
    api::totp_generate(req_json).map_err(to_js_err)
}

#[wasm_bindgen]
pub fn totp_parse_uri(uri: &str) -> Result<String, JsValue> {
    api::totp_parse_uri(uri).map_err(to_js_err)
}

#[wasm_bindgen]
pub fn totp_build_uri(cfg_json: &str) -> Result<String, JsValue> {
    api::totp_build_uri(cfg_json).map_err(to_js_err)
}

#[wasm_bindgen]
pub fn generate_password(opts_json: &str) -> Result<String, JsValue> {
    api::generate_password(opts_json).map_err(to_js_err)
}

#[wasm_bindgen]
pub fn generate_passphrase(opts_json: &str) -> Result<String, JsValue> {
    api::generate_passphrase(opts_json).map_err(to_js_err)
}

#[wasm_bindgen]
pub fn audit_vault(req_json: &str) -> Result<String, JsValue> {
    api::audit_vault(req_json).map_err(to_js_err)
}

#[wasm_bindgen]
pub fn match_uri(req_json: &str) -> Result<String, JsValue> {
    api::match_uri(req_json).map_err(to_js_err)
}

#[wasm_bindgen]
pub fn find_matching_items(req_json: &str) -> Result<String, JsValue> {
    api::find_matching_items(req_json).map_err(to_js_err)
}

#[wasm_bindgen]
pub fn export_zvbak(req_json: &str) -> Result<String, JsValue> {
    api::export_zvbak(req_json).map_err(to_js_err)
}

#[wasm_bindgen]
pub fn import_zvbak(req_json: &str) -> Result<String, JsValue> {
    api::import_zvbak(req_json).map_err(to_js_err)
}

#[wasm_bindgen]
pub fn export_bitwarden_json(data_json: &str) -> Result<String, JsValue> {
    api::export_bitwarden_json(data_json).map_err(to_js_err)
}

#[wasm_bindgen]
pub fn import_bitwarden_json(json_str: &str) -> Result<String, JsValue> {
    api::import_bitwarden_json(json_str).map_err(to_js_err)
}

#[wasm_bindgen]
pub fn import_csv(csv_str: &str) -> Result<String, JsValue> {
    api::import_csv(csv_str).map_err(to_js_err)
}
