use data_encoding::BASE32_NOPAD;
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;
use zv_android_jni::android_uri::{is_valid_android_package_name, parse_android_app_uri};
use zv_android_jni::api;
use zv_android_jni::pin::{PinWrappedVaultKey, SensitivePin};
use zv_core::crypto::{
    derive_master_key, derive_master_subkeys, derive_recovery_subkeys, encrypt_with_nonce,
    format_recovery_key, AadContext, CipherEnvelope, KdfParams, KdfPolicy, MasterKey, RecoveryKey,
};
use zv_core::models::{ItemData, LoginUri, RecordScope, VaultItem};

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
    password: String,
    salt_hex: String,
    params: KdfParams,
    expected_master_key_hex: String,
}

#[derive(Deserialize)]
struct HkdfVector {
    master_key_hex: String,
    expected_server_auth_key_hex: String,
    expected_master_wrap_key_hex: String,
    recovery_key_hex: String,
    expected_recovery_auth_key_hex: String,
    expected_recovery_wrap_key_hex: String,
}

#[derive(Deserialize)]
struct RecoveryVector {
    recovery_key_hex: String,
    expected_formatted: String,
}

#[derive(Deserialize)]
struct VaultKeyWrapVector {
    user_id: Uuid,
    master_wrap_key_hex: String,
    vault_key_hex: String,
    nonce_hex: String,
    expected_aad: String,
    expected_envelope: CipherEnvelope,
}

#[derive(Deserialize)]
struct VaultRecordVector {
    user_id: Uuid,
    record_id: Uuid,
    scope: RecordScope,
    vault_key_hex: String,
    nonce_hex: String,
    plaintext: String,
    expected_aad: String,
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

fn unwrap_ok(raw: &str) -> Value {
    let parsed: Value = serde_json::from_str(raw).expect("响应必须是合法 JSON");
    assert_eq!(
        parsed["ok"],
        Value::Bool(true),
        "期望成功响应，实际返回: {raw}"
    );
    parsed["data"].clone()
}

fn unwrap_err(raw: &str) -> (String, String) {
    let parsed: Value = serde_json::from_str(raw).expect("错误响应必须是合法 JSON");
    assert_eq!(
        parsed["ok"],
        Value::Bool(false),
        "期望失败响应，实际返回: {raw}"
    );
    (
        parsed["error"]["code"]
            .as_str()
            .expect("错误码缺失")
            .to_string(),
        parsed["error"]["message"]
            .as_str()
            .expect("错误消息缺失")
            .to_string(),
    )
}

fn hex_to_array32(s: &str) -> [u8; 32] {
    let bytes = hex::decode(s).expect("有效 hex");
    bytes.try_into().expect("32 字节")
}

fn hex_to_array24(s: &str) -> [u8; 24] {
    let bytes = hex::decode(s).expect("有效 hex");
    bytes.try_into().expect("24 字节")
}

fn b64url(bytes: &[u8]) -> String {
    use zv_core::crypto::VaultKey;
    if bytes.len() == 32 {
        return VaultKey::from_slice(bytes).unwrap().to_base64url();
    }
    panic!("仅用于 32 字节密钥编码");
}

#[test]
fn golden_vectors_v1_end_to_end() {
    let raw_vectors = include_str!("../../../../crates/zv-core/tests/vectors/v1.json");
    let vecs: GoldenVectors = serde_json::from_str(raw_vectors).expect("解析 v1.json 黄金向量");

    // 1. KDF 生产参数黄金向量
    let salt = hex::decode(&vecs.kdf.salt_hex).unwrap();
    let master_key = derive_master_key(
        &vecs.kdf.password,
        &salt,
        &vecs.kdf.params,
        KdfPolicy::Production,
    )
    .expect("Argon2id 生产派生");
    assert_eq!(
        hex::encode(master_key.as_bytes()),
        vecs.kdf.expected_master_key_hex
    );

    // 2. HKDF 四组子密钥黄金向量
    let mk = MasterKey::from_slice(&hex_to_array32(&vecs.hkdf.master_key_hex)).unwrap();
    let (auth_k, wrap_k) = derive_master_subkeys(&mk).unwrap();
    assert_eq!(
        hex::encode(auth_k.as_bytes()),
        vecs.hkdf.expected_server_auth_key_hex
    );
    assert_eq!(
        hex::encode(wrap_k.as_bytes()),
        vecs.hkdf.expected_master_wrap_key_hex
    );

    let rk = RecoveryKey::from_slice(&hex_to_array32(&vecs.hkdf.recovery_key_hex)).unwrap();
    let (r_auth, r_wrap) = derive_recovery_subkeys(&rk).unwrap();
    assert_eq!(
        hex::encode(r_auth.as_bytes()),
        vecs.hkdf.expected_recovery_auth_key_hex
    );
    assert_eq!(
        hex::encode(r_wrap.as_bytes()),
        vecs.hkdf.expected_recovery_wrap_key_hex
    );

    // 3. RecoveryKey Crockford Base32 格式化与 JNI verify_recovery_key + derive_recovery_keys
    let rec_key =
        RecoveryKey::from_slice(&hex_to_array32(&vecs.recovery.recovery_key_hex)).unwrap();
    let formatted = format_recovery_key(&rec_key);
    assert_eq!(formatted, vecs.recovery.expected_formatted);

    let verify_ok = unwrap_ok(&api::verify_recovery_key(
        &json!({ "recovery_key": formatted }).to_string(),
    ));
    assert_eq!(verify_ok["valid"], json!(true));

    let rec_derived = unwrap_ok(&api::derive_recovery_keys(
        &json!({ "recovery_key": formatted }).to_string(),
    ));
    assert_eq!(
        rec_derived["recovery_auth_verifier"],
        json!(r_auth.to_base64url())
    );
    assert_eq!(
        rec_derived["recovery_wrap_key_b64"],
        json!(r_wrap.to_base64url())
    );

    // 4. VaultKey wrap 黄金向量与 JNI unwrap_vault_key 验证
    let wrap_aad = AadContext::MasterWrapVaultKey {
        user_id: vecs.vault_key_wrap.user_id,
    };
    assert_eq!(
        String::from_utf8(wrap_aad.to_bytes()).unwrap(),
        vecs.vault_key_wrap.expected_aad
    );
    let wrap_key_bytes = hex_to_array32(&vecs.vault_key_wrap.master_wrap_key_hex);
    let vault_key_bytes = hex_to_array32(&vecs.vault_key_wrap.vault_key_hex);
    let wrap_nonce = hex_to_array24(&vecs.vault_key_wrap.nonce_hex);
    let wrap_env =
        encrypt_with_nonce(&wrap_key_bytes, &wrap_nonce, &vault_key_bytes, &wrap_aad).unwrap();
    assert_eq!(wrap_env, vecs.vault_key_wrap.expected_envelope);

    let unwrapped = unwrap_ok(&api::unwrap_vault_key(
        &json!({
            "user_id": vecs.vault_key_wrap.user_id,
            "wrap_key_b64": b64url(&wrap_key_bytes),
            "envelope": vecs.vault_key_wrap.expected_envelope,
            "is_recovery": false
        })
        .to_string(),
    ));
    assert_eq!(unwrapped["vault_key_b64"], json!(b64url(&vault_key_bytes)));

    // 5. VaultRecord 黄金向量：JNI decrypt_record 解密与 AAD 篡改拒绝
    let rec_aad = AadContext::VaultRecord {
        user_id: vecs.vault_record.user_id,
        record_id: vecs.vault_record.record_id,
        scope: vecs.vault_record.scope,
    };
    assert_eq!(
        String::from_utf8(rec_aad.to_bytes()).unwrap(),
        vecs.vault_record.expected_aad
    );
    let rec_vk_bytes = hex_to_array32(&vecs.vault_record.vault_key_hex);
    let rec_nonce = hex_to_array24(&vecs.vault_record.nonce_hex);
    let rec_env = encrypt_with_nonce(
        &rec_vk_bytes,
        &rec_nonce,
        vecs.vault_record.plaintext.as_bytes(),
        &rec_aad,
    )
    .unwrap();
    assert_eq!(rec_env, vecs.vault_record.expected_envelope);

    let decrypted = unwrap_ok(&api::decrypt_record(
        &json!({
            "vault_key_b64": b64url(&rec_vk_bytes),
            "user_id": vecs.vault_record.user_id,
            "record_id": vecs.vault_record.record_id,
            "record_scope": vecs.vault_record.scope,
            "envelope": vecs.vault_record.expected_envelope
        })
        .to_string(),
    ));
    assert_eq!(decrypted["title"], json!("GitHub"));
    assert_eq!(decrypted["secret"], json!("token-xyz"));

    // 篡改 record_id 触发 AAD 校验失败
    let (err_code, _) = unwrap_err(&api::decrypt_record(
        &json!({
            "vault_key_b64": b64url(&rec_vk_bytes),
            "user_id": vecs.vault_record.user_id,
            "record_id": Uuid::new_v4(),
            "record_scope": vecs.vault_record.scope,
            "envelope": vecs.vault_record.expected_envelope
        })
        .to_string(),
    ));
    assert_eq!(err_code, "CRYPTO_ERROR");

    // 6. RFC 6238 全部 12 组 TOTP 黄金向量（通过 JNI totp_generate 接口验证）
    for tv in &vecs.totp_rfc6238 {
        let secret_b32 = BASE32_NOPAD.encode(tv.secret_ascii.as_bytes());
        let uri = format!(
            "otpauth://totp/ZeroVault:test?secret={secret_b32}&algorithm={}&digits={}&period={}",
            tv.algorithm.to_uppercase(),
            tv.digits,
            tv.period
        );
        let code_data = unwrap_ok(&api::totp_generate(
            &json!({ "input": uri, "unix_secs": tv.unix_secs }).to_string(),
        ));
        assert_eq!(
            code_data["code"].as_str().unwrap(),
            tv.expected,
            "TOTP 向量不匹配: alg={} ts={}",
            tv.algorithm,
            tv.unix_secs
        );
    }
}

#[test]
fn full_crypto_and_pin_lifecycle() {
    // 注册准备（生产 Argon2id 参数）
    let reg = unwrap_ok(&api::prepare_register(
        &json!({
            "email": "  Alice@Example.COM ",
            "master_password": "Correct-Horse-Battery-Staple-2026!"
        })
        .to_string(),
    ));
    let bundle = &reg["bundle"];
    assert_eq!(bundle["email"], json!("alice@example.com"));
    let user_id: Uuid = serde_json::from_value(bundle["user_id"].clone()).unwrap();
    let vault_key_b64 = reg["vault_key_b64"].as_str().unwrap().to_string();
    let recovery_key = reg["recovery_key_formatted"].as_str().unwrap().to_string();

    // 登录密钥派生 + VaultKey 解封
    let login = unwrap_ok(&api::derive_login_keys(
        &json!({
            "master_password": "Correct-Horse-Battery-Staple-2026!",
            "kdf_salt": bundle["kdf_salt"],
            "kdf": bundle["kdf"]
        })
        .to_string(),
    ));
    assert_eq!(login["auth_verifier"], bundle["auth_verifier"]);

    let unwrapped = unwrap_ok(&api::unwrap_vault_key(
        &json!({
            "user_id": user_id,
            "wrap_key_b64": login["master_wrap_key_b64"],
            "envelope": bundle["master_wrapped_vault_key"]
        })
        .to_string(),
    ));
    assert_eq!(unwrapped["vault_key_b64"], json!(vault_key_b64));

    // 记录加解密
    let record_id = Uuid::new_v4();
    let enc = unwrap_ok(&api::encrypt_record(
        &json!({
            "vault_key_b64": vault_key_b64,
            "user_id": user_id,
            "record_id": record_id,
            "record_scope": "item",
            "data": { "id": record_id, "name": "GitHub" }
        })
        .to_string(),
    ));
    let dec = unwrap_ok(&api::decrypt_record(
        &json!({
            "vault_key_b64": vault_key_b64,
            "user_id": user_id,
            "record_id": record_id,
            "record_scope": "item",
            "envelope": enc
        })
        .to_string(),
    ));
    assert_eq!(dec["name"], json!("GitHub"));

    // 本地 PIN 封装/解封（含跨设备 AAD 校验、错误 PIN 拒绝、短 PIN 拒绝、Debug 脱敏）
    let device_id = Uuid::new_v4();
    let wrapped_pin_val = unwrap_ok(&api::wrap_vault_key_with_pin(
        &json!({
            "user_id": user_id,
            "device_id": device_id,
            "vault_key_b64": vault_key_b64,
            "pin": "849201"
        })
        .to_string(),
    ));
    let wrapped_pin_struct: PinWrappedVaultKey =
        serde_json::from_value(wrapped_pin_val.clone()).unwrap();
    let debug_str = format!("{wrapped_pin_struct:?}");
    assert!(debug_str.contains("[REDACTED]"));
    let pin_debug = format!("{:?}", SensitivePin::new("849201".to_string()));
    assert!(!pin_debug.contains("849201"));

    let pin_ok = unwrap_ok(&api::unwrap_vault_key_with_pin(
        &json!({
            "user_id": user_id,
            "device_id": device_id,
            "pin": "849201",
            "wrapped": wrapped_pin_val
        })
        .to_string(),
    ));
    assert_eq!(pin_ok["vault_key_b64"], json!(vault_key_b64));

    // 错误 PIN 必须拒绝
    let (wrong_pin_code, _) = unwrap_err(&api::unwrap_vault_key_with_pin(
        &json!({
            "user_id": user_id,
            "device_id": device_id,
            "pin": "000000",
            "wrapped": wrapped_pin_val
        })
        .to_string(),
    ));
    assert_eq!(wrong_pin_code, "CRYPTO_ERROR");

    // 跨设备重放（修改 device_id）必须因 AAD 不匹配拒绝
    let (replay_code, _) = unwrap_err(&api::unwrap_vault_key_with_pin(
        &json!({
            "user_id": user_id,
            "device_id": Uuid::new_v4(),
            "pin": "849201",
            "wrapped": wrapped_pin_val
        })
        .to_string(),
    ));
    assert_eq!(replay_code, "CRYPTO_ERROR");

    // 非法 PIN 格式拒绝（不足 6 位或含字母）
    let (short_pin_code, _) = unwrap_err(&api::wrap_vault_key_with_pin(
        &json!({
            "user_id": user_id,
            "device_id": device_id,
            "vault_key_b64": vault_key_b64,
            "pin": "12345"
        })
        .to_string(),
    ));
    assert_eq!(short_pin_code, "INVALID_INPUT");

    // 改密重封装
    let rotated = unwrap_ok(&api::prepare_rotate_password(
        &json!({
            "user_id": user_id,
            "vault_key_b64": vault_key_b64,
            "old_auth_verifier": login["auth_verifier"],
            "new_master_password": "Brand-New-Strong-Master-Password-99!"
        })
        .to_string(),
    ));
    assert_eq!(rotated["old_auth_verifier"], login["auth_verifier"]);

    // 恢复码重置（并轮换恢复码）
    let recovered = unwrap_ok(&api::prepare_recovery_complete(
        &json!({
            "user_id": user_id,
            "recovery_key": recovery_key,
            "recovery_wrapped_vault_key": bundle["recovery_wrapped_vault_key"],
            "new_master_password": "Recovered-Master-Password-2026!",
            "rotate_recovery_key": true
        })
        .to_string(),
    ));
    assert_eq!(recovered["vault_key_b64"], json!(vault_key_b64));
    assert!(recovered["new_recovery_key_formatted"]
        .as_str()
        .unwrap()
        .starts_with("ZV1-"));
}

#[test]
fn uri_matching_enforces_https_no_downgrade_and_android_app_exact_match() {
    // 1. HTTPS 凭据绝不降级匹配 HTTP
    let downgraded = unwrap_ok(&api::match_uri(
        &json!({
            "stored_uri": "https://github.com/login",
            "target_url": "http://github.com/login",
            "match_mode": "domain"
        })
        .to_string(),
    ));
    assert_eq!(downgraded["matched"], json!(false));

    // 2. HTTPS 凭据正常匹配子域（Mozilla PSL）
    let sub_ok = unwrap_ok(&api::match_uri(
        &json!({
            "stored_uri": "https://github.com",
            "target_url": "https://gist.github.com/login",
            "match_mode": "domain"
        })
        .to_string(),
    ));
    assert_eq!(sub_ok["matched"], json!(true));

    // 3. Mozilla PSL 多租户后缀隔离（github.io 不同子域不可互匹配）
    let psl_isolated = unwrap_ok(&api::match_uri(
        &json!({
            "stored_uri": "https://alice.github.io",
            "target_url": "https://evil.github.io",
            "match_mode": "domain"
        })
        .to_string(),
    ));
    assert_eq!(psl_isolated["matched"], json!(false));

    // 4. Android 原生包名精确匹配并保留大小写
    assert!(is_valid_android_package_name("com.github.android"));
    assert!(!is_valid_android_package_name("localhost"));
    assert!(!is_valid_android_package_name("com..evil"));
    assert_eq!(
        parse_android_app_uri("androidapp://Com.GitHub.Android"),
        Some("Com.GitHub.Android".to_string())
    );
    assert_eq!(
        parse_android_app_uri("androidapp://com.github.android/path"),
        None
    );

    let app_ok = unwrap_ok(&api::match_uri(
        &json!({
            "stored_uri": "androidapp://com.github.android",
            "target_url": "androidapp://com.github.android",
            "match_mode": "domain"
        })
        .to_string(),
    ));
    assert_eq!(app_ok["matched"], json!(true));

    // 5. 阻止 Android 包名前缀欺骗（com.bank 绝不匹配 com.bank.evil）
    let app_prefix_attack = unwrap_ok(&api::match_uri(
        &json!({
            "stored_uri": "androidapp://com.bank.app",
            "target_url": "androidapp://com.bank.app.evil",
            "match_mode": "starts_with"
        })
        .to_string(),
    ));
    assert_eq!(app_prefix_attack["matched"], json!(false));

    for (stored, target, mode) in [
        (".*", "androidapp://com.bank.app", "regex"),
        ("https?://example.com", "http://example.com", "regex"),
        (
            "androidapp://Com.Bank.App",
            "androidapp://com.bank.app",
            "domain",
        ),
        ("测试🧪资源", "androidapp://com.bank.app", "regex"),
    ] {
        let output = unwrap_ok(&api::match_uri(
            &json!({ "stored_uri": stored, "target_url": target, "match_mode": mode }).to_string(),
        ));
        assert_eq!(output["matched"], json!(false));
    }

    // 6. 阻止 androidapp:// 与 https:// 跨协议匹配
    let cross_scheme = unwrap_ok(&api::match_uri(
        &json!({
            "stored_uri": "https://com.github.android",
            "target_url": "androidapp://com.github.android",
            "match_mode": "domain"
        })
        .to_string(),
    ));
    assert_eq!(cross_scheme["matched"], json!(false));

    // 7. find_matching_items 同时支持网页与 androidapp:// 并过滤软删除条目
    let now = chrono::Utc::now();
    let app_item = VaultItem::new(
        "GitHub App",
        ItemData::Login {
            username: Some("alice".into()),
            password: Some("s3cr3t!".into()),
            uris: vec![LoginUri {
                uri: "androidapp://com.github.android".into(),
                match_mode: None,
            }],
            totp: None,
            password_history: vec![],
        },
        now,
    );
    let mut deleted_item = VaultItem::new(
        "已删除条目",
        ItemData::Login {
            username: Some("deleted".into()),
            password: Some("old".into()),
            uris: vec![LoginUri {
                uri: "androidapp://com.github.android".into(),
                match_mode: None,
            }],
            totp: None,
            password_history: vec![],
        },
        now,
    );
    deleted_item.deleted_at = Some(now);

    let matched = unwrap_ok(&api::find_matching_items(
        &json!({
            "items": [app_item, deleted_item],
            "target_url": "androidapp://com.github.android"
        })
        .to_string(),
    ));
    assert_eq!(matched.as_array().unwrap().len(), 1);
    assert_eq!(matched[0]["name"], json!("GitHub App"));
}

#[test]
fn generator_audit_totp_transfer_and_error_boundaries() {
    // 密码与助记词生成
    let pw = unwrap_ok(&api::generate_password(""));
    assert_eq!(pw["password"].as_str().unwrap().len(), 20);
    let pp = unwrap_ok(&api::generate_passphrase(""));
    assert!(pp["entropy_bits"].as_f64().unwrap() >= 60.0);

    // TOTP URI 解析与重建
    let parsed_totp = unwrap_ok(&api::totp_parse_uri(
        "otpauth://totp/ZeroVault:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=ZeroVault",
    ));
    assert_eq!(parsed_totp["issuer"], json!("ZeroVault"));
    let rebuilt = unwrap_ok(&api::totp_build_uri(&parsed_totp.to_string()));
    assert!(rebuilt["uri"]
        .as_str()
        .unwrap()
        .starts_with("otpauth://totp/"));

    // 审计与导入导出（.zvbak / Bitwarden JSON / CSV）
    let now = chrono::Utc::now();
    let weak_item = VaultItem::new(
        "测试弱口令",
        ItemData::Login {
            username: Some("bob".into()),
            password: Some("123456".into()),
            uris: vec![LoginUri {
                uri: "https://example.com".into(),
                match_mode: None,
            }],
            totp: None,
            password_history: vec![],
        },
        now,
    );
    let audit = unwrap_ok(&api::audit_vault(
        &json!({
            "items": [weak_item],
            "current_year": 2026,
            "current_month": 12
        })
        .to_string(),
    ));
    assert_eq!(audit["weak_passwords"].as_array().unwrap().len(), 1);

    let export_data = json!({
        "exported_at": now,
        "folders": [],
        "items": [weak_item]
    });
    let zvbak = unwrap_ok(&api::export_zvbak(
        &json!({
            "data": export_data,
            "backup_password": "Backup-Secret-Passphrase-2026!"
        })
        .to_string(),
    ));
    let imported_zvbak = unwrap_ok(&api::import_zvbak(
        &json!({
            "zvbak_json": zvbak["zvbak_json"],
            "backup_password": "Backup-Secret-Passphrase-2026!"
        })
        .to_string(),
    ));
    assert_eq!(imported_zvbak["items"].as_array().unwrap().len(), 1);

    let bw = unwrap_ok(&api::export_bitwarden_json(&export_data.to_string()));
    let imported_bw = unwrap_ok(&api::import_bitwarden_json(
        bw["bitwarden_json"].as_str().unwrap(),
    ));
    assert_eq!(imported_bw["items"].as_array().unwrap().len(), 1);

    let csv_imported = unwrap_ok(&api::import_csv(
        "name,url,username,password,note\nGitHub,https://github.com,alice,  pw_with_space  ,hi\n",
    ));
    assert_eq!(
        csv_imported["items"][0]["data"]["password"],
        json!("  pw_with_space  ")
    );

    // 边界错误处理：非法 JSON 与生产策略拒绝过弱 KDF 参数
    let (bad_json_code, _) = unwrap_err(&api::prepare_register("{not-valid-json"));
    assert_eq!(bad_json_code, "SERIALIZATION_ERROR");

    let (weak_kdf_code, _) = unwrap_err(&api::prepare_register(
        &json!({
            "email": "alice@example.com",
            "master_password": "Correct-Horse-Battery-Staple!",
            "kdf": {
                "algorithm": "argon2id",
                "version": 19,
                "m_cost_kib": 1024,
                "t_cost": 1,
                "p_cost": 1
            }
        })
        .to_string(),
    ));
    assert_eq!(weak_kdf_code, "INVALID_KDF_PARAMS");
}
