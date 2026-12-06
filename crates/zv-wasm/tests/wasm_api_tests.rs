use chrono::Utc;
use serde_json::{json, Value};
use zv_core::crypto::{KdfParams, KdfPolicy};
use zv_core::models::{ItemData, LoginUri, VaultItem};
use zv_wasm::api;

#[test]
fn wasm_api_full_crypto_and_business_flow() {
    let kdf = KdfParams::default_test_fast();

    // 1. 注册准备
    let reg_json = api::prepare_register_with_policy(
        &json!({
            "email": "WasmUser@Example.COM",
            "master_password": "WasmMaster#Password1",
            "kdf": kdf
        })
        .to_string(),
        KdfPolicy::TestFast,
    )
    .expect("prepare_register 失败");
    let reg: Value = serde_json::from_str(&reg_json).unwrap();
    let user_id = reg["bundle"]["user_id"].as_str().unwrap();
    let vault_key_b64 = reg["vault_key_b64"].as_str().unwrap();
    let recovery_key = reg["recovery_key_formatted"].as_str().unwrap();

    // 2. 登录派生与解封
    let login_json = api::derive_login_keys_with_policy(
        &json!({
            "master_password": "WasmMaster#Password1",
            "kdf_salt": reg["bundle"]["kdf_salt"],
            "kdf": reg["bundle"]["kdf"]
        })
        .to_string(),
        KdfPolicy::TestFast,
    )
    .unwrap();
    let login: Value = serde_json::from_str(&login_json).unwrap();
    assert_eq!(login["auth_verifier"], reg["bundle"]["auth_verifier"]);

    let unwrapped_json = api::unwrap_vault_key(
        &json!({
            "user_id": user_id,
            "wrap_key_b64": login["master_wrap_key_b64"],
            "envelope": reg["bundle"]["master_wrapped_vault_key"],
            "is_recovery": false
        })
        .to_string(),
    )
    .unwrap();
    let unwrapped: Value = serde_json::from_str(&unwrapped_json).unwrap();
    assert_eq!(unwrapped["vault_key_b64"], vault_key_b64);

    // 3. 加密/解密记录
    let item = VaultItem::new(
        "ExampleApp",
        ItemData::Login {
            username: Some("alice".into()),
            password: Some("password".into()),
            uris: vec![LoginUri {
                uri: "https://example.com/login".into(),
                match_mode: None,
            }],
            totp: Some("JBSWY3DPEHPK3PXP".into()),
            password_history: Vec::new(),
        },
        Utc::now(),
    );
    let enc_json = api::encrypt_record(
        &json!({
            "vault_key_b64": vault_key_b64,
            "user_id": user_id,
            "record_id": item.id,
            "record_scope": "item",
            "data": item
        })
        .to_string(),
    )
    .unwrap();
    let env: Value = serde_json::from_str(&enc_json).unwrap();
    let dec_json = api::decrypt_record(
        &json!({
            "vault_key_b64": vault_key_b64,
            "user_id": user_id,
            "record_id": item.id,
            "record_scope": "item",
            "envelope": env
        })
        .to_string(),
    )
    .unwrap();
    let dec_item: VaultItem = serde_json::from_str(&dec_json).unwrap();
    assert_eq!(dec_item.id, item.id);

    // 4. 改密 & 恢复码链路
    let rot_json = api::prepare_rotate_password_with_policy(
        &json!({
            "user_id": user_id,
            "vault_key_b64": vault_key_b64,
            "old_auth_verifier": login["auth_verifier"],
            "new_master_password": "WasmMaster#Password2",
            "new_kdf": kdf
        })
        .to_string(),
        KdfPolicy::TestFast,
    )
    .unwrap();
    let rot: Value = serde_json::from_str(&rot_json).unwrap();
    assert_eq!(rot["old_auth_verifier"], login["auth_verifier"]);

    let rec_keys_json =
        api::derive_recovery_keys(&json!({ "recovery_key": recovery_key }).to_string()).unwrap();
    let rec_keys: Value = serde_json::from_str(&rec_keys_json).unwrap();
    assert_eq!(
        rec_keys["recovery_auth_verifier"],
        reg["bundle"]["recovery_auth_verifier"]
    );

    let rec_comp_json = api::prepare_recovery_complete_with_policy(
        &json!({
            "user_id": user_id,
            "recovery_key": recovery_key,
            "recovery_wrapped_vault_key": reg["bundle"]["recovery_wrapped_vault_key"],
            "new_master_password": "WasmMaster#Password3",
            "new_kdf": kdf
        })
        .to_string(),
        KdfPolicy::TestFast,
    )
    .unwrap();
    let rec_comp: Value = serde_json::from_str(&rec_comp_json).unwrap();
    assert_eq!(rec_comp["vault_key_b64"], vault_key_b64);

    // 5. TOTP、生成器、审计、URI 匹配、导入导出
    let otp_json = api::totp_generate(
        &json!({
            "input": "JBSWY3DPEHPK3PXP",
            "unix_secs": 59
        })
        .to_string(),
    )
    .unwrap();
    let otp: Value = serde_json::from_str(&otp_json).unwrap();
    assert_eq!(otp["code"].as_str().unwrap().len(), 6);

    let uri = api::totp_build_uri(
        &api::totp_parse_uri("otpauth://totp/Acme:bob?secret=JBSWY3DPEHPK3PXP&issuer=Acme")
            .unwrap(),
    )
    .unwrap();
    assert!(uri.starts_with("otpauth://totp/"));

    let pw: Value =
        serde_json::from_str(&api::generate_password(r#"{"length":16}"#).unwrap()).unwrap();
    assert_eq!(pw["password"].as_str().unwrap().len(), 16);

    let pp: Value = serde_json::from_str(&api::generate_passphrase("").unwrap()).unwrap();
    assert!(pp["entropy_bits"].as_f64().unwrap() >= 66.0);

    let matched: Value = serde_json::from_str(
        &api::match_uri(
            &json!({
                "stored_uri": "https://example.com",
                "target_url": "https://app.example.com/auth",
                "match_mode": "domain"
            })
            .to_string(),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(matched["matched"], Value::Bool(true));

    let items_matched: Value = serde_json::from_str(
        &api::find_matching_items(
            &json!({
                "items": [&item],
                "target_url": "https://sub.example.com"
            })
            .to_string(),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(items_matched.as_array().unwrap().len(), 1);

    let audit: Value = serde_json::from_str(
        &api::audit_vault(
            &json!({
                "items": [&item],
                "current_year": 2026,
                "current_month": 12
            })
            .to_string(),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(audit["weak_passwords"].as_array().unwrap().len(), 1);

    let export_data = json!({
        "exported_at": Utc::now(),
        "folders": [],
        "items": [item]
    });
    let zvbak = api::export_zvbak_with_policy(
        &json!({
            "data": export_data,
            "backup_password": "BakPassword123",
            "kdf": kdf
        })
        .to_string(),
        KdfPolicy::TestFast,
    )
    .unwrap();
    let restored: Value = serde_json::from_str(
        &api::import_zvbak_with_policy(
            &json!({
                "zvbak_json": zvbak,
                "backup_password": "BakPassword123"
            })
            .to_string(),
            KdfPolicy::TestFast,
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(restored["items"].as_array().unwrap().len(), 1);

    let bw = api::export_bitwarden_json(&export_data.to_string()).unwrap();
    let bw_imp: Value = serde_json::from_str(&api::import_bitwarden_json(&bw).unwrap()).unwrap();
    assert_eq!(bw_imp["items"].as_array().unwrap().len(), 1);

    let csv_imp: Value = serde_json::from_str(
        &api::import_csv("name,url,username,password,note\nTest,https://a.com,u,p,n\n").unwrap(),
    )
    .unwrap();
    assert_eq!(csv_imp["items"].as_array().unwrap().len(), 1);
}
