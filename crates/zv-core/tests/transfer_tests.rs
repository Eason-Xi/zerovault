use chrono::Utc;
use zv_core::crypto::{KdfParams, KdfPolicy};
use zv_core::models::{
    CustomField, CustomFieldType, EnvEntry, Folder, ItemData, LoginUri, PasswordHistoryEntry,
    UriMatchMode, VaultItem,
};
use zv_core::transfer::{
    export_bitwarden_json, export_zvbak, import_bitwarden_json, import_csv, import_zvbak,
    VaultExportData,
};

#[test]
fn zvbak_roundtrip_and_tamper_rejection() {
    let now = Utc::now();
    let folder = Folder::new("Work", now);
    let mut item = VaultItem::new(
        "AWS Root",
        ItemData::ApiKey {
            service: Some("aws".into()),
            env: vec![EnvEntry {
                key: "AWS_ACCESS_KEY_ID".into(),
                value: "AKIAIOSFODNN7EXAMPLE".into(),
                description: None,
            }],
        },
        now,
    );
    item.folder_id = Some(folder.id);

    let data = VaultExportData {
        exported_at: now,
        folders: vec![folder],
        items: vec![item],
    };

    let zvbak = export_zvbak(
        &data,
        "BackupPass#2026",
        KdfParams::default_test_fast(),
        KdfPolicy::TestFast,
    )
    .expect("导出 .zvbak 失败");

    // 正确密码可还原
    let restored = import_zvbak(&zvbak, "BackupPass#2026", KdfPolicy::TestFast).unwrap();
    assert_eq!(restored.folders.len(), 1);
    assert_eq!(restored.items.len(), 1);
    assert_eq!(restored.items[0].name, "AWS Root");

    // 错误密码必须报错
    assert!(import_zvbak(&zvbak, "WrongPass", KdfPolicy::TestFast).is_err());

    // 篡改 kdf_salt 导致 AAD 校验失败
    let mut parsed: serde_json::Value = serde_json::from_str(&zvbak).unwrap();
    parsed["kdf_salt"] = serde_json::Value::String("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into());
    assert!(import_zvbak(&parsed.to_string(), "BackupPass#2026", KdfPolicy::TestFast).is_err());
}

#[test]
fn bitwarden_json_roundtrip_preserves_types() {
    let now = Utc::now();
    let folder = Folder::new("Dev", now);

    let mut login = VaultItem::new(
        "GitLab",
        ItemData::Login {
            username: Some("dev".into()),
            password: Some("P@ss1234!".into()),
            uris: vec![LoginUri {
                uri: "https://gitlab.com".into(),
                match_mode: Some(UriMatchMode::Domain),
            }],
            totp: Some("JBSWY3DPEHPK3PXP".into()),
            password_history: vec![PasswordHistoryEntry {
                password: "OldPassword".into(),
                changed_at: now,
            }],
        },
        now,
    );
    login.folder_id = Some(folder.id);
    login.favorite = true;
    login.custom_fields.push(CustomField {
        name: "pin".into(),
        value: "9988".into(),
        field_type: CustomFieldType::Hidden,
    });

    let note = VaultItem::new(
        "Recovery Hints",
        ItemData::SecureNote {
            content: "Safe is behind bookshelf".into(),
        },
        now,
    );
    let card = VaultItem::new(
        "Corp Card",
        ItemData::Card {
            cardholder_name: Some("Bob".into()),
            number: Some("4242424242424242".into()),
            brand: Some("Visa".into()),
            exp_month: Some("12".into()),
            exp_year: Some("2028".into()),
            code: Some("999".into()),
        },
        now,
    );
    let identity = VaultItem::new(
        "Passport",
        ItemData::Identity {
            title: Some("Mr".into()),
            first_name: Some("Bob".into()),
            middle_name: None,
            last_name: Some("Smith".into()),
            username: None,
            company: Some("Acme".into()),
            email: Some("bob@acme.com".into()),
            phone: None,
            address1: None,
            address2: None,
            city: None,
            state: None,
            postal_code: None,
            country: Some("US".into()),
            ssn: None,
            passport_number: Some("P1234567".into()),
            license_number: None,
        },
        now,
    );

    let export_data = VaultExportData {
        exported_at: now,
        folders: vec![folder],
        items: vec![login, note, card, identity],
    };

    let json = export_bitwarden_json(&export_data).unwrap();
    let imported = import_bitwarden_json(&json).unwrap();

    assert_eq!(imported.folders.len(), 1);
    assert_eq!(imported.folders[0].name, "Dev");
    assert_eq!(imported.items.len(), 4);
    assert_eq!(imported.items[0].name, "GitLab");
    assert!(imported.items[0].favorite);
    assert_eq!(imported.items[0].folder_id, Some(imported.folders[0].id));
}

#[test]
fn csv_import_supports_chrome_and_bitwarden_formats() {
    let chrome_csv = "\
name,url,username,password,note
Example,https://example.com,alice,pw123,my note
";
    let res1 = import_csv(chrome_csv).unwrap();
    assert_eq!(res1.items.len(), 1);
    assert_eq!(res1.items[0].name, "Example");

    let bw_csv = "\
folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp
Work,1,login,Jira,ticket tracker,env: prod,0,https://jira.example.com,bob,secret99,JBSWY3DPEHPK3PXP
Personal,0,note,WiFi,SSID: HomeNet,,,,,,,
";
    let res2 = import_csv(bw_csv).unwrap();
    assert_eq!(res2.folders.len(), 2);
    assert_eq!(res2.items.len(), 2);
    assert!(res2.items[0].favorite);
    assert!(matches!(res2.items[1].data, ItemData::SecureNote { .. }));
}

#[test]
fn bitwarden_filters_deleted_regenerates_uuids_and_preserves_csv_spaces() {
    let now = Utc::now();
    let active = VaultItem::new(
        "ActiveKey",
        ItemData::ApiKey {
            service: None, // 无 service 的 ApiKey 也应能往返还原为 ApiKey
            env: vec![EnvEntry {
                key: "SECRET_KEY".into(),
                value: "val-123".into(),
                description: None,
            }],
        },
        now,
    );
    let original_id = active.id;
    let mut deleted = VaultItem::new(
        "DeletedLogin",
        ItemData::Login {
            username: Some("u".into()),
            password: Some("secret_should_not_export".into()),
            uris: vec![],
            totp: None,
            password_history: vec![],
        },
        now,
    );
    deleted.deleted_at = Some(now);

    let data = VaultExportData {
        exported_at: now,
        folders: vec![],
        items: vec![active, deleted],
    };

    // AUD-08: 导出 Bitwarden JSON 过滤软删除条目
    let exported = export_bitwarden_json(&data).unwrap();
    assert!(!exported.contains("DeletedLogin"));
    assert!(!exported.contains("secret_should_not_export"));

    // AUD-19: 重新生成 UUID 防撞车 + 无 service 的 ApiKey 正确还原
    let imported = import_bitwarden_json(&exported).unwrap();
    assert_eq!(imported.items.len(), 1);
    assert_ne!(imported.items[0].id, original_id);
    assert!(matches!(
        &imported.items[0].data,
        ItemData::ApiKey { service: None, env } if env.len() == 1 && env[0].key == "SECRET_KEY"
    ));

    // AUD-19: CSV 保留密码首尾空白
    let csv_spaces = "name,url,username,password,note\nSpacePw,https://example.com,alice,\"  pass with spaces  \",  note  \n";
    let imp_csv = import_csv(csv_spaces).unwrap();
    match &imp_csv.items[0].data {
        ItemData::Login { password, .. } => {
            assert_eq!(password.as_deref(), Some("  pass with spaces  "));
        }
        _ => panic!("expected Login"),
    }
}
