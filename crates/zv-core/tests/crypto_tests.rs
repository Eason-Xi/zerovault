use chrono::Utc;
use uuid::Uuid;
use zv_core::crypto::{
    canonicalize_email, decrypt_vault_record, derive_login_material, derive_master_key,
    encrypt_vault_record, format_recovery_key, parse_recovery_key, prepare_registration,
    recover_and_reset_password, rotate_master_password, unwrap_vault_key_with_master,
    unwrap_vault_key_with_recovery, KdfParams, KdfPolicy, MasterKey, RecoveryKey, VaultKey,
};
use zv_core::models::{ItemData, LoginUri, RecordScope, VaultItem};

#[test]
fn production_kdf_enforces_minimum_bounds() {
    let weak = KdfParams {
        algorithm: "argon2id".into(),
        version: 19,
        m_cost_kib: 1024,
        t_cost: 1,
        p_cost: 1,
    };
    assert!(weak.validate(KdfPolicy::Production).is_err());
    assert!(derive_master_key("Password123!", &[7u8; 32], &weak, KdfPolicy::Production).is_err());

    let prod = KdfParams::default_production();
    assert!(prod.validate(KdfPolicy::Production).is_ok());
    let mk = derive_master_key("Password123!", &[9u8; 32], &prod, KdfPolicy::Production)
        .expect("生产默认参数 KDF 应成功");
    assert_ne!(mk.as_bytes(), &[0u8; 32]);
}

#[test]
fn debug_formatting_redacts_all_secret_keys() {
    let mk = MasterKey::from_bytes([0xAB; 32]);
    let rk = RecoveryKey::from_bytes([0xCD; 32]);
    let vk = VaultKey::from_bytes([0xEF; 32]);

    let mk_dbg = format!("{mk:?}");
    let rk_dbg = format!("{rk:?}");
    let vk_dbg = format!("{vk:?}");

    assert!(mk_dbg.contains("[REDACTED]"));
    assert!(rk_dbg.contains("[REDACTED]"));
    assert!(vk_dbg.contains("[REDACTED]"));
    assert!(!mk_dbg.contains("171"));
    assert!(!rk_dbg.contains("205"));
    assert!(!vk_dbg.contains("239"));
}

#[test]
fn registration_login_rotate_and_recovery_preserve_vault_data() {
    let kdf = KdfParams::default_test_fast();
    let policy = KdfPolicy::TestFast;

    let reg = prepare_registration("  Alice@Example.COM ", "Master#Pass1", kdf.clone(), policy)
        .expect("注册准备失败");
    assert_eq!(reg.bundle.email, "alice@example.com");

    // 写入一条密码库条目并用原 VaultKey 加密
    let now = Utc::now();
    let item = VaultItem::new(
        "GitHub",
        ItemData::Login {
            username: Some("alice".into()),
            password: Some("SuperSecretGH!".into()),
            uris: vec![LoginUri {
                uri: "https://github.com/login".into(),
                match_mode: None,
            }],
            totp: None,
            password_history: Vec::new(),
        },
        now,
    );
    let env = encrypt_vault_record(
        &reg.vault_key,
        reg.bundle.user_id,
        item.id,
        RecordScope::Item,
        &item,
    )
    .expect("记录加密失败");

    // 错误密码无法解封 VaultKey
    let bad_login =
        derive_login_material("WrongPass!", &reg.bundle.kdf_salt, &reg.bundle.kdf, policy).unwrap();
    assert_ne!(bad_login.auth_verifier, reg.bundle.auth_verifier);
    assert!(unwrap_vault_key_with_master(
        reg.bundle.user_id,
        &bad_login.master_wrap_key,
        &reg.bundle.master_wrapped_vault_key,
    )
    .is_err());

    // 正确密码可登录解封并读取原条目
    let login =
        derive_login_material("Master#Pass1", &reg.bundle.kdf_salt, &reg.bundle.kdf, policy).unwrap();
    assert_eq!(login.auth_verifier, reg.bundle.auth_verifier);
    let vk1 = unwrap_vault_key_with_master(
        reg.bundle.user_id,
        &login.master_wrap_key,
        &reg.bundle.master_wrapped_vault_key,
    )
    .unwrap();
    assert_eq!(vk1.as_bytes(), reg.vault_key.as_bytes());
    let dec1: VaultItem =
        decrypt_vault_record(&vk1, reg.bundle.user_id, item.id, RecordScope::Item, &env).unwrap();
    assert_eq!(dec1, item);

    // 篡改密文或 AAD 必然报错
    let mut bad_env = env.clone();
    bad_env.ct.push('A');
    assert!(decrypt_vault_record::<VaultItem>(
        &vk1,
        reg.bundle.user_id,
        item.id,
        RecordScope::Item,
        &bad_env
    )
    .is_err());
    assert!(decrypt_vault_record::<VaultItem>(
        &vk1,
        Uuid::new_v4(),
        item.id,
        RecordScope::Item,
        &env
    )
    .is_err());

    // 改主密码后：旧密码失效，新密码无需重加密条目即可解密旧密文
    let rotated = rotate_master_password(
        reg.bundle.user_id,
        &vk1,
        login.auth_verifier,
        "NewMaster#Pass2",
        kdf.clone(),
        policy,
    )
    .unwrap();
    let new_login =
        derive_login_material("NewMaster#Pass2", &rotated.new_kdf_salt, &rotated.new_kdf, policy)
            .unwrap();
    assert_eq!(new_login.auth_verifier, rotated.new_auth_verifier);
    let vk2 = unwrap_vault_key_with_master(
        reg.bundle.user_id,
        &new_login.master_wrap_key,
        &rotated.new_master_wrapped_vault_key,
    )
    .unwrap();
    let dec2: VaultItem =
        decrypt_vault_record(&vk2, reg.bundle.user_id, item.id, RecordScope::Item, &env).unwrap();
    assert_eq!(dec2, item);

    // 忘记主密码，通过恢复码重置为主密码 3：恢复码不变且旧密文仍完全可读
    let (rec_payload, vk3) = recover_and_reset_password(
        reg.bundle.user_id,
        &reg.recovery_key_formatted,
        &reg.bundle.recovery_wrapped_vault_key,
        "Recovered#Pass3",
        kdf,
        policy,
    )
    .unwrap();
    assert_eq!(rec_payload.recovery_auth_verifier, reg.bundle.recovery_auth_verifier);
    let dec3: VaultItem =
        decrypt_vault_record(&vk3, reg.bundle.user_id, item.id, RecordScope::Item, &env).unwrap();
    assert_eq!(dec3, item);

    let login3 = derive_login_material(
        "Recovered#Pass3",
        &rec_payload.new_kdf_salt,
        &rec_payload.new_kdf,
        policy,
    )
    .unwrap();
    let vk3_login = unwrap_vault_key_with_master(
        reg.bundle.user_id,
        &login3.master_wrap_key,
        &rec_payload.new_master_wrapped_vault_key,
    )
    .unwrap();
    assert_eq!(vk3_login.as_bytes(), reg.vault_key.as_bytes());

    // 测试 Crockford I/L/O 容错及直连 recovery unwrap
    let parsed_rk = parse_recovery_key(&reg.recovery_key_formatted).unwrap();
    assert_eq!(format_recovery_key(&parsed_rk), reg.recovery_key_formatted);
    let (_, rec_wrap) = zv_core::crypto::derive_recovery_subkeys(&parsed_rk).unwrap();
    let vk_rec = unwrap_vault_key_with_recovery(
        reg.bundle.user_id,
        &rec_wrap,
        &reg.bundle.recovery_wrapped_vault_key,
    )
    .unwrap();
    assert_eq!(vk_rec.as_bytes(), reg.vault_key.as_bytes());

    assert_eq!(canonicalize_email("  Foo@Bar.COM ").unwrap(), "foo@bar.com");
    assert!(canonicalize_email("not-an-email").is_err());
}

#[test]
fn audit_fixes_kdf_upper_bounds_email_validation_and_redacted_debug() {
    // AUD-12: 超过 256 MiB / 10 迭代或工作量乘积超过 1_048_576 被生产策略拒绝
    let too_high_mem = KdfParams {
        algorithm: "argon2id".into(),
        version: 19,
        m_cost_kib: 524_288,
        t_cost: 3,
        p_cost: 1,
    };
    assert!(too_high_mem.validate(KdfPolicy::Production).is_err());

    let too_high_work = KdfParams {
        algorithm: "argon2id".into(),
        version: 19,
        m_cost_kib: 262_144,
        t_cost: 5, // 262144 * 5 = 1_310_720 > 1_048_576
        p_cost: 1,
    };
    assert!(too_high_work.validate(KdfPolicy::Production).is_err());

    // AUD-16: 严格邮箱校验拒绝多 @、控制字符、空白、非法点位置与超长字符串
    assert!(canonicalize_email("@").is_err());
    assert!(canonicalize_email("a@b@c.com").is_err());
    assert!(canonicalize_email("alice@example..com").is_err());
    assert!(canonicalize_email("alice@.example.com").is_err());
    assert!(canonicalize_email("alice\n@example.com").is_err());
    assert!(canonicalize_email("al ice@example.com").is_err());
    let over_254 = format!("{}@example.com", "a".repeat(250));
    assert!(canonicalize_email(&over_254).is_err());

    // AUD-11: RegistrationOutput / LoginMaterial / Payload 的 Debug 脱敏
    let kdf = KdfParams::default_test_fast();
    let reg = prepare_registration("alice@example.com", "Master#Pass1", kdf.clone(), KdfPolicy::TestFast).unwrap();
    let reg_dbg = format!("{reg:?}");
    assert!(reg_dbg.contains("[REDACTED]"));
    assert!(!reg_dbg.contains(&reg.recovery_key_formatted));
    assert!(!reg_dbg.contains(&reg.bundle.auth_verifier));

    let mat = derive_login_material("Master#Pass1", &reg.bundle.kdf_salt, &kdf, KdfPolicy::TestFast).unwrap();
    let mat_dbg = format!("{mat:?}");
    assert!(mat_dbg.contains("[REDACTED]"));
    assert!(!mat_dbg.contains(&mat.auth_verifier));

    // NEW-05: 独立轮换恢复码 & 恢复同时轮换恢复码
    let rot_rec = zv_core::crypto::rotate_recovery_key(
        reg.bundle.user_id,
        &reg.vault_key,
        mat.auth_verifier.clone(),
    )
    .unwrap();
    assert_ne!(rot_rec.recovery_key_formatted, reg.recovery_key_formatted);
    assert_ne!(
        rot_rec.payload.new_recovery_auth_verifier,
        reg.bundle.recovery_auth_verifier
    );
    let rot_dbg = format!("{rot_rec:?}");
    assert!(rot_dbg.contains("[REDACTED]"));
    assert!(!rot_dbg.contains(&rot_rec.recovery_key_formatted));

    let (new_rec_auth, new_rec_wrap) =
        zv_core::crypto::derive_recovery_material(&rot_rec.recovery_key_formatted).unwrap();
    assert_eq!(
        new_rec_auth.to_base64url(),
        rot_rec.payload.new_recovery_auth_verifier
    );
    let unwrapped_by_new = unwrap_vault_key_with_recovery(
        reg.bundle.user_id,
        &new_rec_wrap,
        &rot_rec.payload.new_recovery_wrapped_vault_key,
    )
    .unwrap();
    assert_eq!(unwrapped_by_new.as_bytes(), reg.vault_key.as_bytes());

    let (reset_and_rot, vk_after, fresh_rk) = zv_core::crypto::recover_and_rotate_recovery_key(
        reg.bundle.user_id,
        &rot_rec.recovery_key_formatted,
        &rot_rec.payload.new_recovery_wrapped_vault_key,
        "Master#PassAfterRotate",
        kdf,
        KdfPolicy::TestFast,
    )
    .unwrap();
    assert_eq!(vk_after.as_bytes(), reg.vault_key.as_bytes());
    assert_ne!(fresh_rk, rot_rec.recovery_key_formatted);
    assert!(reset_and_rot.new_recovery_auth_verifier.is_some());
    assert!(reset_and_rot.new_recovery_wrapped_vault_key.is_some());
}
