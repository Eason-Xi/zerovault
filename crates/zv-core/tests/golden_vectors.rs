use data_encoding::BASE32_NOPAD;
use serde::Deserialize;
use uuid::Uuid;
use zv_core::crypto::{
    decrypt_with_key, derive_master_key, derive_master_subkeys, derive_recovery_subkeys,
    encrypt_with_nonce, format_recovery_key, parse_recovery_key, AadContext, CipherEnvelope,
    KdfParams, KdfPolicy, MasterKey, RecoveryKey, VaultKey,
};
use zv_core::models::RecordScope;
use zv_core::totp::{generate_totp_at, TotpAlgorithm, TotpConfig};

const VECTORS_JSON: &str = include_str!("vectors/v1.json");

#[derive(Deserialize)]
struct GoldenVectors {
    version: u8,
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
    unix_secs: u64,
    algorithm: TotpAlgorithm,
    digits: u32,
    period: u64,
    secret_ascii: String,
    expected: String,
}

fn decode_32(hex_str: &str) -> [u8; 32] {
    hex::decode(hex_str).unwrap().try_into().unwrap()
}

fn decode_24(hex_str: &str) -> [u8; 24] {
    hex::decode(hex_str).unwrap().try_into().unwrap()
}

#[test]
fn verify_golden_vectors_v1() {
    let v: GoldenVectors = serde_json::from_str(VECTORS_JSON).expect("解析 v1.json 失败");
    assert_eq!(v.version, 1);

    // 1. Argon2id KDF（使用生产安全参数 65536/3/1）
    let salt = hex::decode(&v.kdf.salt_hex).unwrap();
    let master_key = derive_master_key(&v.kdf.password, &salt, &v.kdf.params, KdfPolicy::Production)
        .expect("黄金向量 KDF 计算失败");
    assert_eq!(hex::encode(master_key.as_bytes()), v.kdf.expected_master_key_hex);

    // 2. HKDF-SHA256 域分离
    let mk = MasterKey::from_bytes(decode_32(&v.hkdf.master_key_hex));
    let (auth_key, wrap_key) = derive_master_subkeys(&mk).unwrap();
    assert_eq!(hex::encode(auth_key.as_bytes()), v.hkdf.expected_server_auth_key_hex);
    assert_eq!(hex::encode(wrap_key.as_bytes()), v.hkdf.expected_master_wrap_key_hex);
    assert_ne!(auth_key.as_bytes(), wrap_key.as_bytes());

    let rk = RecoveryKey::from_bytes(decode_32(&v.hkdf.recovery_key_hex));
    let (rec_auth, rec_wrap) = derive_recovery_subkeys(&rk).unwrap();
    assert_eq!(hex::encode(rec_auth.as_bytes()), v.hkdf.expected_recovery_auth_key_hex);
    assert_eq!(hex::encode(rec_wrap.as_bytes()), v.hkdf.expected_recovery_wrap_key_hex);
    assert_ne!(rec_auth.as_bytes(), rec_wrap.as_bytes());

    // 3. RecoveryKey Crockford Base32 编码、校验和及容错解析
    let rec_key = RecoveryKey::from_bytes(decode_32(&v.recovery.recovery_key_hex));
    let formatted = format_recovery_key(&rec_key);
    assert_eq!(formatted, v.recovery.expected_formatted);
    let parsed = parse_recovery_key(&formatted).expect("解析正确恢复码失败");
    assert_eq!(parsed.as_bytes(), rec_key.as_bytes());

    // 大小写混写与空格去除容错
    let lower_spaced = formatted.to_lowercase().replace('-', " ");
    let parsed_tolerant = parse_recovery_key(&lower_spaced).expect("恢复码容错解析失败");
    assert_eq!(parsed_tolerant.as_bytes(), rec_key.as_bytes());

    // 篡改一个字符后校验和必须拒绝
    let mut tampered = formatted.clone().into_bytes();
    let idx = tampered.len() - 2;
    tampered[idx] = if tampered[idx] == b'0' { b'2' } else { b'0' };
    let tampered_str = String::from_utf8(tampered).unwrap();
    assert!(parse_recovery_key(&tampered_str).is_err());

    // 4. VaultKey 封装/解封确定性断言 + AAD 篡改拒绝
    let wrap_key_bytes = decode_32(&v.vault_key_wrap.master_wrap_key_hex);
    let vault_key = VaultKey::from_bytes(decode_32(&v.vault_key_wrap.vault_key_hex));
    let wrap_nonce = decode_24(&v.vault_key_wrap.nonce_hex);
    let wrap_aad = AadContext::MasterWrapVaultKey {
        user_id: v.vault_key_wrap.user_id,
    };
    assert_eq!(
        String::from_utf8(wrap_aad.to_bytes()).unwrap(),
        v.vault_key_wrap.expected_aad
    );
    let wrapped = encrypt_with_nonce(
        &wrap_key_bytes,
        &wrap_nonce,
        vault_key.as_bytes(),
        &wrap_aad,
    )
    .unwrap();
    assert_eq!(wrapped, v.vault_key_wrap.expected_envelope);
    let unwrapped = decrypt_with_key(&wrap_key_bytes, &wrapped, &wrap_aad).unwrap();
    assert_eq!(unwrapped.as_slice(), vault_key.as_bytes());
    let wrong_user_aad = AadContext::MasterWrapVaultKey {
        user_id: Uuid::new_v4(),
    };
    assert!(decrypt_with_key(&wrap_key_bytes, &wrapped, &wrong_user_aad).is_err());

    // 5. VaultRecord 加解密确定性断言 + AAD 跨作用域/跨条目篡改拒绝
    let vk_bytes = decode_32(&v.vault_record.vault_key_hex);
    let rec_nonce = decode_24(&v.vault_record.nonce_hex);
    let rec_aad = AadContext::VaultRecord {
        user_id: v.vault_record.user_id,
        record_id: v.vault_record.record_id,
        scope: v.vault_record.scope,
    };
    assert_eq!(
        String::from_utf8(rec_aad.to_bytes()).unwrap(),
        v.vault_record.expected_aad
    );
    let encrypted_rec = encrypt_with_nonce(
        &vk_bytes,
        &rec_nonce,
        v.vault_record.plaintext.as_bytes(),
        &rec_aad,
    )
    .unwrap();
    assert_eq!(encrypted_rec, v.vault_record.expected_envelope);
    let dec_rec = decrypt_with_key(&vk_bytes, &encrypted_rec, &rec_aad).unwrap();
    assert_eq!(
        String::from_utf8(dec_rec.to_vec()).unwrap(),
        v.vault_record.plaintext
    );

    // 篡改 scope 或 record_id 必须拒绝
    assert!(decrypt_with_key(
        &vk_bytes,
        &encrypted_rec,
        &AadContext::VaultRecord {
            user_id: v.vault_record.user_id,
            record_id: v.vault_record.record_id,
            scope: RecordScope::Folder,
        }
    )
    .is_err());
    assert!(decrypt_with_key(
        &vk_bytes,
        &encrypted_rec,
        &AadContext::VaultRecord {
            user_id: v.vault_record.user_id,
            record_id: Uuid::new_v4(),
            scope: RecordScope::Item,
        }
    )
    .is_err());

    // 6. TOTP RFC 6238 Appendix B 标准测试向量
    for tv in &v.totp_rfc6238 {
        let secret_b32 = BASE32_NOPAD.encode(tv.secret_ascii.as_bytes());
        let cfg = TotpConfig {
            secret_b32,
            algorithm: tv.algorithm,
            digits: tv.digits,
            period: tv.period,
            issuer: None,
            account_name: None,
        };
        let otp = generate_totp_at(&cfg, tv.unix_secs).unwrap();
        assert_eq!(
            otp.code, tv.expected,
            "RFC 6238 向量失败: alg={}, t={}",
            tv.algorithm, tv.unix_secs
        );
    }
}
