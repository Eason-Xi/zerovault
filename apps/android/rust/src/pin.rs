//! Android 本地 PIN 快速解锁密钥封装模块
//!
//! 100% 复用 `zv-core` 的 Argon2id 生产 KDF 策略与 XChaCha20-Poly1305 AEAD 信封，
//! 将用户 6~12 位数字 PIN 派生为本地封装密钥并对 `VaultKey` 进行认证加密：
//! - 规范化 AAD 绑定 `android:u:{user_id}:d:{device_id}`，防止跨账户或跨设备重放
//! - 全部中间密钥与明文缓冲区实现 `Zeroize` / `ZeroizeOnDrop` 与 `[REDACTED]` `Debug`

use std::fmt;

use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop};
use zv_core::crypto::{
    decode_salt_b64, decrypt_with_key, derive_master_key, encrypt_with_key, generate_salt_b64,
    AadContext, CipherEnvelope, KdfParams, KdfPolicy, VaultKey,
};
use zv_core::{Result, ZvError};

/// PIN 最小与最大长度（与 macOS 桌面端 0.1.2 保持严格一致）
pub const PIN_MIN_LEN: usize = 6;
pub const PIN_MAX_LEN: usize = 12;

/// 本地 PIN 封装后的持久化载荷（不含任何明文 PIN 或明文 VaultKey）
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PinWrappedVaultKey {
    pub kdf: KdfParams,
    pub kdf_salt: String,
    pub envelope: CipherEnvelope,
}

impl fmt::Debug for PinWrappedVaultKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PinWrappedVaultKey")
            .field("kdf", &self.kdf)
            .field("kdf_salt", &"[REDACTED]")
            .field("envelope", &"[REDACTED]")
            .finish()
    }
}

/// 包装敏感 PIN 输入，离开作用域自动清零
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SensitivePin(String);

impl SensitivePin {
    pub fn new(pin: String) -> Self {
        Self(pin)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SensitivePin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SensitivePin([REDACTED])")
    }
}

/// 校验 PIN 必须为 6 至 12 位纯 ASCII 数字
pub fn validate_pin_format(pin: &str) -> Result<()> {
    let len = pin.len();
    if !(PIN_MIN_LEN..=PIN_MAX_LEN).contains(&len) || !pin.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ZvError::InvalidInput(format!(
            "PIN 码必须为 {PIN_MIN_LEN} 至 {PIN_MAX_LEN} 位数字"
        )));
    }
    Ok(())
}

fn build_pin_scope(user_id: Uuid, device_id: Uuid) -> String {
    format!("android:u:{user_id}:d:{device_id}")
}

/// 使用 6~12 位 PIN 通过生产级 Argon2id 封装 `VaultKey`
pub fn wrap_vault_key_with_pin(
    user_id: Uuid,
    device_id: Uuid,
    vault_key: &VaultKey,
    pin: &SensitivePin,
    kdf: KdfParams,
    policy: KdfPolicy,
) -> Result<PinWrappedVaultKey> {
    validate_pin_format(pin.as_str())?;
    let kdf_salt = generate_salt_b64()?;
    let salt_bytes = decode_salt_b64(&kdf_salt)?;
    let pin_key = derive_master_key(pin.as_str(), &salt_bytes, &kdf, policy)?;
    let scope = build_pin_scope(user_id, device_id);
    let envelope = encrypt_with_key(
        pin_key.as_bytes(),
        vault_key.as_bytes(),
        &AadContext::LocalPin { scope: &scope },
    )?;
    Ok(PinWrappedVaultKey {
        kdf,
        kdf_salt,
        envelope,
    })
}

/// 使用 PIN 解封本地封装的 `VaultKey`（AAD 校验防跨账号/跨设备调包）
pub fn unwrap_vault_key_with_pin(
    user_id: Uuid,
    device_id: Uuid,
    pin: &SensitivePin,
    wrapped: &PinWrappedVaultKey,
    policy: KdfPolicy,
) -> Result<VaultKey> {
    validate_pin_format(pin.as_str())?;
    let salt_bytes = decode_salt_b64(&wrapped.kdf_salt)?;
    let pin_key = derive_master_key(pin.as_str(), &salt_bytes, &wrapped.kdf, policy)?;
    let scope = build_pin_scope(user_id, device_id);
    let plaintext = decrypt_with_key(
        pin_key.as_bytes(),
        &wrapped.envelope,
        &AadContext::LocalPin { scope: &scope },
    )?;
    VaultKey::from_slice(&plaintext)
}
