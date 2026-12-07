use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use getrandom::getrandom;
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::crypto::keys::KEY_LEN;
use crate::error::{Result, ZvError};
use crate::models::sync::RecordScope;

/// AEAD 信封协议版本
pub const ENVELOPE_VERSION: u8 = 1;
/// AEAD 算法标识
pub const AEAD_ALGORITHM: &str = "xchacha20poly1305";
/// XChaCha20-Poly1305 Nonce 字节长度（192-bit）
pub const NONCE_LEN: usize = 24;
/// Poly1305 认证标签最短字节长度
pub const TAG_LEN: usize = 16;

/// 版本化 AEAD 密文信封
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CipherEnvelope {
    pub v: u8,
    pub alg: String,
    pub nonce: String,
    pub ct: String,
}

/// 强制规范化 AAD 上下文：确保不同用户、记录、用途的密文无法被调包或重放
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AadContext<'a> {
    MasterWrapVaultKey {
        user_id: Uuid,
    },
    RecoveryWrapVaultKey {
        user_id: Uuid,
    },
    VaultRecord {
        user_id: Uuid,
        record_id: Uuid,
        scope: RecordScope,
    },
    LocalPin {
        scope: &'a str,
    },
    BackupPayload {
        kdf_salt_b64: &'a str,
        m_cost_kib: u32,
        t_cost: u32,
        p_cost: u32,
    },
}

impl<'a> AadContext<'a> {
    /// 生成规范化、确定性 ASCII AAD 字节串
    pub fn to_bytes(&self) -> Vec<u8> {
        let formatted = match self {
            Self::MasterWrapVaultKey { user_id } => {
                format!("zv:v1|master-wrap|u:{user_id}|r:vault_key")
            }
            Self::RecoveryWrapVaultKey { user_id } => {
                format!("zv:v1|recovery-wrap|u:{user_id}|r:vault_key")
            }
            Self::VaultRecord {
                user_id,
                record_id,
                scope,
            } => {
                format!("zv:v1|record:{scope}|u:{user_id}|r:{record_id}")
            }
            Self::LocalPin { scope } => format!("zv:v1|local-pin|scope:{scope}"),
            Self::BackupPayload {
                kdf_salt_b64,
                m_cost_kib,
                t_cost,
                p_cost,
            } => {
                format!("zv:v1|backup|salt:{kdf_salt_b64}|m:{m_cost_kib}|t:{t_cost}|p:{p_cost}")
            }
        };
        formatted.into_bytes()
    }
}

/// 使用 CSPRNG 生成随机 192-bit Nonce 并加密数据为版本化信封
pub fn encrypt_with_key(
    key: &[u8; KEY_LEN],
    plaintext: &[u8],
    aad: &AadContext<'_>,
) -> Result<CipherEnvelope> {
    let mut nonce = [0u8; NONCE_LEN];
    getrandom(&mut nonce)
        .map_err(|e| ZvError::CryptoError(format!("无法从 CSPRNG 生成随机 nonce: {e}")))?;
    encrypt_with_nonce_inner(key, &nonce, plaintext, aad)
}

/// 仅限测试或 `deterministic-test-vectors` 特性使用的确定性 Nonce 加密入口
#[cfg(any(test, feature = "deterministic-test-vectors"))]
pub fn encrypt_with_nonce(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    plaintext: &[u8],
    aad: &AadContext<'_>,
) -> Result<CipherEnvelope> {
    encrypt_with_nonce_inner(key, nonce, plaintext, aad)
}

fn encrypt_with_nonce_inner(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    plaintext: &[u8],
    aad: &AadContext<'_>,
) -> Result<CipherEnvelope> {
    let cipher = XChaCha20Poly1305::new(key.into());
    let aad_bytes = aad.to_bytes();
    let payload = Payload {
        msg: plaintext,
        aad: &aad_bytes,
    };
    let ciphertext = cipher
        .encrypt(XNonce::from_slice(nonce), payload)
        .map_err(|e| ZvError::CryptoError(format!("XChaCha20-Poly1305 加密失败: {e}")))?;

    Ok(CipherEnvelope {
        v: ENVELOPE_VERSION,
        alg: AEAD_ALGORITHM.to_string(),
        nonce: URL_SAFE_NO_PAD.encode(nonce),
        ct: URL_SAFE_NO_PAD.encode(ciphertext),
    })
}

/// 校验信封版本、算法、Nonce 长度与 AAD 后执行认证解密
pub fn decrypt_with_key(
    key: &[u8; KEY_LEN],
    envelope: &CipherEnvelope,
    aad: &AadContext<'_>,
) -> Result<Zeroizing<Vec<u8>>> {
    if envelope.v != ENVELOPE_VERSION {
        return Err(ZvError::InvalidEnvelope(format!(
            "不支持的信封版本: {}，期望 {}",
            envelope.v, ENVELOPE_VERSION
        )));
    }
    if envelope.alg != AEAD_ALGORITHM {
        return Err(ZvError::InvalidEnvelope(format!(
            "不支持的加密算法: {}，期望 {}",
            envelope.alg, AEAD_ALGORITHM
        )));
    }

    let nonce_bytes = URL_SAFE_NO_PAD
        .decode(envelope.nonce.trim())
        .map_err(|e| ZvError::InvalidEncoding(format!("nonce Base64url 解码失败: {e}")))?;
    if nonce_bytes.len() != NONCE_LEN {
        return Err(ZvError::InvalidEnvelope(format!(
            "nonce 长度必须为 {} 字节，实际为 {} 字节",
            NONCE_LEN,
            nonce_bytes.len()
        )));
    }

    let ct_bytes = URL_SAFE_NO_PAD
        .decode(envelope.ct.trim())
        .map_err(|e| ZvError::InvalidEncoding(format!("ct Base64url 解码失败: {e}")))?;
    if ct_bytes.len() < TAG_LEN {
        return Err(ZvError::InvalidEnvelope(
            "密文长度不足认证标签长度".to_string(),
        ));
    }

    let cipher = XChaCha20Poly1305::new(key.into());
    let aad_bytes = aad.to_bytes();
    let payload = Payload {
        msg: &ct_bytes,
        aad: &aad_bytes,
    };

    let plaintext = cipher
        .decrypt(XNonce::from_slice(&nonce_bytes), payload)
        .map_err(|_| ZvError::CryptoError("密文认证解密失败（密钥错误或数据/AAD 已被篡改）".into()))?;

    Ok(Zeroizing::new(plaintext))
}
