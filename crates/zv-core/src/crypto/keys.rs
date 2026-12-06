use std::fmt;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use getrandom::getrandom;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::{Result, ZvError};

/// 密钥字节长度（统一 256-bit）
pub const KEY_LEN: usize = 32;

/// 规范化邮箱地址（去除首尾空白、转为小写并执行严格格式与长度校验）
pub fn canonicalize_email(email: &str) -> Result<String> {
    let normalized = email.trim().to_lowercase();
    if normalized.is_empty()
        || normalized.len() > 254
        || normalized.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(ZvError::InvalidInput(
            "邮箱格式非法或包含无效字符/超长内容".into(),
        ));
    }

    let Some((local, domain)) = normalized.split_once('@') else {
        return Err(ZvError::InvalidInput(
            "邮箱格式非法，必须包含有效的用户名与域名".into(),
        ));
    };

    if local.is_empty()
        || local.len() > 64
        || domain.is_empty()
        || domain.contains('@')
        || !domain.contains('.')
        || domain.starts_with('.')
        || domain.ends_with('.')
        || domain.contains("..")
    {
        return Err(ZvError::InvalidInput(
            "邮箱格式非法，必须包含有效的域名与用户名".into(),
        ));
    }

    Ok(normalized)
}

/// 常量时间字节切片比对，防止计时侧信道
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

macro_rules! define_secret_key {
    ($(#[$meta:meta])* $name:ident) => {
        $(#[$meta])*
        #[derive(Clone, Zeroize, ZeroizeOnDrop)]
        pub struct $name([u8; KEY_LEN]);

        impl $name {
            /// 从固定 32 字节构造密钥
            pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
                Self(bytes)
            }

            /// 从任意切片构造密钥（必须恰好 32 字节）
            pub fn from_slice(slice: &[u8]) -> Result<Self> {
                if slice.len() != KEY_LEN {
                    return Err(ZvError::InvalidInput(format!(
                        "{} 需要恰好 {} 字节，实际收到 {} 字节",
                        stringify!($name),
                        KEY_LEN,
                        slice.len()
                    )));
                }
                let mut bytes = [0u8; KEY_LEN];
                bytes.copy_from_slice(slice);
                Ok(Self(bytes))
            }

            /// 使用操作系统 CSPRNG 生成随机 256-bit 密钥
            pub fn generate() -> Result<Self> {
                let mut bytes = [0u8; KEY_LEN];
                getrandom(&mut bytes).map_err(|e| {
                    ZvError::CryptoError(format!("无法从 CSPRNG 生成随机密钥: {e}"))
                })?;
                Ok(Self(bytes))
            }

            /// 读取只读字节引用
            pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
                &self.0
            }

            /// 编码为 Base64url（无填充）
            pub fn to_base64url(&self) -> String {
                URL_SAFE_NO_PAD.encode(self.0)
            }

            /// 从 Base64url（无填充）解码密钥，过程中使用 Zeroizing 缓冲
            pub fn from_base64url(encoded: &str) -> Result<Self> {
                let decoded = Zeroizing::new(
                    URL_SAFE_NO_PAD
                        .decode(encoded.trim())
                        .map_err(|e| ZvError::InvalidEncoding(format!("Base64url 解码失败: {e}")))?,
                );
                Self::from_slice(&decoded)
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}([REDACTED])", stringify!($name))
            }
        }
    };
}

define_secret_key!(
    /// 主密钥：由用户主密码经 Argon2id 派生，严禁离开客户端内存
    MasterKey
);

define_secret_key!(
    /// 服务端认证密钥：由 MasterKey 经 HKDF(`zerovault-v1-auth`) 派生，仅作认证凭证
    ServerAuthKey
);

define_secret_key!(
    /// 主封装密钥：由 MasterKey 经 HKDF(`zerovault-v1-wrap`) 派生，用于封装 VaultKey
    MasterWrapKey
);

define_secret_key!(
    /// 恢复主密钥：256-bit 随机数，用于生成恢复码并派生恢复子密钥
    RecoveryKey
);

define_secret_key!(
    /// 恢复认证密钥：由 RecoveryKey 经 HKDF(`zerovault-v1-recovery-auth`) 派生
    RecoveryAuthKey
);

define_secret_key!(
    /// 恢复封装密钥：由 RecoveryKey 经 HKDF(`zerovault-v1-recovery-wrap`) 派生
    RecoveryWrapKey
);

define_secret_key!(
    /// 密码库数据加密密钥（DEK）：随机 256-bit，用于加密所有 VaultItem 与 Folder
    VaultKey
);
