use argon2::{
    password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Algorithm, Argon2, Params, Version,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;
use zv_core::crypto::KEY_LEN;

use crate::error::ApiError;

/// 服务端针对客户端提交的 auth_verifier / recovery_auth_verifier 的二次独立加盐哈希器
#[derive(Clone)]
pub struct ServerVerifier {
    params: Params,
    dummy_phc: String,
}

impl ServerVerifier {
    pub fn new(fast_hash: bool) -> Result<Self, ApiError> {
        let params = if fast_hash {
            Params::new(1024, 1, 1, None)
        } else {
            Params::new(19_456, 2, 1, None)
        }
        .map_err(|e| ApiError::internal(format!("invalid server argon2 params: {e}")))?;

        let mut instance = Self {
            params,
            dummy_phc: String::new(),
        };
        let dummy_secret = Zeroizing::new([0x42u8; KEY_LEN]);
        let dummy_b64 = URL_SAFE_NO_PAD.encode(*dummy_secret);
        instance.dummy_phc = instance.hash_verifier(&dummy_b64)?;
        Ok(instance)
    }

    fn argon2(&self) -> Argon2<'_> {
        Argon2::new(Algorithm::Argon2id, Version::V0x13, self.params.clone())
    }

    /// 校验 Base64url verifier 合法性（恰好 32 字节）并返回零化包装的原始字节
    pub fn decode_verifier_bytes(verifier_b64: &str) -> Result<Zeroizing<Vec<u8>>, ApiError> {
        let bytes = Zeroizing::new(
            URL_SAFE_NO_PAD
                .decode(verifier_b64.trim())
                .map_err(|_| ApiError::bad_request("INVALID_VERIFIER", "认证凭证编码无效"))?,
        );
        if bytes.len() != KEY_LEN {
            return Err(ApiError::bad_request(
                "INVALID_VERIFIER",
                "认证凭证长度必须为 32 字节",
            ));
        }
        Ok(bytes)
    }

    /// 生成服务端加盐 Argon2id PHC 字符串
    pub fn hash_verifier(&self, verifier_b64: &str) -> Result<String, ApiError> {
        let raw = Self::decode_verifier_bytes(verifier_b64)?;
        let salt = SaltString::generate(&mut OsRng);
        let phc = self
            .argon2()
            .hash_password(&raw, &salt)
            .map_err(|e| ApiError::internal(format!("server argon2 hash failed: {e}")))?;
        Ok(phc.to_string())
    }

    /// 校验客户端凭证与服务端存储的 PHC 哈希
    pub fn verify_verifier(&self, verifier_b64: &str, stored_phc: &str) -> Result<bool, ApiError> {
        let raw = Self::decode_verifier_bytes(verifier_b64)?;
        let parsed = PasswordHash::new(stored_phc)
            .map_err(|e| ApiError::internal(format!("invalid stored phc hash: {e}")))?;
        Ok(self.argon2().verify_password(&raw, &parsed).is_ok())
    }

    /// 邮箱不存在时执行一次假校验，抵御登录/恢复时序账号枚举
    pub fn verify_dummy(&self, verifier_b64: &str) {
        if let Ok(raw) = Self::decode_verifier_bytes(verifier_b64) {
            if let Ok(parsed) = PasswordHash::new(&self.dummy_phc) {
                let _ = self.argon2().verify_password(&raw, &parsed);
            }
        }
    }
}

/// 生成随机 256-bit Refresh Token 及对应的 SHA-256 hex 存储摘要
pub fn generate_refresh_token() -> Result<(String, String), ApiError> {
    let mut bytes = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(bytes.as_mut());
    let raw = URL_SAFE_NO_PAD.encode(*bytes);
    let hash = hash_refresh_token(&raw);
    Ok((raw, hash))
}

/// 对 Refresh Token 计算 SHA-256 hex 摘要（数据库中仅存摘要，不存明文）
pub fn hash_refresh_token(raw_token: &str) -> String {
    let digest = Sha256::digest(raw_token.trim().as_bytes());
    hex::encode(digest)
}
