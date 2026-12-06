use std::sync::Arc;
use std::time::Duration;

use argon2::{
    password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Algorithm, Argon2, Params, Version,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256};
use tokio::sync::Semaphore;
use zeroize::Zeroizing;
use zv_core::crypto::KEY_LEN;

use crate::error::ApiError;

/// 服务端针对客户端提交的 auth_verifier / recovery_auth_verifier 的二次独立加盐哈希器
/// 通过有界信号量 + `spawn_blocking` 隔离 CPU/内存密集型 Argon2id，杜绝阻塞 Tokio 异步线程与 DoS
#[derive(Clone)]
pub struct ServerVerifier {
    params: Params,
    dummy_phc: String,
    semaphore: Arc<Semaphore>,
}

impl ServerVerifier {
    pub fn new(fast_hash: bool) -> Result<Self, ApiError> {
        let params = if fast_hash {
            Params::new(1024, 1, 1, None)
        } else {
            Params::new(19_456, 2, 1, None)
        }
        .map_err(|e| ApiError::internal(format!("invalid server argon2 params: {e}")))?;

        let concurrency = std::thread::available_parallelism()
            .map(|n| n.get().saturating_mul(2))
            .unwrap_or(8)
            .clamp(4, 32);

        let dummy_secret = Zeroizing::new([0x42u8; KEY_LEN]);
        let dummy_phc = Self::hash_raw_blocking(&params, &*dummy_secret)?;

        Ok(Self {
            params,
            dummy_phc,
            semaphore: Arc::new(Semaphore::new(concurrency)),
        })
    }

    fn hash_raw_blocking(params: &Params, raw: &[u8]) -> Result<String, ApiError> {
        let salt = SaltString::generate(&mut OsRng);
        let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params.clone());
        let phc = argon2
            .hash_password(raw, &salt)
            .map_err(|e| ApiError::internal(format!("server argon2 hash failed: {e}")))?;
        Ok(phc.to_string())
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

    async fn acquire_permit(&self) -> Result<tokio::sync::OwnedSemaphorePermit, ApiError> {
        tokio::time::timeout(
            Duration::from_secs(10),
            self.semaphore.clone().acquire_owned(),
        )
        .await
        .map_err(|_| {
            ApiError::service_unavailable("SERVER_BUSY", "认证服务当前并发繁忙，请稍后重试")
        })?
        .map_err(|_| ApiError::internal("verifier semaphore closed"))
    }

    /// 异步生成服务端加盐 Argon2id PHC 字符串（在阻塞线程池执行）
    pub async fn hash_verifier(&self, verifier_b64: &str) -> Result<String, ApiError> {
        let raw = Self::decode_verifier_bytes(verifier_b64)?;
        let _permit = self.acquire_permit().await?;
        let params = self.params.clone();
        tokio::task::spawn_blocking(move || Self::hash_raw_blocking(&params, &raw))
            .await
            .map_err(|e| ApiError::internal(format!("argon2 blocking task failed: {e}")))?
    }

    /// 异步校验客户端凭证与服务端存储的 PHC 哈希
    pub async fn verify_verifier(
        &self,
        verifier_b64: &str,
        stored_phc: &str,
    ) -> Result<bool, ApiError> {
        let raw = Self::decode_verifier_bytes(verifier_b64)?;
        let _permit = self.acquire_permit().await?;
        let params = self.params.clone();
        let phc_owned = stored_phc.to_string();
        tokio::task::spawn_blocking(move || {
            let parsed = PasswordHash::new(&phc_owned)
                .map_err(|e| ApiError::internal(format!("invalid stored phc hash: {e}")))?;
            let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
            Ok(argon2.verify_password(&raw, &parsed).is_ok())
        })
        .await
        .map_err(|e| ApiError::internal(format!("argon2 blocking task failed: {e}")))?
    }

    /// 邮箱不存在时异步执行一次假校验，抵御登录/恢复时序账号枚举
    pub async fn verify_dummy(&self, verifier_b64: &str) -> Result<(), ApiError> {
        let raw = Self::decode_verifier_bytes(verifier_b64)?;
        let _permit = self.acquire_permit().await?;
        let params = self.params.clone();
        let dummy = self.dummy_phc.clone();
        let _ = tokio::task::spawn_blocking(move || {
            if let Ok(parsed) = PasswordHash::new(&dummy) {
                let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
                let _ = argon2.verify_password(&raw, &parsed);
            }
        })
        .await;
        Ok(())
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
