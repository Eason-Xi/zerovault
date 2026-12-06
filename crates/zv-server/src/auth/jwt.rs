use chrono::Utc;
use jsonwebtoken::{decode, encode, Algorithm, DecodingKey, EncodingKey, Header, Validation};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::ApiError;

#[derive(Debug, Serialize, Deserialize)]
struct AccessClaims {
    sub: String,
    dev: String,
    iat: usize,
    exp: usize,
}

/// 短效 Access JWT 签发与校验器（HS256）
#[derive(Clone)]
pub struct JwtCodec {
    encoding: EncodingKey,
    decoding: DecodingKey,
}

impl JwtCodec {
    pub fn new(secret: &[u8]) -> Self {
        Self {
            encoding: EncodingKey::from_secret(secret),
            decoding: DecodingKey::from_secret(secret),
        }
    }

    /// 签发包含 user_id (`sub`) 与 device_id (`dev`) 的短效 JWT
    pub fn issue(&self, user_id: Uuid, device_id: Uuid, ttl_secs: i64) -> Result<(String, i64), ApiError> {
        let now = Utc::now().timestamp();
        let exp = now + ttl_secs.max(60);
        let claims = AccessClaims {
            sub: user_id.to_string(),
            dev: device_id.to_string(),
            iat: now.max(0) as usize,
            exp: exp.max(0) as usize,
        };
        let token = encode(&Header::new(Algorithm::HS256), &claims, &self.encoding)
            .map_err(|e| ApiError::internal(format!("jwt encode failed: {e}")))?;
        Ok((token, ttl_secs.max(60)))
    }

    /// 验证 JWT 签名和过期时间并解析 `(user_id, device_id, exp_unix_secs)`
    pub fn verify_with_exp(&self, token: &str) -> Result<(Uuid, Uuid, i64), ApiError> {
        let mut validation = Validation::new(Algorithm::HS256);
        validation.leeway = 15;
        let data = decode::<AccessClaims>(token.trim(), &self.decoding, &validation)
            .map_err(|_| ApiError::unauthorized("INVALID_TOKEN", "访问令牌无效或已过期"))?;

        let user_id = Uuid::parse_str(&data.claims.sub)
            .map_err(|_| ApiError::unauthorized("INVALID_TOKEN", "访问令牌主体格式非法"))?;
        let device_id = Uuid::parse_str(&data.claims.dev)
            .map_err(|_| ApiError::unauthorized("INVALID_TOKEN", "访问令牌设备标识非法"))?;
        let exp = i64::try_from(data.claims.exp).unwrap_or(i64::MAX);
        Ok((user_id, device_id, exp))
    }

    /// 验证 JWT 签名和过期时间并解析 `(user_id, device_id)`
    pub fn verify(&self, token: &str) -> Result<(Uuid, Uuid), ApiError> {
        let (user_id, device_id, _) = self.verify_with_exp(token)?;
        Ok((user_id, device_id))
    }
}
