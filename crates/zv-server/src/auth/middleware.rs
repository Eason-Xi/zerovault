use axum::{
    extract::FromRequestParts,
    http::{header::AUTHORIZATION, request::Parts},
};
use uuid::Uuid;

use crate::error::ApiError;
use crate::state::AppState;

/// 已验证且设备未被撤销的当前认证上下文（含 JWT 到期时间）
#[derive(Debug, Clone, Copy)]
pub struct AuthUser {
    pub user_id: Uuid,
    pub device_id: Uuid,
    pub exp: i64,
}

impl FromRequestParts<AppState> for AuthUser {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let auth_header = parts
            .headers
            .get(AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| ApiError::unauthorized("MISSING_TOKEN", "缺少 Authorization Bearer 令牌"))?;

        let token = auth_header
            .strip_prefix("Bearer ")
            .or_else(|| auth_header.strip_prefix("bearer "))
            .ok_or_else(|| ApiError::unauthorized("INVALID_AUTH_HEADER", "认证头必须使用 Bearer 格式"))?;

        authenticate_token(state, token).await
    }
}

/// 核心 Token 验证逻辑（同时供 HTTP 中间件与 WebSocket 首帧/Header 认证复用）
pub async fn authenticate_token(state: &AppState, token: &str) -> Result<AuthUser, ApiError> {
    let (user_id, device_id, exp) = state.jwt.verify_with_exp(token)?;
    let device = state
        .storage
        .get_device(device_id)
        .await?
        .ok_or_else(|| ApiError::unauthorized("DEVICE_NOT_FOUND", "设备会话不存在"))?;

    if device.user_id != user_id || device.revoked {
        return Err(ApiError::unauthorized(
            "SESSION_REVOKED",
            "该设备会话已被撤销或已退出登录",
        ));
    }

    Ok(AuthUser {
        user_id,
        device_id,
        exp,
    })
}
