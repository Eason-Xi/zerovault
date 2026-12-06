use axum::{extract::State, Json};
use chrono::{DateTime, Utc};
use serde::Serialize;
use uuid::Uuid;

use crate::auth::AuthUser;
use crate::error::ApiError;
use crate::extractors::ApiPath;
use crate::state::AppState;

#[derive(Serialize)]
pub struct DeviceSummary {
    pub id: Uuid,
    pub device_name: String,
    pub platform: String,
    pub revoked: bool,
    pub created_at: DateTime<Utc>,
    pub last_seen_at: DateTime<Utc>,
    pub is_current: bool,
}

#[derive(Serialize)]
pub struct DeviceListResponse {
    pub devices: Vec<DeviceSummary>,
}

/// 列出当前用户已登录与曾登录过的设备列表
pub async fn list_devices(
    State(state): State<AppState>,
    auth: AuthUser,
) -> Result<Json<DeviceListResponse>, ApiError> {
    let rows = state.storage.list_devices(auth.user_id).await?;
    let devices = rows
        .into_iter()
        .map(|d| DeviceSummary {
            is_current: d.id == auth.device_id,
            id: d.id,
            device_name: d.device_name,
            platform: d.platform,
            revoked: d.revoked,
            created_at: d.created_at,
            last_seen_at: d.last_seen_at,
        })
        .collect();
    Ok(Json(DeviceListResponse { devices }))
}

#[derive(Serialize)]
pub struct RevokeDeviceResponse {
    pub revoked: bool,
    pub device_id: Uuid,
}

/// 撤销指定设备会话（踢出设备后其 Access/Refresh Token 及活跃 WebSocket 连接立即失效）
pub async fn revoke_device(
    State(state): State<AppState>,
    auth: AuthUser,
    ApiPath(device_id): ApiPath<Uuid>,
) -> Result<Json<RevokeDeviceResponse>, ApiError> {
    let ok = state.storage.revoke_device(auth.user_id, device_id).await?;
    if !ok {
        return Err(ApiError::not_found("DEVICE_NOT_FOUND", "目标设备不存在"));
    }
    state.ws_hub.disconnect_device(auth.user_id, device_id);
    Ok(Json(RevokeDeviceResponse {
        revoked: true,
        device_id,
    }))
}
