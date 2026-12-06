use axum::{
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        Query, State,
    },
    http::{header::AUTHORIZATION, HeaderMap},
    response::Response,
    Json,
};
use chrono::Utc;
use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast::error::RecvError;
use zv_core::models::{EncryptedRecord, SyncAccepted, SyncConflict, SyncPushChange};

use crate::auth::{authenticate_token, AuthUser};
use crate::error::ApiError;
use crate::state::AppState;

#[derive(Deserialize)]
pub struct PullQuery {
    #[serde(default)]
    pub since_revision: i64,
}

#[derive(Serialize)]
pub struct PullResponse {
    pub latest_revision: i64,
    pub records: Vec<EncryptedRecord>,
}

/// 增量拉取密文记录（revision > since_revision）
pub async fn pull_sync(
    State(state): State<AppState>,
    auth: AuthUser,
    Query(query): Query<PullQuery>,
) -> Result<Json<PullResponse>, ApiError> {
    if query.since_revision < 0 {
        return Err(ApiError::bad_request(
            "INVALID_REVISION",
            "since_revision 不能为负数",
        ));
    }
    let (latest_revision, records) = state
        .storage
        .pull_sync(auth.user_id, query.since_revision)
        .await?;
    Ok(Json(PullResponse {
        latest_revision,
        records,
    }))
}

#[derive(Deserialize)]
pub struct PushRequest {
    pub changes: Vec<SyncPushChange>,
}

#[derive(Serialize)]
pub struct PushResponse {
    pub new_revision: i64,
    pub accepted: Vec<SyncAccepted>,
    pub conflicts: Vec<SyncConflict>,
}

/// 批量乐观并发推送密文变更（冲突绝不静默覆盖）
pub async fn push_sync(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(req): Json<PushRequest>,
) -> Result<Json<PushResponse>, ApiError> {
    let outcome = state
        .storage
        .push_sync_atomic(auth.user_id, req.changes, Utc::now())
        .await?;

    if !outcome.accepted.is_empty() {
        state.ws_hub.notify_vault_updated(
            auth.user_id,
            outcome.new_revision,
            Some(auth.device_id),
        );
    }

    Ok(Json(PushResponse {
        new_revision: outcome.new_revision,
        accepted: outcome.accepted,
        conflicts: outcome.conflicts,
    }))
}

#[derive(Deserialize)]
pub struct WsAuthQuery {
    #[serde(default)]
    pub token: Option<String>,
}

/// WebSocket 实时变更订阅端点（同时支持 Bearer 头与 `?token=` 查询参数）
pub async fn ws_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<WsAuthQuery>,
    ws: WebSocketUpgrade,
) -> Result<Response, ApiError> {
    let bearer = headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|h| h.strip_prefix("Bearer ").or_else(|| h.strip_prefix("bearer ")))
        .map(str::to_string);

    let token = bearer
        .or(query.token)
        .ok_or_else(|| ApiError::unauthorized("MISSING_TOKEN", "WebSocket 连接缺少认证令牌"))?;

    let auth = authenticate_token(&state, &token).await?;
    Ok(ws.on_upgrade(move |socket| handle_ws_socket(socket, state, auth)))
}

async fn handle_ws_socket(socket: WebSocket, state: AppState, auth: AuthUser) {
    let (mut sender, mut receiver) = socket.split();
    let mut rx = state.ws_hub.subscribe(auth.user_id);

    let send_task = tokio::spawn(async move {
        loop {
            match rx.recv().await {
                Ok(msg) => {
                    if sender.send(Message::Text(msg.into())).await.is_err() {
                        break;
                    }
                }
                Err(RecvError::Lagged(_)) => continue,
                Err(RecvError::Closed) => break,
            }
        }
    });

    while let Some(Ok(msg)) = receiver.next().await {
        if matches!(msg, Message::Close(_)) {
            break;
        }
    }

    send_task.abort();
}
