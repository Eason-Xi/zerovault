use std::time::Duration;

use axum::{
    extract::{
        ws::{
            rejection::WebSocketUpgradeRejection, CloseFrame, Message, WebSocket, WebSocketUpgrade,
        },
        State,
    },
    http::{
        header::{AUTHORIZATION, HOST, ORIGIN},
        HeaderMap, Uri,
    },
    response::Response,
    Json,
};
use chrono::Utc;
use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use tokio::sync::{broadcast::error::RecvError, OwnedSemaphorePermit};
use tokio::time::MissedTickBehavior;
use zv_core::models::{EncryptedRecord, SyncAccepted, SyncConflict, SyncPushChange};

use crate::auth::{authenticate_token, AuthUser};
use crate::error::ApiError;
use crate::extractors::{ApiJson, ApiQuery};
use crate::routes::auth::ClientIp;
use crate::state::AppState;
use crate::ws::{WsCloseReason, WsSubscription};

/// 首帧认证超时窗口（5 秒）
const WS_AUTH_TIMEOUT: Duration = Duration::from_secs(5);
/// WebSocket 心跳间隔（30 秒）
const WS_PING_INTERVAL: Duration = Duration::from_secs(30);
/// WebSocket 单消息与单帧最大允许字节数（8 KiB，防止未认证超大帧触发内存耗尽）
const WS_MAX_FRAME_BYTES: usize = 8 * 1024;

#[derive(Deserialize)]
pub struct PullQuery {
    #[serde(default)]
    pub since_revision: i64,
    #[serde(default)]
    pub limit: Option<i64>,
}

#[derive(Serialize)]
pub struct PullResponse {
    pub latest_revision: i64,
    pub has_more: bool,
    pub records: Vec<EncryptedRecord>,
}

/// 增量拉取密文记录（revision > since_revision，支持可选 limit 分页）
pub async fn pull_sync(
    State(state): State<AppState>,
    auth: AuthUser,
    ApiQuery(query): ApiQuery<PullQuery>,
) -> Result<Json<PullResponse>, ApiError> {
    if query.since_revision < 0 {
        return Err(ApiError::bad_request(
            "INVALID_REVISION",
            "since_revision 不能为负数",
        ));
    }
    if let Some(lim) = query.limit {
        if !(1..=1000).contains(&lim) {
            return Err(ApiError::bad_request(
                "INVALID_QUERY",
                "limit 必须在 1..=1000 之间",
            ));
        }
    }

    let outcome = state
        .storage
        .pull_sync(auth.user_id, query.since_revision, query.limit)
        .await?;
    Ok(Json(PullResponse {
        latest_revision: outcome.latest_revision,
        has_more: outcome.has_more,
        records: outcome.records,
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
    ApiJson(req): ApiJson<PushRequest>,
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
struct WsAuthFrame {
    #[serde(rename = "type")]
    frame_type: String,
    access_token: String,
}

#[derive(Serialize)]
struct WsAuthOkFrame {
    #[serde(rename = "type")]
    frame_type: &'static str,
}

#[derive(Serialize)]
struct WsAuthErrFrame<'a> {
    #[serde(rename = "type")]
    frame_type: &'static str,
    code: &'a str,
    message: &'a str,
}

fn canonical_authority_with_default_port(scheme: &str, authority: &str) -> String {
    let lower = authority.trim().to_ascii_lowercase();
    let default_suffix = match scheme {
        "https" => ":443",
        "http" => ":80",
        _ => "",
    };
    if !default_suffix.is_empty() && lower.ends_with(default_suffix) {
        lower[..lower.len() - default_suffix.len()].to_string()
    } else {
        lower
    }
}

fn is_same_http_origin(origin: &str, headers: &HeaderMap) -> bool {
    let Ok(parsed_origin) = origin.parse::<Uri>() else {
        return false;
    };
    let scheme = parsed_origin
        .scheme_str()
        .unwrap_or_default()
        .to_ascii_lowercase();
    if scheme != "https" && scheme != "http" {
        return false;
    }
    if headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|p| p.eq_ignore_ascii_case("https"))
        && scheme != "https"
    {
        return false;
    }

    let origin_auth = parsed_origin
        .authority()
        .map(|a| canonical_authority_with_default_port(&scheme, a.as_str()))
        .unwrap_or_default();
    let req_host = headers
        .get(HOST)
        .and_then(|v| v.to_str().ok())
        .map(|h| canonical_authority_with_default_port(&scheme, h))
        .unwrap_or_default();

    !origin_auth.is_empty() && origin_auth == req_host
}

fn verify_ws_origin(cors_origins: &[String], headers: &HeaderMap) -> Result<(), ApiError> {
    let Some(origin_hdr) = headers.get(ORIGIN) else {
        return Ok(());
    };
    let origin = origin_hdr
        .to_str()
        .map_err(|_| ApiError::forbidden("ORIGIN_NOT_ALLOWED", "WebSocket 请求 Origin 编码无效"))?
        .trim();

    if cors_origins.iter().any(|allowed| allowed == "*" || allowed == origin) {
        return Ok(());
    }

    if is_same_http_origin(origin, headers) {
        return Ok(());
    }

    Err(ApiError::forbidden(
        "ORIGIN_NOT_ALLOWED",
        if cors_origins.is_empty() {
            "WebSocket 跨源请求被默认同源安全策略拒绝"
        } else {
            "WebSocket 请求 Origin 不在允许列表中"
        },
    ))
}

/// WebSocket 实时变更订阅端点：
/// - 禁止通过 `?token=` 查询参数传递 JWT（直接 400 `QUERY_TOKEN_FORBIDDEN`）
/// - 严格限制单帧/单消息 <= 8 KiB，且对未认证首帧握手施加全局并发信号量限制
/// - 原生客户端可通过 `Authorization: Bearer <token>` 握手鉴权
/// - 浏览器端不带 `Authorization` 头，升级后限时 5 秒发送首帧 JSON `{"type":"auth","access_token":"<jwt>"}`
pub async fn ws_handler(
    State(state): State<AppState>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    uri: Uri,
    ws: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
) -> Result<Response, ApiError> {
    state.rate_limiter.check_auth("ws", &ip, None)?;

    if let Some(q) = uri.query() {
        if q.split('&').any(|pair| {
            pair.split('=').next().is_some_and(|k| k.eq_ignore_ascii_case("token"))
        }) {
            return Err(ApiError::bad_request(
                "QUERY_TOKEN_FORBIDDEN",
                "禁止通过 URL 查询参数传递认证令牌，请改用 Authorization Bearer 头或首帧 JSON 认证",
            ));
        }
    }

    verify_ws_origin(&state.config.cors_origins, &headers)?;

    if let Some(auth_val) = headers.get(AUTHORIZATION) {
        let auth_str = auth_val.to_str().map_err(|_| {
            ApiError::unauthorized("INVALID_AUTH_HEADER", "Authorization 头编码无效")
        })?;
        let token = auth_str
            .strip_prefix("Bearer ")
            .or_else(|| auth_str.strip_prefix("bearer "))
            .ok_or_else(|| {
                ApiError::unauthorized("INVALID_AUTH_HEADER", "认证头必须使用 Bearer 格式")
            })?;

        let auth = authenticate_token(&state, token).await?;
        let ws = ws
            .map_err(|_| {
                ApiError::bad_request("REQUEST_ERROR", "请求必须携带有效 WebSocket 升级头")
            })?
            .max_message_size(WS_MAX_FRAME_BYTES)
            .max_frame_size(WS_MAX_FRAME_BYTES);
        let sub = state.ws_hub.register(auth.user_id, auth.device_id)?;
        return Ok(ws.on_upgrade(move |socket| run_authenticated_ws(socket, auth, sub)));
    }

    let handshake_permit = state
        .ws_handshake_semaphore
        .clone()
        .try_acquire_owned()
        .map_err(|_| {
            ApiError::too_many_requests(3, "未认证 WebSocket 并发握手队列繁忙，请稍后重试")
        })?;

    let ws = ws
        .map_err(|_| ApiError::bad_request("REQUEST_ERROR", "请求必须携带有效 WebSocket 升级头"))?
        .max_message_size(WS_MAX_FRAME_BYTES)
        .max_frame_size(WS_MAX_FRAME_BYTES);
    Ok(ws.on_upgrade(move |socket| handle_first_frame_auth_ws(socket, state, handshake_permit)))
}

async fn send_close_with_reason(
    sender: &mut futures_util::stream::SplitSink<WebSocket, Message>,
    code: u16,
    reason: &str,
) {
    let _ = sender
        .send(Message::Close(Some(CloseFrame {
            code,
            reason: reason.to_string().into(),
        })))
        .await;
    let _ = sender.close().await;
}

async fn send_auth_error_and_close(
    sender: &mut futures_util::stream::SplitSink<WebSocket, Message>,
    close_code: u16,
    err_code: &str,
    message: &str,
) {
    if let Ok(json) = serde_json::to_string(&WsAuthErrFrame {
        frame_type: "auth_error",
        code: err_code,
        message,
    }) {
        let _ = sender.send(Message::Text(json.into())).await;
    }
    send_close_with_reason(sender, close_code, err_code).await;
}

async fn handle_first_frame_auth_ws(
    socket: WebSocket,
    state: AppState,
    handshake_permit: OwnedSemaphorePermit,
) {
    let (mut sender, mut receiver) = socket.split();

    let first_frame = tokio::time::timeout(WS_AUTH_TIMEOUT, async {
        while let Some(msg_res) = receiver.next().await {
            match msg_res {
                Ok(Message::Ping(data)) => {
                    let _ = sender.send(Message::Pong(data)).await;
                }
                Ok(Message::Pong(_)) => continue,
                Ok(Message::Text(txt)) => return Ok(txt.to_string()),
                Ok(Message::Close(_)) => return Err(("CLIENT_CLOSED", "客户端已关闭连接")),
                Ok(_) => return Err(("INVALID_AUTH_FRAME", "首帧认证必须为 JSON 文本消息")),
                Err(_) => return Err(("WS_READ_ERROR", "读取认证帧失败")),
            }
        }
        Err(("CLIENT_CLOSED", "连接在认证前已断开"))
    })
    .await;

    let raw_text = match first_frame {
        Ok(Ok(txt)) => txt,
        Ok(Err((code, msg))) => {
            if code == "WS_READ_ERROR" {
                let _ = sender.close().await;
            } else if code != "CLIENT_CLOSED" {
                send_auth_error_and_close(&mut sender, 4001, code, msg).await;
            }
            return;
        }
        Err(_) => {
            send_auth_error_and_close(
                &mut sender,
                4008,
                "AUTH_TIMEOUT",
                "WebSocket 首帧认证超时",
            )
            .await;
            return;
        }
    };

    let Ok(frame) = serde_json::from_str::<WsAuthFrame>(&raw_text) else {
        send_auth_error_and_close(
            &mut sender,
            4001,
            "INVALID_AUTH_FRAME",
            "首帧认证格式错误，期望 {\"type\":\"auth\",\"access_token\":\"...\"}",
        )
        .await;
        return;
    };

    if frame.frame_type != "auth" {
        send_auth_error_and_close(
            &mut sender,
            4001,
            "INVALID_AUTH_FRAME",
            "首帧 type 必须为 auth",
        )
        .await;
        return;
    }

    let auth = match authenticate_token(&state, &frame.access_token).await {
        Ok(a) => a,
        Err(err) => {
            send_auth_error_and_close(&mut sender, 4001, err.code, &err.message).await;
            return;
        }
    };

    let sub = match state.ws_hub.register(auth.user_id, auth.device_id) {
        Ok(s) => s,
        Err(err) => {
            send_auth_error_and_close(&mut sender, 4029, err.code, &err.message).await;
            return;
        }
    };
    // 首帧认证与连接配额校验完成，立即释放未认证握手许可供后续新连接使用
    drop(handshake_permit);

    if let Ok(ok_json) = serde_json::to_string(&WsAuthOkFrame {
        frame_type: "auth_ok",
    }) {
        if sender.send(Message::Text(ok_json.into())).await.is_err() {
            return;
        }
    }

    run_ws_loop(sender, receiver, auth, sub).await;
}

async fn run_authenticated_ws(socket: WebSocket, auth: AuthUser, sub: WsSubscription) {
    let (sender, receiver) = socket.split();
    run_ws_loop(sender, receiver, auth, sub).await;
}

async fn run_ws_loop(
    mut sender: futures_util::stream::SplitSink<WebSocket, Message>,
    mut receiver: futures_util::stream::SplitStream<WebSocket>,
    auth: AuthUser,
    mut sub: WsSubscription,
) {
    let mut ping_interval = tokio::time::interval(WS_PING_INTERVAL);
    ping_interval.set_missed_tick_behavior(MissedTickBehavior::Delay);
    // 跳过首次立即触发的 tick
    ping_interval.tick().await;

    let now_secs = Utc::now().timestamp();
    let remaining_secs = auth.exp.saturating_sub(now_secs).max(0) as u64;
    let expiry_sleep = tokio::time::sleep(Duration::from_secs(remaining_secs));
    tokio::pin!(expiry_sleep);

    loop {
        tokio::select! {
            recv_res = sub.rx.recv() => {
                match recv_res {
                    Ok(msg) => {
                        if sender.send(Message::Text(msg.into())).await.is_err() {
                            break;
                        }
                    }
                    Err(RecvError::Lagged(_)) => continue,
                    Err(RecvError::Closed) => break,
                }
            }
            changed = sub.close_rx.changed() => {
                if changed.is_err() {
                    break;
                }
                let reason = *sub.close_rx.borrow();
                if let Some(reason) = reason {
                    let (code, txt) = match reason {
                        WsCloseReason::Revoked => (4003, "session_revoked"),
                        WsCloseReason::TokenExpired => (4001, "token_expired"),
                    };
                    send_close_with_reason(&mut sender, code, txt).await;
                    break;
                }
            }
            _ = &mut expiry_sleep => {
                send_close_with_reason(&mut sender, 4001, "token_expired").await;
                break;
            }
            _ = ping_interval.tick() => {
                if sender.send(Message::Ping(vec![].into())).await.is_err() {
                    break;
                }
            }
            client_msg = receiver.next() => {
                match client_msg {
                    Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                    Some(Ok(Message::Ping(data))) => {
                        if sender.send(Message::Pong(data)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(_)) => {}
                }
            }
        }
    }
}
