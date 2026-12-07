pub mod auth;
pub mod devices;
pub mod health;
pub mod vault;

use axum::{
    extract::{DefaultBodyLimit, Request},
    http::{header, HeaderName, HeaderValue, Method, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{delete, get, post},
    Router,
};
use tower_http::{
    cors::{Any, CorsLayer},
    set_header::SetResponseHeaderLayer,
    trace::TraceLayer,
};

use crate::error::ApiError;
use crate::state::AppState;

/// 4 MiB 单请求体大小限制
const MAX_BODY_BYTES: usize = 4 * 1024 * 1024;

/// 组装完整 Axum Router 与安全中间件栈
pub fn build_router(state: AppState) -> Router {
    let cors = build_cors_layer(&state.config.cors_origins);

    let api_v1 = Router::new()
        .route("/auth/prelogin", post(auth::prelogin))
        .route("/auth/register", post(auth::register))
        .route("/auth/login", post(auth::login))
        .route("/auth/refresh", post(auth::refresh))
        .route("/auth/logout", post(auth::logout))
        .route("/auth/rotate-password", post(auth::rotate_password))
        .route("/auth/rotate-recovery", post(auth::rotate_recovery))
        .route("/auth/recover/challenge", post(auth::recover_challenge))
        .route("/auth/recover/complete", post(auth::recover_complete))
        .route("/vault/sync", get(vault::pull_sync).post(vault::push_sync))
        .route("/vault/ws", get(vault::ws_handler))
        .route("/devices", get(devices::list_devices))
        .route("/devices/{id}", delete(devices::revoke_device));

    Router::new()
        .route("/health", get(health::health))
        .nest("/api/v1", api_v1)
        .fallback(fallback_not_found)
        .layer(middleware::from_fn(normalize_non_json_errors))
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .layer(cors)
        .layer(SetResponseHeaderLayer::overriding(
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            header::X_FRAME_OPTIONS,
            HeaderValue::from_static("DENY"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            header::CACHE_CONTROL,
            HeaderValue::from_static("no-store"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            HeaderName::from_static("referrer-policy"),
            HeaderValue::from_static("no-referrer"),
        ))
        .layer(
            TraceLayer::new_for_http().make_span_with(|req: &Request| {
                // 仅记录 method 与脱敏路径（绝不记录 query string 或请求头）
                tracing::info_span!(
                    "http_request",
                    method = %req.method(),
                    path = %req.uri().path()
                )
            }),
        )
        .with_state(state)
}

async fn fallback_not_found() -> ApiError {
    ApiError::not_found("NOT_FOUND", "请求的 API 接口不存在")
}

/// 确保 405 Method Not Allowed、413 Payload Too Large 等框架级错误也返回统一 JSON 错误结构
async fn normalize_non_json_errors(req: Request, next: Next) -> Response {
    let resp = next.run(req).await;
    let status = resp.status();
    if status.as_u16() < 400 {
        return resp;
    }

    let is_json = resp
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| ct.contains("application/json"));
    if is_json {
        return resp;
    }

    match status {
        StatusCode::PAYLOAD_TOO_LARGE => {
            ApiError::payload_too_large("请求体大小超过 4 MiB 上限").into_response()
        }
        StatusCode::METHOD_NOT_ALLOWED => ApiError::method_not_allowed().into_response(),
        StatusCode::NOT_FOUND => {
            ApiError::not_found("NOT_FOUND", "请求的资源不存在").into_response()
        }
        StatusCode::UNSUPPORTED_MEDIA_TYPE => ApiError::bad_request(
            "INVALID_CONTENT_TYPE",
            "请求头 Content-Type 必须为 application/json",
        )
        .into_response(),
        _ => ApiError::bad_request("REQUEST_ERROR", "请求格式不合法").into_response(),
    }
}

fn build_cors_layer(origins: &[String]) -> CorsLayer {
    let base = CorsLayer::new()
        .allow_methods([
            Method::GET,
            Method::POST,
            Method::DELETE,
            Method::OPTIONS,
        ])
        .allow_headers([
            header::AUTHORIZATION,
            header::CONTENT_TYPE,
            header::ACCEPT,
        ]);

    if origins.iter().any(|o| o == "*") {
        base.allow_origin(Any)
    } else if origins.is_empty() {
        base
    } else {
        let parsed: Vec<HeaderValue> = origins
            .iter()
            .filter_map(|o| HeaderValue::from_str(o).ok())
            .collect();
        base.allow_origin(parsed)
    }
}
