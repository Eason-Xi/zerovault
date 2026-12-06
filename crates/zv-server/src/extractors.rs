use axum::{
    extract::{
        path::ErrorKind as PathErrorKind,
        rejection::{JsonRejection, PathRejection, QueryRejection},
        FromRequest, FromRequestParts, Path, Query, Request,
    },
    http::request::Parts,
    Json,
};
use serde::de::DeserializeOwned;

use crate::error::ApiError;

/// 将 Axum JSON 解析与 Content-Type 拒绝统一转化为规范 JSON 错误结构
pub struct ApiJson<T>(pub T);

impl<S, T> FromRequest<S> for ApiJson<T>
where
    S: Send + Sync,
    T: DeserializeOwned,
{
    type Rejection = ApiError;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        match Json::<T>::from_request(req, state).await {
            Ok(Json(value)) => Ok(Self(value)),
            Err(rejection) => {
                let err = match rejection {
                    JsonRejection::BytesRejection(_) => {
                        ApiError::payload_too_large("请求体大小超出限制或无法读取")
                    }
                    JsonRejection::MissingJsonContentType(_) => ApiError::bad_request(
                        "INVALID_CONTENT_TYPE",
                        "请求头 Content-Type 必须为 application/json",
                    ),
                    JsonRejection::JsonDataError(_) | JsonRejection::JsonSyntaxError(_) => {
                        ApiError::bad_request("INVALID_JSON", "请求体 JSON 格式或字段不合法")
                    }
                    _ => ApiError::bad_request("INVALID_JSON", "无法解析 JSON 请求体"),
                };
                Err(err)
            }
        }
    }
}

/// 将 URL Query 解析拒绝转化为规范 JSON 错误结构
pub struct ApiQuery<T>(pub T);

impl<S, T> FromRequestParts<S> for ApiQuery<T>
where
    S: Send + Sync,
    T: DeserializeOwned,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        match Query::<T>::from_request_parts(parts, state).await {
            Ok(Query(value)) => Ok(Self(value)),
            Err(QueryRejection::FailedToDeserializeQueryString(_)) => Err(ApiError::bad_request(
                "INVALID_QUERY",
                "URL 查询参数格式或类型无效",
            )),
            Err(_) => Err(ApiError::bad_request("INVALID_QUERY", "查询参数无效")),
        }
    }
}

/// 将 Path 参数解析拒绝转化为规范 JSON 错误结构
pub struct ApiPath<T>(pub T);

impl<S, T> FromRequestParts<S> for ApiPath<T>
where
    S: Send + Sync,
    T: DeserializeOwned + Send,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        match Path::<T>::from_request_parts(parts, state).await {
            Ok(Path(value)) => Ok(Self(value)),
            Err(PathRejection::FailedToDeserializePathParams(inner)) => {
                let msg = match inner.kind() {
                    PathErrorKind::ParseError { .. } => "路径参数格式无效",
                    _ => "路径参数无效",
                };
                Err(ApiError::bad_request("INVALID_PATH", msg))
            }
            Err(_) => Err(ApiError::bad_request("INVALID_PATH", "路径参数无效")),
        }
    }
}
