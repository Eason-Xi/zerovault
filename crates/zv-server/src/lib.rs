//! ZeroVault 零知识同步服务端（Axum + Tokio + SQLite）

pub mod auth;
pub mod config;
pub mod error;
pub mod extractors;
pub mod ratelimit;
pub mod routes;
pub mod state;
pub mod storage;
pub mod ws;

pub use config::{ServerConfig, ServerEnv};
pub use routes::build_router;
pub use state::AppState;
pub use storage::{SqliteStorage, Storage};
