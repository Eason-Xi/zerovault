use std::sync::Arc;

use rand::rngs::OsRng;
use rand::RngCore;
use tokio::sync::Semaphore;
use zeroize::Zeroizing;

use crate::auth::{JwtCodec, ServerVerifier};
use crate::config::ServerConfig;
use crate::ratelimit::RateLimiter;
use crate::storage::{SqliteStorage, Storage};
use crate::ws::WsHub;

/// 未认证 WebSocket 首帧握手全局并发上限（防止半开挂起连接耗尽资源）
pub const MAX_PENDING_WS_HANDSHAKES: usize = 512;

/// 服务端共享应用状态
#[derive(Clone)]
pub struct AppState {
    pub config: Arc<ServerConfig>,
    pub storage: Arc<dyn Storage>,
    pub jwt: JwtCodec,
    pub prelogin_pepper: Arc<Zeroizing<Vec<u8>>>,
    pub verifier: ServerVerifier,
    pub rate_limiter: Arc<RateLimiter>,
    pub ws_hub: Arc<WsHub>,
    pub ws_handshake_semaphore: Arc<Semaphore>,
}

impl AppState {
    /// 根据配置与存储后端构建完整状态，development 模式下自动生成并持久化本地密钥
    pub async fn initialize(config: ServerConfig, storage: Arc<dyn Storage>) -> anyhow::Result<Self> {
        let jwt_secret = match &config.jwt_secret {
            Some(s) => s.clone(),
            None => Zeroizing::new(load_or_generate_secret(&*storage, "jwt_secret").await?),
        };

        let prelogin_pepper = match &config.prelogin_pepper {
            Some(s) => s.clone(),
            None => Zeroizing::new(load_or_generate_secret(&*storage, "prelogin_pepper").await?),
        };

        if config.jwt_secret.is_none() || config.prelogin_pepper.is_none() {
            tracing::warn!(
                "未显式配置 ZV_JWT_SECRET / ZV_PRELOGIN_PEPPER，当前以开发模式从本地数据库加载或生成随机密钥；生产部署请设置环境变量并启用 ZV_ENV=production"
            );
        }

        let jwt = JwtCodec::new(&jwt_secret);
        let verifier = ServerVerifier::new(config.fast_server_hash)
            .map_err(|e| anyhow::anyhow!("初始化服务端哈希器失败: {}", e.message))?;
        let rate_limiter = Arc::new(RateLimiter::new(config.rate_limit_per_min));
        let ws_hub = Arc::new(WsHub::new());
        let ws_handshake_semaphore = Arc::new(Semaphore::new(MAX_PENDING_WS_HANDSHAKES));

        Ok(Self {
            config: Arc::new(config),
            storage,
            jwt,
            prelogin_pepper: Arc::new(prelogin_pepper),
            verifier,
            rate_limiter,
            ws_hub,
            ws_handshake_semaphore,
        })
    }

    /// 便捷使用内置 SQLite 初始化完整状态
    pub async fn with_sqlite(config: ServerConfig) -> anyhow::Result<Self> {
        let storage = Arc::new(SqliteStorage::open(&config.db_path)?);
        Self::initialize(config, storage).await
    }
}

async fn load_or_generate_secret(storage: &dyn Storage, name: &str) -> anyhow::Result<Vec<u8>> {
    let mut raw = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(raw.as_mut());
    let candidate_hex = hex::encode(*raw);
    let stored_hex = storage
        .get_or_create_secret(name, &candidate_hex)
        .await
        .map_err(|e| anyhow::anyhow!("读写服务端持久化密钥 {name} 失败: {}", e.message))?;
    let bytes = hex::decode(stored_hex.trim())?;
    Ok(bytes)
}
