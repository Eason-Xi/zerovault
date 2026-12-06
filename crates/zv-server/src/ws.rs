use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use serde::Serialize;
use tokio::sync::{broadcast, watch};
use uuid::Uuid;

use crate::error::ApiError;

/// 单用户最多允许并发 WebSocket 连接数
pub const MAX_WS_PER_USER: usize = 16;
/// 全局最多允许并发 WebSocket 连接数
pub const MAX_WS_GLOBAL: usize = 10_000;

/// 服务端主动关闭活跃 WebSocket 的原因（对应自定义 Close Code）
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WsCloseReason {
    Revoked = 4003,
    TokenExpired = 4001,
}

/// 密码库变更推送消息（零明文元数据）
#[derive(Debug, Clone, Serialize)]
pub struct VaultUpdatedEvent {
    #[serde(rename = "type")]
    pub event_type: &'static str,
    pub revision: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_device_id: Option<Uuid>,
}

type ConnHandle = (u64, watch::Sender<Option<WsCloseReason>>);
type UserConnections = HashMap<Uuid, Vec<ConnHandle>>;

struct HubInner {
    channels: HashMap<Uuid, broadcast::Sender<String>>,
    /// user_id -> device_id -> [(conn_id, close_tx)]
    connections: HashMap<Uuid, UserConnections>,
    total_connections: usize,
    next_conn_id: u64,
}

/// 活跃 WebSocket 连接的 RAII 守卫，退出时自动注销连接并清理空通道
pub struct WsConnGuard {
    inner: Arc<Mutex<HubInner>>,
    user_id: Uuid,
    device_id: Uuid,
    conn_id: u64,
}

impl Drop for WsConnGuard {
    fn drop(&mut self) {
        if let Ok(mut hub) = self.inner.lock() {
            let mut remove_user = false;
            let mut removed = 0usize;
            if let Some(dev_map) = hub.connections.get_mut(&self.user_id) {
                if let Some(list) = dev_map.get_mut(&self.device_id) {
                    let before = list.len();
                    list.retain(|(id, _)| *id != self.conn_id);
                    removed = before.saturating_sub(list.len());
                    if list.is_empty() {
                        dev_map.remove(&self.device_id);
                    }
                }
                if dev_map.is_empty() {
                    remove_user = true;
                }
            }
            hub.total_connections = hub.total_connections.saturating_sub(removed);
            if remove_user {
                hub.connections.remove(&self.user_id);
                hub.channels.remove(&self.user_id);
            }
        }
    }
}

/// WebSocket 订阅句柄（字段顺序确保 rx 释放后守卫清理）
pub struct WsSubscription {
    pub rx: broadcast::Receiver<String>,
    pub close_rx: watch::Receiver<Option<WsCloseReason>>,
    pub _guard: WsConnGuard,
}

/// 按 `(user_id, device_id)` 隔离并支持即时断连的 WebSocket 通知中心
#[derive(Clone)]
pub struct WsHub {
    inner: Arc<Mutex<HubInner>>,
}

impl Default for WsHub {
    fn default() -> Self {
        Self::new()
    }
}

impl WsHub {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(HubInner {
                channels: HashMap::new(),
                connections: HashMap::new(),
                total_connections: 0,
                next_conn_id: 1,
            })),
        }
    }

    /// 注册一台已认证设备的 WebSocket 连接并检查单用户与全局并发配额
    pub fn register(&self, user_id: Uuid, device_id: Uuid) -> Result<WsSubscription, ApiError> {
        let mut hub = self
            .inner
            .lock()
            .map_err(|_| ApiError::internal("ws hub lock poisoned"))?;

        if hub.total_connections >= MAX_WS_GLOBAL {
            return Err(ApiError::too_many_requests(
                5,
                "服务端 WebSocket 连接总数已达上限",
            ));
        }

        let user_conn_count: usize = hub
            .connections
            .get(&user_id)
            .map(|devs| devs.values().map(Vec::len).sum())
            .unwrap_or(0);
        if user_conn_count >= MAX_WS_PER_USER {
            return Err(ApiError::too_many_requests(
                5,
                "当前账户活跃 WebSocket 连接数已达上限",
            ));
        }

        let conn_id = hub.next_conn_id;
        hub.next_conn_id = hub.next_conn_id.wrapping_add(1);
        hub.total_connections += 1;

        let (close_tx, close_rx) = watch::channel(None);
        hub.connections
            .entry(user_id)
            .or_default()
            .entry(device_id)
            .or_default()
            .push((conn_id, close_tx));

        let rx = hub
            .channels
            .entry(user_id)
            .or_insert_with(|| {
                let (tx, _) = broadcast::channel(64);
                tx
            })
            .subscribe();

        Ok(WsSubscription {
            rx,
            close_rx,
            _guard: WsConnGuard {
                inner: Arc::clone(&self.inner),
                user_id,
                device_id,
                conn_id,
            },
        })
    }

    /// 广播 `vault_updated` 通知至该用户的所有在线设备连接
    pub fn notify_vault_updated(
        &self,
        user_id: Uuid,
        revision: i64,
        source_device_id: Option<Uuid>,
    ) {
        let sender_opt = {
            let mut hub = self.inner.lock().expect("ws hub lock poisoned");
            if let Some(tx) = hub.channels.get(&user_id) {
                if tx.receiver_count() == 0 {
                    hub.channels.remove(&user_id);
                    None
                } else {
                    Some(tx.clone())
                }
            } else {
                None
            }
        };

        if let Some(tx) = sender_opt {
            let payload = VaultUpdatedEvent {
                event_type: "vault_updated",
                revision,
                source_device_id,
            };
            if let Ok(text) = serde_json::to_string(&payload) {
                let _ = tx.send(text);
            }
        }
    }

    /// 立即主动断开指定设备的全部活跃 WebSocket 连接
    pub fn disconnect_device(&self, user_id: Uuid, device_id: Uuid) {
        let senders: Vec<watch::Sender<Option<WsCloseReason>>> = {
            let hub = self.inner.lock().expect("ws hub lock poisoned");
            hub.connections
                .get(&user_id)
                .and_then(|devs| devs.get(&device_id))
                .map(|list| list.iter().map(|(_, tx)| tx.clone()).collect())
                .unwrap_or_default()
        };
        for tx in senders {
            let _ = tx.send(Some(WsCloseReason::Revoked));
        }
    }

    /// 立即断开用户除当前设备外的所有其他设备的 WebSocket 连接（改密场景）
    pub fn disconnect_other_devices(&self, user_id: Uuid, keep_device_id: Uuid) {
        let senders: Vec<watch::Sender<Option<WsCloseReason>>> = {
            let hub = self.inner.lock().expect("ws hub lock poisoned");
            hub.connections
                .get(&user_id)
                .map(|devs| {
                    devs.iter()
                        .filter(|(did, _)| **did != keep_device_id)
                        .flat_map(|(_, list)| list.iter().map(|(_, tx)| tx.clone()))
                        .collect()
                })
                .unwrap_or_default()
        };
        for tx in senders {
            let _ = tx.send(Some(WsCloseReason::Revoked));
        }
    }

    /// 立即断开某用户的全部活跃 WebSocket 连接（恢复重置场景）
    pub fn disconnect_user(&self, user_id: Uuid) {
        let senders: Vec<watch::Sender<Option<WsCloseReason>>> = {
            let hub = self.inner.lock().expect("ws hub lock poisoned");
            hub.connections
                .get(&user_id)
                .map(|devs| {
                    devs.values()
                        .flat_map(|list| list.iter().map(|(_, tx)| tx.clone()))
                        .collect()
                })
                .unwrap_or_default()
        };
        for tx in senders {
            let _ = tx.send(Some(WsCloseReason::Revoked));
        }
    }
}
