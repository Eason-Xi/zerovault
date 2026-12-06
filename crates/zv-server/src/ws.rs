use std::collections::HashMap;
use std::sync::Mutex;

use serde::Serialize;
use tokio::sync::broadcast;
use uuid::Uuid;

/// 密码库变更推送消息（零明文元数据）
#[derive(Debug, Clone, Serialize)]
pub struct VaultUpdatedEvent {
    #[serde(rename = "type")]
    pub event_type: &'static str,
    pub revision: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_device_id: Option<Uuid>,
}

/// 按 user_id 隔离的 WebSocket 实时通知中心
#[derive(Debug, Default)]
pub struct WsHub {
    channels: Mutex<HashMap<Uuid, broadcast::Sender<String>>>,
}

impl WsHub {
    pub fn new() -> Self {
        Self::default()
    }

    /// 为指定用户订阅实时变更通知接收端
    pub fn subscribe(&self, user_id: Uuid) -> broadcast::Receiver<String> {
        let mut map = self.channels.lock().expect("ws hub lock poisoned");
        let sender = map.entry(user_id).or_insert_with(|| {
            let (tx, _) = broadcast::channel(64);
            tx
        });
        sender.subscribe()
    }

    /// 广播 `vault_updated` 通知至该用户的所有在线设备连接
    pub fn notify_vault_updated(
        &self,
        user_id: Uuid,
        revision: i64,
        source_device_id: Option<Uuid>,
    ) {
        let sender_opt = {
            let mut map = self.channels.lock().expect("ws hub lock poisoned");
            // 若无订阅者则顺便清理空通道
            if let Some(tx) = map.get(&user_id) {
                if tx.receiver_count() == 0 {
                    map.remove(&user_id);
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
}
