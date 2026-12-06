use chrono::{DateTime, Utc};
use uuid::Uuid;
use zv_core::crypto::{CipherEnvelope, KdfParams};
use zv_core::models::{SyncAccepted, SyncConflict};

/// 存储层用户账户记录
#[derive(Debug, Clone)]
pub struct UserRecord {
    pub id: Uuid,
    pub email: String,
    pub kdf: KdfParams,
    pub kdf_salt: String,
    pub auth_verifier_hash: String,
    pub recovery_auth_verifier_hash: String,
    pub master_wrapped_vault_key: CipherEnvelope,
    pub recovery_wrapped_vault_key: CipherEnvelope,
    pub current_revision: i64,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// 存储层设备会话记录
#[derive(Debug, Clone)]
pub struct DeviceRecord {
    pub id: Uuid,
    pub user_id: Uuid,
    pub device_name: String,
    pub platform: String,
    pub refresh_token_hash: String,
    pub refresh_expires_at: DateTime<Utc>,
    pub revoked: bool,
    pub created_at: DateTime<Utc>,
    pub last_seen_at: DateTime<Utc>,
}

/// Refresh Token 轮换执行结果
#[derive(Debug, Clone)]
pub enum RefreshOutcome {
    Rotated {
        user_id: Uuid,
        device_id: Uuid,
        new_refresh_expires_at: DateTime<Utc>,
    },
    /// 检测到已使用旧 token 重放：存储层已同时撤销该设备会话
    Reused {
        user_id: Uuid,
        device_id: Uuid,
    },
    /// Token 不存在、已过期或设备已被撤销
    Invalid,
}

/// 批量同步推送原子提交结果
#[derive(Debug, Clone)]
pub struct SyncPushOutcome {
    pub new_revision: i64,
    pub accepted: Vec<SyncAccepted>,
    pub conflicts: Vec<SyncConflict>,
}
