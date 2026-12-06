use std::fmt;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::crypto::aead::CipherEnvelope;

/// 同步记录作用域（最小元数据原则，服务端仅感知 item 或 folder）
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecordScope {
    Item,
    Folder,
}

impl fmt::Display for RecordScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Item => write!(f, "item"),
            Self::Folder => write!(f, "folder"),
        }
    }
}

/// 服务端保存与下发的加密记录信封（无任何明文业务字段）
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedRecord {
    pub id: Uuid,
    pub record_scope: RecordScope,
    pub revision: i64,
    pub deleted: bool,
    pub updated_at: DateTime<Utc>,
    pub envelope: CipherEnvelope,
}

/// 客户端增量推送的单条变更请求
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncPushChange {
    pub id: Uuid,
    pub record_scope: RecordScope,
    pub expected_revision: i64,
    pub deleted: bool,
    pub envelope: CipherEnvelope,
}

/// 服务端接受的同步变更回执
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncAccepted {
    pub id: Uuid,
    pub record_scope: RecordScope,
    pub revision: i64,
    pub updated_at: DateTime<Utc>,
}

/// 乐观并发冲突详情（返回服务端最新密文记录供客户端合并处理）
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncConflict {
    pub id: Uuid,
    pub record_scope: RecordScope,
    pub expected_revision: i64,
    pub server_record: EncryptedRecord,
}
