pub mod models;
pub mod sqlite;

use std::future::Future;
use std::pin::Pin;

use chrono::{DateTime, Utc};
use uuid::Uuid;
use zv_core::crypto::{CipherEnvelope, KdfParams};
use zv_core::models::SyncPushChange;

use crate::error::ApiError;
pub use models::{DeviceRecord, RefreshOutcome, SyncPullOutcome, SyncPushOutcome, UserRecord};
pub use sqlite::{validate_record_envelope, validate_wrapped_key_envelope, SqliteStorage};

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, ApiError>> + Send + 'a>>;

/// 服务端持久化抽象接口（当前默认 SQLite 实现，后续可扩展 PostgreSQL 等）
pub trait Storage: Send + Sync {
    /// 获取或原子初始化持久化服务端密钥（仅用于 development 自动密钥）
    fn get_or_create_secret<'a>(
        &'a self,
        name: &'a str,
        generated_hex: &'a str,
    ) -> BoxFuture<'a, String>;

    fn find_user_by_email<'a>(&'a self, canonical_email: &'a str)
        -> BoxFuture<'a, Option<UserRecord>>;

    fn find_user_by_id(&self, user_id: Uuid) -> BoxFuture<'_, Option<UserRecord>>;

    fn create_user_with_device(
        &self,
        user: UserRecord,
        device: DeviceRecord,
    ) -> BoxFuture<'_, ()>;

    fn create_device(&self, device: DeviceRecord) -> BoxFuture<'_, ()>;

    fn get_device(&self, device_id: Uuid) -> BoxFuture<'_, Option<DeviceRecord>>;

    fn list_devices(&self, user_id: Uuid) -> BoxFuture<'_, Vec<DeviceRecord>>;

    fn revoke_device(&self, user_id: Uuid, device_id: Uuid) -> BoxFuture<'_, bool>;

    /// 原子执行 Refresh Token 轮换；若命中已使用旧 token 则立刻撤销整台设备会话
    fn rotate_refresh_token<'a>(
        &'a self,
        old_hash: &'a str,
        new_hash: &'a str,
        new_expires_at: DateTime<Utc>,
        now: DateTime<Utc>,
    ) -> BoxFuture<'a, RefreshOutcome>;

    /// 在单事务内更新主密码认证资料与封装密钥，并撤销除当前设备外的所有其他会话
    #[allow(clippy::too_many_arguments)]
    fn rotate_password_atomic(
        &self,
        user_id: Uuid,
        current_device_id: Uuid,
        new_kdf: KdfParams,
        new_kdf_salt: String,
        new_auth_hash: String,
        new_wrapped_vault_key: CipherEnvelope,
        now: DateTime<Utc>,
    ) -> BoxFuture<'_, ()>;

    /// 在单事务内通过恢复流程重置主密码（可选同步轮换恢复码），并撤销全部已有设备会话
    #[allow(clippy::too_many_arguments)]
    fn recover_password_atomic(
        &self,
        user_id: Uuid,
        new_kdf: KdfParams,
        new_kdf_salt: String,
        new_auth_hash: String,
        new_wrapped_vault_key: CipherEnvelope,
        new_recovery: Option<(String, CipherEnvelope)>,
        now: DateTime<Utc>,
    ) -> BoxFuture<'_, ()>;

    /// 在单事务内轮换恢复码认证哈希与恢复封装密钥（立即吊销旧恢复码）
    fn rotate_recovery_atomic(
        &self,
        user_id: Uuid,
        new_recovery_auth_hash: String,
        new_recovery_wrapped_vault_key: CipherEnvelope,
        now: DateTime<Utc>,
    ) -> BoxFuture<'_, ()>;

    /// 在只读事务内按单调递增 revision 拉取增量加密记录（支持可选 limit 分页）
    fn pull_sync(
        &self,
        user_id: Uuid,
        since_revision: i64,
        limit: Option<i64>,
    ) -> BoxFuture<'_, SyncPullOutcome>;

    /// 在单事务内以乐观并发语义原子提交变更批
    fn push_sync_atomic(
        &self,
        user_id: Uuid,
        changes: Vec<SyncPushChange>,
        now: DateTime<Utc>,
    ) -> BoxFuture<'_, SyncPushOutcome>;
}
