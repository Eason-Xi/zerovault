use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use chrono::{DateTime, Duration, Utc};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use uuid::Uuid;
use zv_core::crypto::{
    CipherEnvelope, KdfParams, AEAD_ALGORITHM, ENVELOPE_VERSION, KEY_LEN, NONCE_LEN,
};
use zv_core::models::{EncryptedRecord, RecordScope, SyncAccepted, SyncConflict, SyncPushChange};

use crate::error::ApiError;
use crate::storage::{
    BoxFuture, DeviceRecord, RefreshOutcome, Storage, SyncPullOutcome, SyncPushOutcome, UserRecord,
};

/// 封装 32B VaultKey 的密文固定长度（32B key + 16B Poly1305 tag = 48 字节）
pub const WRAPPED_KEY_CT_LEN: usize = KEY_LEN + 16;
/// 单条同步记录最大密文字节数（256 KiB）
pub const MAX_RECORD_CT_LEN: usize = 256 * 1024;
/// 已使用 Refresh Token 历史保留天数
const USED_TOKEN_RETENTION_DAYS: i64 = 90;
/// 已撤销或已过期设备会话历史保留天数
const STALE_DEVICE_RETENTION_DAYS: i64 = 30;
/// 单用户最大活跃设备会话数（超出时自动撤销最久未活跃的旧设备）
const MAX_ACTIVE_DEVICES_PER_USER: i64 = 64;

/// 基于 SQLite（`rusqlite` bundled + WAL 模式）的零外置依赖存储实现
#[derive(Clone)]
pub struct SqliteStorage {
    conn: Arc<Mutex<Connection>>,
}

impl SqliteStorage {
    /// 打开数据库文件并强制收敛目录（0700）与库/WAL/SHM 文件权限（0600），然后执行幂等迁移
    pub fn open(path: impl AsRef<Path>) -> anyhow::Result<Self> {
        let path_ref = path.as_ref();
        if let Some(parent) = path_ref.parent() {
            if !parent.as_os_str().is_empty() && parent != Path::new(".") {
                let existed = parent.exists();
                fs::create_dir_all(parent)?;
                if !existed {
                    set_dir_0700(parent)?;
                }
            }
        }

        ensure_private_db_file(path_ref)?;

        let conn = Connection::open(path_ref)?;
        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA foreign_keys = ON;
            PRAGMA busy_timeout = 5000;
            PRAGMA synchronous = NORMAL;
            ",
        )?;

        Self::migrate(&conn)?;
        enforce_db_sidecar_permissions(path_ref)?;

        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    fn migrate(conn: &Connection) -> anyhow::Result<()> {
        conn.execute_batch(
            "
            CREATE TABLE IF NOT EXISTS schema_migrations (
                version INTEGER PRIMARY KEY,
                applied_at TEXT NOT NULL
            );
            ",
        )?;

        let applied: Option<i64> = conn
            .query_row(
                "SELECT version FROM schema_migrations WHERE version = 1",
                [],
                |row| row.get(0),
            )
            .optional()?;

        if applied.is_none() {
            conn.execute_batch(
                "
                BEGIN IMMEDIATE;

                CREATE TABLE IF NOT EXISTS users (
                    id TEXT PRIMARY KEY,
                    email TEXT NOT NULL UNIQUE,
                    kdf_json TEXT NOT NULL,
                    kdf_salt TEXT NOT NULL,
                    auth_verifier_hash TEXT NOT NULL,
                    recovery_auth_verifier_hash TEXT NOT NULL,
                    master_wrapped_vault_key_json TEXT NOT NULL,
                    recovery_wrapped_vault_key_json TEXT NOT NULL,
                    current_revision INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS devices (
                    id TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    device_name TEXT NOT NULL,
                    platform TEXT NOT NULL,
                    refresh_token_hash TEXT NOT NULL UNIQUE,
                    refresh_expires_at TEXT NOT NULL,
                    revoked INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL,
                    last_seen_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_devices_user_id ON devices(user_id);

                CREATE TABLE IF NOT EXISTS used_refresh_tokens (
                    token_hash TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL,
                    device_id TEXT NOT NULL,
                    used_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS vault_records (
                    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    id TEXT NOT NULL,
                    record_scope TEXT NOT NULL,
                    revision INTEGER NOT NULL,
                    deleted INTEGER NOT NULL DEFAULT 0,
                    updated_at TEXT NOT NULL,
                    envelope_json TEXT NOT NULL,
                    PRIMARY KEY (user_id, id)
                );
                CREATE INDEX IF NOT EXISTS idx_vault_records_user_rev
                    ON vault_records(user_id, revision);

                CREATE TABLE IF NOT EXISTS server_secrets (
                    name TEXT PRIMARY KEY,
                    value_hex TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                INSERT INTO schema_migrations (version, applied_at)
                VALUES (1, datetime('now'));

                COMMIT;
                ",
            )?;
        }
        Ok(())
    }

    async fn run_blocking<F, T>(&self, f: F) -> Result<T, ApiError>
    where
        F: FnOnce(&mut Connection) -> Result<T, ApiError> + Send + 'static,
        T: Send + 'static,
    {
        let conn = Arc::clone(&self.conn);
        tokio::task::spawn_blocking(move || {
            let mut guard = conn
                .lock()
                .map_err(|_| ApiError::internal("sqlite mutex poisoned"))?;
            f(&mut guard)
        })
        .await
        .map_err(|e| ApiError::internal(format!("sqlite blocking task join failed: {e}")))?
    }
}

#[cfg(unix)]
fn set_dir_0700(dir: &Path) -> anyhow::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    Ok(())
}

#[cfg(not(unix))]
fn set_dir_0700(_dir: &Path) -> anyhow::Result<()> {
    Ok(())
}

#[cfg(unix)]
fn ensure_private_db_file(path: &Path) -> anyhow::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    if path.to_str() == Some(":memory:") {
        return Ok(());
    }
    if !path.exists() {
        let _ = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(path)?;
    } else {
        tighten_file_0600(path)?;
    }
    Ok(())
}

#[cfg(not(unix))]
fn ensure_private_db_file(_path: &Path) -> anyhow::Result<()> {
    Ok(())
}

#[cfg(unix)]
fn enforce_db_sidecar_permissions(db_path: &Path) -> anyhow::Result<()> {
    if db_path.to_str() == Some(":memory:") {
        return Ok(());
    }
    tighten_file_0600(db_path)?;
    for suffix in ["-wal", "-shm"] {
        let sidecar = PathBuf::from(format!("{}{suffix}", db_path.display()));
        if sidecar.exists() {
            tighten_file_0600(&sidecar)?;
        }
    }
    Ok(())
}

#[cfg(not(unix))]
fn enforce_db_sidecar_permissions(_db_path: &Path) -> anyhow::Result<()> {
    Ok(())
}

#[cfg(unix)]
fn tighten_file_0600(path: &Path) -> anyhow::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() {
        anyhow::bail!("拒绝打开符号链接数据库文件: {}", path.display());
    }
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        tracing::warn!(
            path = %path.display(),
            old_mode = format!("{mode:o}"),
            "database_file_permissions_too_permissive_tightening_to_0600"
        );
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

fn parse_dt(s: &str) -> Result<DateTime<Utc>, ApiError> {
    DateTime::parse_from_rfc3339(s)
        .map(|dt| dt.with_timezone(&Utc))
        .map_err(|e| ApiError::internal(format!("invalid datetime in db: {e}")))
}

fn parse_uuid(s: &str) -> Result<Uuid, ApiError> {
    Uuid::parse_str(s).map_err(|e| ApiError::internal(format!("invalid uuid in db: {e}")))
}

fn parse_scope(s: &str) -> Result<RecordScope, ApiError> {
    match s {
        "item" => Ok(RecordScope::Item),
        "folder" => Ok(RecordScope::Folder),
        other => Err(ApiError::internal(format!("invalid record_scope in db: {other}"))),
    }
}

fn decode_envelope_ct(env: &CipherEnvelope) -> Result<Vec<u8>, ApiError> {
    if env.v != ENVELOPE_VERSION {
        return Err(ApiError::bad_request(
            "INVALID_ENVELOPE",
            format!("信封版本 {} 不受支持", env.v),
        ));
    }
    if env.alg != AEAD_ALGORITHM {
        return Err(ApiError::bad_request(
            "INVALID_ENVELOPE",
            format!("信封算法 {} 不受支持", env.alg),
        ));
    }
    let nonce = URL_SAFE_NO_PAD
        .decode(env.nonce.trim())
        .map_err(|_| ApiError::bad_request("INVALID_ENVELOPE", "信封 nonce 非法"))?;
    if nonce.len() != NONCE_LEN {
        return Err(ApiError::bad_request(
            "INVALID_ENVELOPE",
            "信封 nonce 长度必须为 24 字节",
        ));
    }
    let ct = URL_SAFE_NO_PAD
        .decode(env.ct.trim())
        .map_err(|_| ApiError::bad_request("INVALID_ENVELOPE", "信封 ct 非法"))?;
    if ct.len() < 16 {
        return Err(ApiError::bad_request(
            "INVALID_ENVELOPE",
            "信封 ct 长度不足认证标签长度",
        ));
    }
    Ok(ct)
}

/// 校验 VaultKey 封装信封（固定 48 字节：32B VaultKey + 16B Tag）
pub fn validate_wrapped_key_envelope(env: &CipherEnvelope) -> Result<(), ApiError> {
    let ct = decode_envelope_ct(env)?;
    if ct.len() != WRAPPED_KEY_CT_LEN {
        return Err(ApiError::bad_request(
            "INVALID_ENVELOPE",
            format!(
                "封装密钥信封密文长度必须为 {} 字节，当前为 {} 字节",
                WRAPPED_KEY_CT_LEN,
                ct.len()
            ),
        ));
    }
    Ok(())
}

/// 校验同步业务记录信封（不超过 256 KiB 单条上限）
pub fn validate_record_envelope(env: &CipherEnvelope) -> Result<(), ApiError> {
    let ct = decode_envelope_ct(env)?;
    if ct.len() > MAX_RECORD_CT_LEN {
        return Err(ApiError::bad_request(
            "ENVELOPE_TOO_LARGE",
            format!("单条密文信封超过 {} 字节安全上限", MAX_RECORD_CT_LEN),
        ));
    }
    Ok(())
}

fn row_to_user(row: &rusqlite::Row<'_>) -> rusqlite::Result<UserRecord> {
    let id_s: String = row.get(0)?;
    let email: String = row.get(1)?;
    let kdf_json: String = row.get(2)?;
    let kdf_salt: String = row.get(3)?;
    let auth_verifier_hash: String = row.get(4)?;
    let recovery_auth_verifier_hash: String = row.get(5)?;
    let master_wrap_json: String = row.get(6)?;
    let recovery_wrap_json: String = row.get(7)?;
    let current_revision: i64 = row.get(8)?;
    let created_s: String = row.get(9)?;
    let updated_s: String = row.get(10)?;

    let to_err = |e: String| {
        rusqlite::Error::FromSqlConversionFailure(
            0,
            rusqlite::types::Type::Text,
            Box::new(std::io::Error::new(std::io::ErrorKind::InvalidData, e)),
        )
    };

    Ok(UserRecord {
        id: Uuid::parse_str(&id_s).map_err(|e| to_err(e.to_string()))?,
        email,
        kdf: serde_json::from_str(&kdf_json).map_err(|e| to_err(e.to_string()))?,
        kdf_salt,
        auth_verifier_hash,
        recovery_auth_verifier_hash,
        master_wrapped_vault_key: serde_json::from_str(&master_wrap_json)
            .map_err(|e| to_err(e.to_string()))?,
        recovery_wrapped_vault_key: serde_json::from_str(&recovery_wrap_json)
            .map_err(|e| to_err(e.to_string()))?,
        current_revision,
        created_at: DateTime::parse_from_rfc3339(&created_s)
            .map(|d| d.with_timezone(&Utc))
            .map_err(|e| to_err(e.to_string()))?,
        updated_at: DateTime::parse_from_rfc3339(&updated_s)
            .map(|d| d.with_timezone(&Utc))
            .map_err(|e| to_err(e.to_string()))?,
    })
}

fn row_to_device(row: &rusqlite::Row<'_>) -> rusqlite::Result<DeviceRecord> {
    let id_s: String = row.get(0)?;
    let user_id_s: String = row.get(1)?;
    let device_name: String = row.get(2)?;
    let platform: String = row.get(3)?;
    let refresh_token_hash: String = row.get(4)?;
    let refresh_exp_s: String = row.get(5)?;
    let revoked_i: i64 = row.get(6)?;
    let created_s: String = row.get(7)?;
    let last_seen_s: String = row.get(8)?;

    let to_err = |e: String| {
        rusqlite::Error::FromSqlConversionFailure(
            0,
            rusqlite::types::Type::Text,
            Box::new(std::io::Error::new(std::io::ErrorKind::InvalidData, e)),
        )
    };

    Ok(DeviceRecord {
        id: Uuid::parse_str(&id_s).map_err(|e| to_err(e.to_string()))?,
        user_id: Uuid::parse_str(&user_id_s).map_err(|e| to_err(e.to_string()))?,
        device_name,
        platform,
        refresh_token_hash,
        refresh_expires_at: DateTime::parse_from_rfc3339(&refresh_exp_s)
            .map(|d| d.with_timezone(&Utc))
            .map_err(|e| to_err(e.to_string()))?,
        revoked: revoked_i != 0,
        created_at: DateTime::parse_from_rfc3339(&created_s)
            .map(|d| d.with_timezone(&Utc))
            .map_err(|e| to_err(e.to_string()))?,
        last_seen_at: DateTime::parse_from_rfc3339(&last_seen_s)
            .map(|d| d.with_timezone(&Utc))
            .map_err(|e| to_err(e.to_string()))?,
    })
}

impl Storage for SqliteStorage {
    fn get_or_create_secret<'a>(
        &'a self,
        name: &'a str,
        generated_hex: &'a str,
    ) -> BoxFuture<'a, String> {
        let name = name.to_string();
        let generated_hex = generated_hex.to_string();
        Box::pin(self.run_blocking(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(ApiError::internal)?;
            let existing: Option<String> = tx
                .query_row(
                    "SELECT value_hex FROM server_secrets WHERE name = ?1",
                    [&name],
                    |row| row.get(0),
                )
                .optional()
                .map_err(ApiError::internal)?;

            let val = if let Some(v) = existing {
                v
            } else {
                tx.execute(
                    "INSERT INTO server_secrets (name, value_hex, created_at) VALUES (?1, ?2, ?3)",
                    params![&name, &generated_hex, Utc::now().to_rfc3339()],
                )
                .map_err(ApiError::internal)?;
                generated_hex
            };
            tx.commit().map_err(ApiError::internal)?;
            Ok(val)
        }))
    }

    fn find_user_by_email<'a>(
        &'a self,
        canonical_email: &'a str,
    ) -> BoxFuture<'a, Option<UserRecord>> {
        let email = canonical_email.to_string();
        Box::pin(self.run_blocking(move |conn| {
            conn.query_row(
                "SELECT id, email, kdf_json, kdf_salt, auth_verifier_hash,
                        recovery_auth_verifier_hash, master_wrapped_vault_key_json,
                        recovery_wrapped_vault_key_json, current_revision, created_at, updated_at
                 FROM users WHERE email = ?1",
                [&email],
                row_to_user,
            )
            .optional()
            .map_err(ApiError::internal)
        }))
    }

    fn find_user_by_id(&self, user_id: Uuid) -> BoxFuture<'_, Option<UserRecord>> {
        Box::pin(self.run_blocking(move |conn| {
            conn.query_row(
                "SELECT id, email, kdf_json, kdf_salt, auth_verifier_hash,
                        recovery_auth_verifier_hash, master_wrapped_vault_key_json,
                        recovery_wrapped_vault_key_json, current_revision, created_at, updated_at
                 FROM users WHERE id = ?1",
                [user_id.to_string()],
                row_to_user,
            )
            .optional()
            .map_err(ApiError::internal)
        }))
    }

    fn create_user_with_device(
        &self,
        user: UserRecord,
        device: DeviceRecord,
    ) -> BoxFuture<'_, ()> {
        Box::pin(self.run_blocking(move |conn| {
            let kdf_json = serde_json::to_string(&user.kdf).map_err(ApiError::internal)?;
            let master_wrap_json =
                serde_json::to_string(&user.master_wrapped_vault_key).map_err(ApiError::internal)?;
            let recovery_wrap_json = serde_json::to_string(&user.recovery_wrapped_vault_key)
                .map_err(ApiError::internal)?;

            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(ApiError::internal)?;

            let exists: Option<String> = tx
                .query_row(
                    "SELECT id FROM users WHERE email = ?1 OR id = ?2",
                    params![&user.email, user.id.to_string()],
                    |row| row.get(0),
                )
                .optional()
                .map_err(ApiError::internal)?;

            if exists.is_some() {
                return Err(ApiError::conflict(
                    "EMAIL_OR_USER_EXISTS",
                    "该邮箱或用户标识已被注册",
                ));
            }

            tx.execute(
                "INSERT INTO users (
                    id, email, kdf_json, kdf_salt, auth_verifier_hash,
                    recovery_auth_verifier_hash, master_wrapped_vault_key_json,
                    recovery_wrapped_vault_key_json, current_revision, created_at, updated_at
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                params![
                    user.id.to_string(),
                    user.email,
                    kdf_json,
                    user.kdf_salt,
                    user.auth_verifier_hash,
                    user.recovery_auth_verifier_hash,
                    master_wrap_json,
                    recovery_wrap_json,
                    user.current_revision,
                    user.created_at.to_rfc3339(),
                    user.updated_at.to_rfc3339(),
                ],
            )
            .map_err(ApiError::internal)?;

            tx.execute(
                "INSERT INTO devices (
                    id, user_id, device_name, platform, refresh_token_hash,
                    refresh_expires_at, revoked, created_at, last_seen_at
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    device.id.to_string(),
                    device.user_id.to_string(),
                    device.device_name,
                    device.platform,
                    device.refresh_token_hash,
                    device.refresh_expires_at.to_rfc3339(),
                    i64::from(device.revoked),
                    device.created_at.to_rfc3339(),
                    device.last_seen_at.to_rfc3339(),
                ],
            )
            .map_err(ApiError::internal)?;

            tx.commit().map_err(ApiError::internal)?;
            Ok(())
        }))
    }

    fn create_device(&self, device: DeviceRecord) -> BoxFuture<'_, ()> {
        Box::pin(self.run_blocking(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(ApiError::internal)?;

            let uid_s = device.user_id.to_string();
            let now_s = device.created_at.to_rfc3339();
            let stale_cutoff =
                (device.created_at - Duration::days(STALE_DEVICE_RETENTION_DAYS)).to_rfc3339();

            // 惰性清理早已过期或早已吊销超过保留期的陈旧设备记录，防止 devices 表无限膨胀
            let _ = tx.execute(
                "DELETE FROM devices
                 WHERE user_id = ?1
                   AND (refresh_expires_at < ?2 OR (revoked != 0 AND last_seen_at < ?2))",
                params![&uid_s, &stale_cutoff],
            );

            // 若活跃设备达到配额上限，自动将最旧未活跃设备置为已撤销
            let _ = tx.execute(
                "UPDATE devices SET revoked = 1
                 WHERE id IN (
                     SELECT id FROM devices
                     WHERE user_id = ?1 AND revoked = 0 AND refresh_expires_at > ?2
                     ORDER BY last_seen_at DESC
                     LIMIT -1 OFFSET ?3
                 )",
                params![&uid_s, &now_s, MAX_ACTIVE_DEVICES_PER_USER - 1],
            );

            tx.execute(
                "INSERT INTO devices (
                    id, user_id, device_name, platform, refresh_token_hash,
                    refresh_expires_at, revoked, created_at, last_seen_at
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    device.id.to_string(),
                    &uid_s,
                    device.device_name,
                    device.platform,
                    device.refresh_token_hash,
                    device.refresh_expires_at.to_rfc3339(),
                    i64::from(device.revoked),
                    &now_s,
                    device.last_seen_at.to_rfc3339(),
                ],
            )
            .map_err(ApiError::internal)?;

            tx.commit().map_err(ApiError::internal)?;
            Ok(())
        }))
    }

    fn get_device(&self, device_id: Uuid) -> BoxFuture<'_, Option<DeviceRecord>> {
        Box::pin(self.run_blocking(move |conn| {
            conn.query_row(
                "SELECT id, user_id, device_name, platform, refresh_token_hash,
                        refresh_expires_at, revoked, created_at, last_seen_at
                 FROM devices WHERE id = ?1",
                [device_id.to_string()],
                row_to_device,
            )
            .optional()
            .map_err(ApiError::internal)
        }))
    }

    fn list_devices(&self, user_id: Uuid) -> BoxFuture<'_, Vec<DeviceRecord>> {
        Box::pin(self.run_blocking(move |conn| {
            let mut stmt = conn
                .prepare(
                    "SELECT id, user_id, device_name, platform, refresh_token_hash,
                            refresh_expires_at, revoked, created_at, last_seen_at
                     FROM devices
                     WHERE user_id = ?1
                     ORDER BY created_at DESC",
                )
                .map_err(ApiError::internal)?;

            let rows = stmt
                .query_map([user_id.to_string()], row_to_device)
                .map_err(ApiError::internal)?;

            let mut out = Vec::new();
            for item in rows {
                out.push(item.map_err(ApiError::internal)?);
            }
            Ok(out)
        }))
    }

    fn revoke_device(&self, user_id: Uuid, device_id: Uuid) -> BoxFuture<'_, bool> {
        Box::pin(self.run_blocking(move |conn| {
            let affected = conn
                .execute(
                    "UPDATE devices SET revoked = 1 WHERE id = ?1 AND user_id = ?2",
                    params![device_id.to_string(), user_id.to_string()],
                )
                .map_err(ApiError::internal)?;
            Ok(affected > 0)
        }))
    }

    fn rotate_refresh_token<'a>(
        &'a self,
        old_hash: &'a str,
        new_hash: &'a str,
        new_expires_at: DateTime<Utc>,
        now: DateTime<Utc>,
    ) -> BoxFuture<'a, RefreshOutcome> {
        let old_hash = old_hash.to_string();
        let new_hash = new_hash.to_string();
        Box::pin(self.run_blocking(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(ApiError::internal)?;

            // 惰性清理超过 90 天的历史重放记录，控制表体积
            let cutoff = (now - Duration::days(USED_TOKEN_RETENTION_DAYS)).to_rfc3339();
            let _ = tx.execute(
                "DELETE FROM used_refresh_tokens WHERE used_at < ?1",
                [&cutoff],
            );

            // 先检查是否已出现在 used_refresh_tokens（重放攻击检测）
            let reused: Option<(String, String)> = tx
                .query_row(
                    "SELECT user_id, device_id FROM used_refresh_tokens WHERE token_hash = ?1",
                    [&old_hash],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()
                .map_err(ApiError::internal)?;

            if let Some((uid_s, did_s)) = reused {
                let user_id = parse_uuid(&uid_s)?;
                let device_id = parse_uuid(&did_s)?;
                tx.execute(
                    "UPDATE devices SET revoked = 1 WHERE id = ?1",
                    [&did_s],
                )
                .map_err(ApiError::internal)?;
                tx.commit().map_err(ApiError::internal)?;
                return Ok(RefreshOutcome::Reused { user_id, device_id });
            }

            let device_opt: Option<(String, String, String, i64)> = tx
                .query_row(
                    "SELECT id, user_id, refresh_expires_at, revoked
                     FROM devices WHERE refresh_token_hash = ?1",
                    [&old_hash],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
                )
                .optional()
                .map_err(ApiError::internal)?;

            let Some((did_s, uid_s, exp_s, revoked_i)) = device_opt else {
                tx.commit().map_err(ApiError::internal)?;
                return Ok(RefreshOutcome::Invalid);
            };

            let exp = parse_dt(&exp_s)?;
            if revoked_i != 0 || exp <= now {
                tx.commit().map_err(ApiError::internal)?;
                return Ok(RefreshOutcome::Invalid);
            }

            let user_id = parse_uuid(&uid_s)?;
            let device_id = parse_uuid(&did_s)?;

            tx.execute(
                "INSERT INTO used_refresh_tokens (token_hash, user_id, device_id, used_at)
                 VALUES (?1, ?2, ?3, ?4)",
                params![&old_hash, &uid_s, &did_s, now.to_rfc3339()],
            )
            .map_err(ApiError::internal)?;

            tx.execute(
                "UPDATE devices
                 SET refresh_token_hash = ?1, refresh_expires_at = ?2, last_seen_at = ?3
                 WHERE id = ?4",
                params![
                    &new_hash,
                    new_expires_at.to_rfc3339(),
                    now.to_rfc3339(),
                    &did_s
                ],
            )
            .map_err(ApiError::internal)?;

            tx.commit().map_err(ApiError::internal)?;
            Ok(RefreshOutcome::Rotated {
                user_id,
                device_id,
                new_refresh_expires_at: new_expires_at,
            })
        }))
    }

    fn rotate_password_atomic(
        &self,
        user_id: Uuid,
        current_device_id: Uuid,
        new_kdf: KdfParams,
        new_kdf_salt: String,
        new_auth_hash: String,
        new_wrapped_vault_key: CipherEnvelope,
        now: DateTime<Utc>,
    ) -> BoxFuture<'_, ()> {
        Box::pin(self.run_blocking(move |conn| {
            let kdf_json = serde_json::to_string(&new_kdf).map_err(ApiError::internal)?;
            let wrap_json =
                serde_json::to_string(&new_wrapped_vault_key).map_err(ApiError::internal)?;

            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(ApiError::internal)?;

            tx.execute(
                "UPDATE users
                 SET kdf_json = ?1, kdf_salt = ?2, auth_verifier_hash = ?3,
                     master_wrapped_vault_key_json = ?4, updated_at = ?5
                 WHERE id = ?6",
                params![
                    kdf_json,
                    new_kdf_salt,
                    new_auth_hash,
                    wrap_json,
                    now.to_rfc3339(),
                    user_id.to_string(),
                ],
            )
            .map_err(ApiError::internal)?;

            tx.execute(
                "UPDATE devices SET revoked = 1 WHERE user_id = ?1 AND id != ?2",
                params![user_id.to_string(), current_device_id.to_string()],
            )
            .map_err(ApiError::internal)?;

            tx.commit().map_err(ApiError::internal)?;
            Ok(())
        }))
    }

    fn recover_password_atomic(
        &self,
        user_id: Uuid,
        new_kdf: KdfParams,
        new_kdf_salt: String,
        new_auth_hash: String,
        new_wrapped_vault_key: CipherEnvelope,
        new_recovery: Option<(String, CipherEnvelope)>,
        now: DateTime<Utc>,
    ) -> BoxFuture<'_, ()> {
        Box::pin(self.run_blocking(move |conn| {
            let kdf_json = serde_json::to_string(&new_kdf).map_err(ApiError::internal)?;
            let wrap_json =
                serde_json::to_string(&new_wrapped_vault_key).map_err(ApiError::internal)?;

            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(ApiError::internal)?;

            if let Some((new_rec_hash, new_rec_wrap)) = new_recovery {
                let rec_wrap_json =
                    serde_json::to_string(&new_rec_wrap).map_err(ApiError::internal)?;
                tx.execute(
                    "UPDATE users
                     SET kdf_json = ?1, kdf_salt = ?2, auth_verifier_hash = ?3,
                         master_wrapped_vault_key_json = ?4,
                         recovery_auth_verifier_hash = ?5,
                         recovery_wrapped_vault_key_json = ?6,
                         updated_at = ?7
                     WHERE id = ?8",
                    params![
                        kdf_json,
                        new_kdf_salt,
                        new_auth_hash,
                        wrap_json,
                        new_rec_hash,
                        rec_wrap_json,
                        now.to_rfc3339(),
                        user_id.to_string(),
                    ],
                )
                .map_err(ApiError::internal)?;
            } else {
                tx.execute(
                    "UPDATE users
                     SET kdf_json = ?1, kdf_salt = ?2, auth_verifier_hash = ?3,
                         master_wrapped_vault_key_json = ?4, updated_at = ?5
                     WHERE id = ?6",
                    params![
                        kdf_json,
                        new_kdf_salt,
                        new_auth_hash,
                        wrap_json,
                        now.to_rfc3339(),
                        user_id.to_string(),
                    ],
                )
                .map_err(ApiError::internal)?;
            }

            tx.execute(
                "UPDATE devices SET revoked = 1 WHERE user_id = ?1",
                [user_id.to_string()],
            )
            .map_err(ApiError::internal)?;

            tx.commit().map_err(ApiError::internal)?;
            Ok(())
        }))
    }

    fn rotate_recovery_atomic(
        &self,
        user_id: Uuid,
        new_recovery_auth_hash: String,
        new_recovery_wrapped_vault_key: CipherEnvelope,
        now: DateTime<Utc>,
    ) -> BoxFuture<'_, ()> {
        Box::pin(self.run_blocking(move |conn| {
            let rec_wrap_json = serde_json::to_string(&new_recovery_wrapped_vault_key)
                .map_err(ApiError::internal)?;

            conn.execute(
                "UPDATE users
                 SET recovery_auth_verifier_hash = ?1,
                     recovery_wrapped_vault_key_json = ?2,
                     updated_at = ?3
                 WHERE id = ?4",
                params![
                    new_recovery_auth_hash,
                    rec_wrap_json,
                    now.to_rfc3339(),
                    user_id.to_string(),
                ],
            )
            .map_err(ApiError::internal)?;
            Ok(())
        }))
    }

    fn pull_sync(
        &self,
        user_id: Uuid,
        since_revision: i64,
        limit: Option<i64>,
    ) -> BoxFuture<'_, SyncPullOutcome> {
        Box::pin(self.run_blocking(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Deferred)
                .map_err(ApiError::internal)?;

            let latest_rev: i64 = tx
                .query_row(
                    "SELECT current_revision FROM users WHERE id = ?1",
                    [user_id.to_string()],
                    |row| row.get(0),
                )
                .optional()
                .map_err(ApiError::internal)?
                .ok_or_else(|| ApiError::unauthorized("USER_NOT_FOUND", "用户不存在"))?;

            let mut records = Vec::new();
            let mut has_more = false;

            if let Some(lim) = limit {
                let lim = lim.clamp(1, 1000);
                let fetch_lim = lim.saturating_add(1);
                let mut stmt = tx
                    .prepare(
                        "SELECT id, record_scope, revision, deleted, updated_at, envelope_json
                         FROM vault_records
                         WHERE user_id = ?1 AND revision > ?2
                         ORDER BY revision ASC
                         LIMIT ?3",
                    )
                    .map_err(ApiError::internal)?;
                let rows = stmt
                    .query_map(params![user_id.to_string(), since_revision, fetch_lim], |row| {
                        Ok((
                            row.get::<_, String>(0)?,
                            row.get::<_, String>(1)?,
                            row.get::<_, i64>(2)?,
                            row.get::<_, i64>(3)?,
                            row.get::<_, String>(4)?,
                            row.get::<_, String>(5)?,
                        ))
                    })
                    .map_err(ApiError::internal)?;

                for item in rows {
                    let (id_s, scope_s, revision, deleted_i, updated_s, env_json) =
                        item.map_err(ApiError::internal)?;
                    if (records.len() as i64) >= lim {
                        has_more = true;
                        break;
                    }
                    let envelope: CipherEnvelope =
                        serde_json::from_str(&env_json).map_err(ApiError::internal)?;
                    records.push(EncryptedRecord {
                        id: parse_uuid(&id_s)?,
                        record_scope: parse_scope(&scope_s)?,
                        revision,
                        deleted: deleted_i != 0,
                        updated_at: parse_dt(&updated_s)?,
                        envelope,
                    });
                }
            } else {
                let mut stmt = tx
                    .prepare(
                        "SELECT id, record_scope, revision, deleted, updated_at, envelope_json
                         FROM vault_records
                         WHERE user_id = ?1 AND revision > ?2
                         ORDER BY revision ASC",
                    )
                    .map_err(ApiError::internal)?;

                let rows = stmt
                    .query_map(params![user_id.to_string(), since_revision], |row| {
                        Ok((
                            row.get::<_, String>(0)?,
                            row.get::<_, String>(1)?,
                            row.get::<_, i64>(2)?,
                            row.get::<_, i64>(3)?,
                            row.get::<_, String>(4)?,
                            row.get::<_, String>(5)?,
                        ))
                    })
                    .map_err(ApiError::internal)?;

                for item in rows {
                    let (id_s, scope_s, revision, deleted_i, updated_s, env_json) =
                        item.map_err(ApiError::internal)?;
                    let envelope: CipherEnvelope =
                        serde_json::from_str(&env_json).map_err(ApiError::internal)?;
                    records.push(EncryptedRecord {
                        id: parse_uuid(&id_s)?,
                        record_scope: parse_scope(&scope_s)?,
                        revision,
                        deleted: deleted_i != 0,
                        updated_at: parse_dt(&updated_s)?,
                        envelope,
                    });
                }
            }

            tx.commit().map_err(ApiError::internal)?;
            Ok(SyncPullOutcome {
                latest_revision: latest_rev,
                has_more,
                records,
            })
        }))
    }

    fn push_sync_atomic(
        &self,
        user_id: Uuid,
        changes: Vec<SyncPushChange>,
        now: DateTime<Utc>,
    ) -> BoxFuture<'_, SyncPushOutcome> {
        Box::pin(self.run_blocking(move |conn| {
            if changes.len() > 1000 {
                return Err(ApiError::bad_request(
                    "BATCH_TOO_LARGE",
                    "单次同步变更最多允许 1000 条记录",
                ));
            }
            for c in &changes {
                validate_record_envelope(&c.envelope)?;
                if c.expected_revision < 0 {
                    return Err(ApiError::bad_request(
                        "INVALID_REVISION",
                        "expected_revision 不能为负数",
                    ));
                }
            }

            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(ApiError::internal)?;

            let initial_rev: i64 = tx
                .query_row(
                    "SELECT current_revision FROM users WHERE id = ?1",
                    [user_id.to_string()],
                    |row| row.get(0),
                )
                .optional()
                .map_err(ApiError::internal)?
                .ok_or_else(|| ApiError::unauthorized("USER_NOT_FOUND", "用户不存在"))?;

            let mut running_rev = initial_rev;
            let mut accepted = Vec::new();
            let mut conflicts = Vec::new();
            let now_s = now.to_rfc3339();
            let uid_s = user_id.to_string();

            for change in changes {
                let rec_id_s = change.id.to_string();
                let scope_s = change.record_scope.to_string();

                let existing_opt: Option<(String, i64, i64, String, String)> = tx
                    .query_row(
                        "SELECT record_scope, revision, deleted, updated_at, envelope_json
                         FROM vault_records WHERE user_id = ?1 AND id = ?2",
                        params![&uid_s, &rec_id_s],
                        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?)),
                    )
                    .optional()
                    .map_err(ApiError::internal)?;

                match existing_opt {
                    Some((ex_scope_s, ex_rev, ex_del_i, ex_upd_s, ex_env_json)) => {
                        let ex_scope = parse_scope(&ex_scope_s)?;
                        if ex_scope != change.record_scope {
                            return Err(ApiError::bad_request(
                                "SCOPE_MISMATCH",
                                "记录作用域不允许变更",
                            ));
                        }
                        if ex_rev == change.expected_revision {
                            running_rev += 1;
                            let env_json = serde_json::to_string(&change.envelope)
                                .map_err(ApiError::internal)?;
                            tx.execute(
                                "UPDATE vault_records
                                 SET revision = ?1, deleted = ?2, updated_at = ?3, envelope_json = ?4
                                 WHERE user_id = ?5 AND id = ?6",
                                params![
                                    running_rev,
                                    i64::from(change.deleted),
                                    &now_s,
                                    env_json,
                                    &uid_s,
                                    &rec_id_s
                                ],
                            )
                            .map_err(ApiError::internal)?;
                            accepted.push(SyncAccepted {
                                id: change.id,
                                record_scope: change.record_scope,
                                revision: running_rev,
                                updated_at: now,
                            });
                        } else {
                            let server_env: CipherEnvelope =
                                serde_json::from_str(&ex_env_json).map_err(ApiError::internal)?;
                            conflicts.push(SyncConflict {
                                id: change.id,
                                record_scope: change.record_scope,
                                expected_revision: change.expected_revision,
                                server_record: EncryptedRecord {
                                    id: change.id,
                                    record_scope: ex_scope,
                                    revision: ex_rev,
                                    deleted: ex_del_i != 0,
                                    updated_at: parse_dt(&ex_upd_s)?,
                                    envelope: server_env,
                                },
                            });
                        }
                    }
                    None => {
                        if change.expected_revision != 0 {
                            return Err(ApiError::bad_request(
                                "INVALID_REVISION",
                                "新建记录时 expected_revision 必须为 0",
                            ));
                        }
                        running_rev += 1;
                        let env_json =
                            serde_json::to_string(&change.envelope).map_err(ApiError::internal)?;
                        tx.execute(
                            "INSERT INTO vault_records (
                                user_id, id, record_scope, revision, deleted, updated_at, envelope_json
                             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                            params![
                                &uid_s,
                                &rec_id_s,
                                &scope_s,
                                running_rev,
                                i64::from(change.deleted),
                                &now_s,
                                env_json
                            ],
                        )
                        .map_err(ApiError::internal)?;
                        accepted.push(SyncAccepted {
                            id: change.id,
                            record_scope: change.record_scope,
                            revision: running_rev,
                            updated_at: now,
                        });
                    }
                }
            }

            if running_rev > initial_rev {
                tx.execute(
                    "UPDATE users SET current_revision = ?1, updated_at = ?2 WHERE id = ?3",
                    params![running_rev, &now_s, &uid_s],
                )
                .map_err(ApiError::internal)?;
            }

            tx.commit().map_err(ApiError::internal)?;
            Ok(SyncPushOutcome {
                new_revision: running_rev,
                accepted,
                conflicts,
            })
        }))
    }
}
