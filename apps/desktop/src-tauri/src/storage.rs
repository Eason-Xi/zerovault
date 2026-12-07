use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use rusqlite::{params, Connection, OpenFlags, OptionalExtension};
use serde::{Deserialize, Serialize};
use tauri::State;
use uuid::Uuid;
use zv_core::crypto::{CipherEnvelope, KdfParams};
use zv_core::models::RecordScope;

use crate::error::{DesktopError, DesktopResult};
use crate::AppState;

const KV_SERVER_URL: &str = "server_url";
const KV_ACCOUNT: &str = "account_meta";
const KV_PREFERENCES: &str = "preferences";

/// 持久化账户元数据（严格禁止包含明文主密码或 VaultKey）
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AccountMeta {
    pub server_url: String,
    pub user_id: Uuid,
    pub email: String,
    pub device_id: Uuid,
    pub access_token: String,
    pub access_expires_at: String,
    pub refresh_token: String,
    pub refresh_expires_at: String,
    pub kdf: KdfParams,
    pub kdf_salt: String,
    pub master_wrapped_vault_key: CipherEnvelope,
    pub last_synced_revision: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClientPreferences {
    #[serde(default = "default_theme")]
    pub theme: String,
    #[serde(default = "default_auto_lock_minutes")]
    pub auto_lock_minutes: u32,
    #[serde(default = "default_clipboard_clear_seconds")]
    pub clipboard_clear_seconds: u32,
}

fn default_theme() -> String {
    "system".to_string()
}

fn default_auto_lock_minutes() -> u32 {
    15
}

fn default_clipboard_clear_seconds() -> u32 {
    30
}

impl Default for ClientPreferences {
    fn default() -> Self {
        Self {
            theme: default_theme(),
            auto_lock_minutes: default_auto_lock_minutes(),
            clipboard_clear_seconds: default_clipboard_clear_seconds(),
        }
    }
}

/// 本地缓存的加密记录（与 @zerovault/client `StoredEncryptedRecord` 对齐，snake_case）
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredEncryptedRecord {
    pub id: Uuid,
    pub record_scope: RecordScope,
    pub revision: i64,
    pub deleted: bool,
    pub updated_at: String,
    pub envelope: CipherEnvelope,
    pub dirty: bool,
}

/// 离线待同步操作队列项（与 @zerovault/client `PendingOp` 对齐，camelCase）
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PendingOp {
    pub id: Uuid,
    pub record_scope: RecordScope,
    pub expected_revision: i64,
    pub deleted: bool,
    pub envelope: CipherEnvelope,
    pub queued_at: String,
}

/// 冲突记录中的服务端加密记录快照（与 `EncryptedRecord` 对齐，snake_case）
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredServerRecord {
    pub id: Uuid,
    pub record_scope: RecordScope,
    pub revision: i64,
    pub deleted: bool,
    pub updated_at: String,
    pub envelope: CipherEnvelope,
}

/// 持久化同步冲突详情（与 @zerovault/client `StoredConflict` 对齐）
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredConflict {
    pub id: Uuid,
    pub record_scope: RecordScope,
    pub expected_revision: i64,
    pub local_deleted: bool,
    pub local_envelope: CipherEnvelope,
    pub server_record: StoredServerRecord,
    pub detected_at: String,
}

fn scope_to_str(scope: RecordScope) -> &'static str {
    match scope {
        RecordScope::Item => "item",
        RecordScope::Folder => "folder",
    }
}

fn str_to_scope(s: &str) -> DesktopResult<RecordScope> {
    match s {
        "item" => Ok(RecordScope::Item),
        "folder" => Ok(RecordScope::Folder),
        other => Err(DesktopError::storage(format!("未知记录作用域: {other}"))),
    }
}

#[cfg(unix)]
pub fn ensure_dir_0700(dir: &Path) -> DesktopResult<()> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    if !dir.exists() {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(|e| DesktopError::storage(format!("创建应用数据目录失败: {e}")))?;
    }
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
        .map_err(|e| DesktopError::storage(format!("设置数据目录 0700 权限失败: {e}")))?;
    Ok(())
}

#[cfg(not(unix))]
pub fn ensure_dir_0700(dir: &Path) -> DesktopResult<()> {
    if !dir.exists() {
        fs::create_dir_all(dir)
            .map_err(|e| DesktopError::storage(format!("创建应用数据目录失败: {e}")))?;
    }
    Ok(())
}

#[cfg(unix)]
pub fn atomic_create_file_0600(path: &Path) -> DesktopResult<()> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| DesktopError::storage(format!("以 0600 权限创建安全文件失败: {e}")))?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
        .map_err(|e| DesktopError::storage(format!("收紧安全文件 0600 权限失败: {e}")))?;
    Ok(())
}

#[cfg(not(unix))]
pub fn atomic_create_file_0600(_path: &Path) -> DesktopResult<()> {
    Ok(())
}

#[cfg(unix)]
fn tighten_wal_sidecars_0600(db_path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    for suffix in ["-wal", "-shm"] {
        let sidecar = PathBuf::from(format!("{}{suffix}", db_path.display()));
        if sidecar.exists() {
            let _ = fs::set_permissions(&sidecar, fs::Permissions::from_mode(0o600));
        }
    }
}

#[cfg(not(unix))]
fn tighten_wal_sidecars_0600(_db_path: &Path) {}

/// SQLite 本地离线安全存储（仅存储密文信封与非敏感会话元信息）
pub struct LocalVaultStore {
    conn: Mutex<Connection>,
    db_path: PathBuf,
}

impl LocalVaultStore {
    pub fn open_in_dir(data_dir: &Path) -> DesktopResult<Self> {
        ensure_dir_0700(data_dir)?;
        let db_path = data_dir.join("vault.db");

        #[cfg(unix)]
        let conn = {
            // 先以 0600 原子建文件，再用无 CREATE 标志打开，杜绝 0644 -> 0600 权限竞态窗口
            atomic_create_file_0600(&db_path)?;
            Connection::open_with_flags(
                &db_path,
                OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
            )
            .map_err(|e| DesktopError::storage(format!("打开本地 SQLite 存储失败: {e}")))?
        };

        #[cfg(not(unix))]
        let conn = Connection::open_with_flags(
            &db_path,
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_CREATE
                | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|e| DesktopError::storage(format!("打开本地 SQLite 存储失败: {e}")))?;

        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = NORMAL;
            PRAGMA foreign_keys = ON;
            PRAGMA busy_timeout = 5000;
            PRAGMA secure_delete = ON;

            CREATE TABLE IF NOT EXISTS kv (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS records (
                id TEXT PRIMARY KEY,
                record_scope TEXT NOT NULL,
                revision INTEGER NOT NULL,
                deleted INTEGER NOT NULL,
                updated_at TEXT NOT NULL,
                envelope_json TEXT NOT NULL,
                dirty INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS pending_ops (
                id TEXT PRIMARY KEY,
                record_scope TEXT NOT NULL,
                expected_revision INTEGER NOT NULL,
                deleted INTEGER NOT NULL,
                envelope_json TEXT NOT NULL,
                queued_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS conflicts (
                id TEXT PRIMARY KEY,
                record_scope TEXT NOT NULL,
                expected_revision INTEGER NOT NULL,
                local_deleted INTEGER NOT NULL,
                local_envelope_json TEXT NOT NULL,
                server_record_json TEXT NOT NULL,
                detected_at TEXT NOT NULL
            );
            ",
        )
        .map_err(|e| DesktopError::storage(format!("初始化 SQLite 数据表失败: {e}")))?;

        tighten_wal_sidecars_0600(&db_path);

        Ok(Self {
            conn: Mutex::new(conn),
            db_path,
        })
    }

    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    fn lock_conn(&self) -> DesktopResult<std::sync::MutexGuard<'_, Connection>> {
        self.conn
            .lock()
            .map_err(|_| DesktopError::storage("本地 SQLite 连接锁异常"))
    }

    fn get_kv(&self, key: &str) -> DesktopResult<Option<String>> {
        let conn = self.lock_conn()?;
        conn.query_row("SELECT value FROM kv WHERE key = ?1", params![key], |r| r.get(0))
            .optional()
            .map_err(|e| DesktopError::storage(format!("读取 KV({key}) 失败: {e}")))
    }

    fn set_kv(&self, key: &str, value: Option<&str>) -> DesktopResult<()> {
        let conn = self.lock_conn()?;
        match value {
            Some(v) => {
                conn.execute(
                    "INSERT INTO kv (key, value) VALUES (?1, ?2)
                     ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    params![key, v],
                )
                .map_err(|e| DesktopError::storage(format!("写入 KV({key}) 失败: {e}")))?;
            }
            None => {
                conn.execute("DELETE FROM kv WHERE key = ?1", params![key])
                    .map_err(|e| DesktopError::storage(format!("删除 KV({key}) 失败: {e}")))?;
            }
        }
        Ok(())
    }

    pub fn get_server_url(&self) -> DesktopResult<Option<String>> {
        self.get_kv(KV_SERVER_URL)
    }

    pub fn set_server_url(&self, url: &str) -> DesktopResult<()> {
        self.set_kv(KV_SERVER_URL, Some(url))
    }

    pub fn get_account(&self) -> DesktopResult<Option<AccountMeta>> {
        let Some(raw) = self.get_kv(KV_ACCOUNT)? else {
            return Ok(None);
        };
        let meta: AccountMeta = serde_json::from_str(&raw)
            .map_err(|e| DesktopError::storage(format!("反序列化账户元数据失败: {e}")))?;
        Ok(Some(meta))
    }

    pub fn set_account(&self, account: Option<&AccountMeta>) -> DesktopResult<()> {
        match account {
            Some(acc) => {
                let raw = serde_json::to_string(acc)
                    .map_err(|e| DesktopError::storage(format!("序列化账户元数据失败: {e}")))?;
                self.set_kv(KV_ACCOUNT, Some(&raw))
            }
            None => self.set_kv(KV_ACCOUNT, None),
        }
    }

    pub fn get_preferences(&self) -> DesktopResult<ClientPreferences> {
        let Some(raw) = self.get_kv(KV_PREFERENCES)? else {
            return Ok(ClientPreferences::default());
        };
        let prefs: ClientPreferences = serde_json::from_str(&raw)
            .map_err(|e| DesktopError::storage(format!("反序列化偏好设置失败: {e}")))?;
        Ok(prefs)
    }

    pub fn set_preferences(&self, prefs: &ClientPreferences) -> DesktopResult<()> {
        let raw = serde_json::to_string(prefs)
            .map_err(|e| DesktopError::storage(format!("序列化偏好设置失败: {e}")))?;
        self.set_kv(KV_PREFERENCES, Some(&raw))
    }

    pub fn list_records(&self) -> DesktopResult<Vec<StoredEncryptedRecord>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT id, record_scope, revision, deleted, updated_at, envelope_json, dirty
                 FROM records",
            )
            .map_err(|e| DesktopError::storage(format!("准备查询记录语句失败: {e}")))?;

        let rows = stmt
            .query_map([], |row| {
                let id_str: String = row.get(0)?;
                let scope_str: String = row.get(1)?;
                let revision: i64 = row.get(2)?;
                let deleted: i64 = row.get(3)?;
                let updated_at: String = row.get(4)?;
                let envelope_json: String = row.get(5)?;
                let dirty: i64 = row.get(6)?;
                Ok((
                    id_str,
                    scope_str,
                    revision,
                    deleted != 0,
                    updated_at,
                    envelope_json,
                    dirty != 0,
                ))
            })
            .map_err(|e| DesktopError::storage(format!("查询记录失败: {e}")))?;

        let mut out = Vec::new();
        for item in rows {
            let (id_str, scope_str, revision, deleted, updated_at, envelope_json, dirty) =
                item.map_err(|e| DesktopError::storage(format!("读取记录行失败: {e}")))?;
            let id = Uuid::parse_str(&id_str)
                .map_err(|e| DesktopError::storage(format!("解析记录 UUID 失败: {e}")))?;
            let record_scope = str_to_scope(&scope_str)?;
            let envelope: CipherEnvelope = serde_json::from_str(&envelope_json)
                .map_err(|e| DesktopError::storage(format!("解析密文信封失败: {e}")))?;
            out.push(StoredEncryptedRecord {
                id,
                record_scope,
                revision,
                deleted,
                updated_at,
                envelope,
                dirty,
            });
        }
        Ok(out)
    }

    pub fn get_record(&self, id: Uuid) -> DesktopResult<Option<StoredEncryptedRecord>> {
        let conn = self.lock_conn()?;
        let row = conn
            .query_row(
                "SELECT id, record_scope, revision, deleted, updated_at, envelope_json, dirty
                 FROM records WHERE id = ?1",
                params![id.to_string()],
                |row| {
                    let id_str: String = row.get(0)?;
                    let scope_str: String = row.get(1)?;
                    let revision: i64 = row.get(2)?;
                    let deleted: i64 = row.get(3)?;
                    let updated_at: String = row.get(4)?;
                    let envelope_json: String = row.get(5)?;
                    let dirty: i64 = row.get(6)?;
                    Ok((
                        id_str,
                        scope_str,
                        revision,
                        deleted != 0,
                        updated_at,
                        envelope_json,
                        dirty != 0,
                    ))
                },
            )
            .optional()
            .map_err(|e| DesktopError::storage(format!("读取单条记录失败: {e}")))?;

        let Some((id_str, scope_str, revision, deleted, updated_at, envelope_json, dirty)) = row
        else {
            return Ok(None);
        };
        let parsed_id = Uuid::parse_str(&id_str)
            .map_err(|e| DesktopError::storage(format!("解析记录 UUID 失败: {e}")))?;
        let record_scope = str_to_scope(&scope_str)?;
        let envelope: CipherEnvelope = serde_json::from_str(&envelope_json)
            .map_err(|e| DesktopError::storage(format!("解析密文信封失败: {e}")))?;
        Ok(Some(StoredEncryptedRecord {
            id: parsed_id,
            record_scope,
            revision,
            deleted,
            updated_at,
            envelope,
            dirty,
        }))
    }

    pub fn upsert_records(&self, records: &[StoredEncryptedRecord]) -> DesktopResult<()> {
        if records.is_empty() {
            return Ok(());
        }
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction()
            .map_err(|e| DesktopError::storage(format!("开启写入记录事务失败: {e}")))?;
        {
            let mut stmt = tx
                .prepare(
                    "INSERT INTO records (id, record_scope, revision, deleted, updated_at, envelope_json, dirty)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                     ON CONFLICT(id) DO UPDATE SET
                        record_scope = excluded.record_scope,
                        revision = excluded.revision,
                        deleted = excluded.deleted,
                        updated_at = excluded.updated_at,
                        envelope_json = excluded.envelope_json,
                        dirty = excluded.dirty",
                )
                .map_err(|e| DesktopError::storage(format!("准备写入记录语句失败: {e}")))?;

            for rec in records {
                let envelope_json = serde_json::to_string(&rec.envelope)
                    .map_err(|e| DesktopError::storage(format!("序列化密文信封失败: {e}")))?;
                stmt.execute(params![
                    rec.id.to_string(),
                    scope_to_str(rec.record_scope),
                    rec.revision,
                    i64::from(rec.deleted),
                    rec.updated_at,
                    envelope_json,
                    i64::from(rec.dirty),
                ])
                .map_err(|e| DesktopError::storage(format!("写入记录失败: {e}")))?;
            }
        }
        tx.commit()
            .map_err(|e| DesktopError::storage(format!("提交记录事务失败: {e}")))?;
        Ok(())
    }

    pub fn delete_record(&self, id: Uuid) -> DesktopResult<()> {
        let conn = self.lock_conn()?;
        conn.execute("DELETE FROM records WHERE id = ?1", params![id.to_string()])
            .map_err(|e| DesktopError::storage(format!("删除记录失败: {e}")))?;
        Ok(())
    }

    pub fn list_pending_ops(&self) -> DesktopResult<Vec<PendingOp>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT id, record_scope, expected_revision, deleted, envelope_json, queued_at
                 FROM pending_ops ORDER BY queued_at ASC",
            )
            .map_err(|e| DesktopError::storage(format!("准备查询待同步队列失败: {e}")))?;

        let rows = stmt
            .query_map([], |row| {
                let id_str: String = row.get(0)?;
                let scope_str: String = row.get(1)?;
                let expected_revision: i64 = row.get(2)?;
                let deleted: i64 = row.get(3)?;
                let envelope_json: String = row.get(4)?;
                let queued_at: String = row.get(5)?;
                Ok((
                    id_str,
                    scope_str,
                    expected_revision,
                    deleted != 0,
                    envelope_json,
                    queued_at,
                ))
            })
            .map_err(|e| DesktopError::storage(format!("查询待同步队列失败: {e}")))?;

        let mut out = Vec::new();
        for item in rows {
            let (id_str, scope_str, expected_revision, deleted, envelope_json, queued_at) =
                item.map_err(|e| DesktopError::storage(format!("读取待同步队列行失败: {e}")))?;
            let id = Uuid::parse_str(&id_str)
                .map_err(|e| DesktopError::storage(format!("解析待同步记录 UUID 失败: {e}")))?;
            let record_scope = str_to_scope(&scope_str)?;
            let envelope: CipherEnvelope = serde_json::from_str(&envelope_json)
                .map_err(|e| DesktopError::storage(format!("解析待同步密文信封失败: {e}")))?;
            out.push(PendingOp {
                id,
                record_scope,
                expected_revision,
                deleted,
                envelope,
                queued_at,
            });
        }
        Ok(out)
    }

    pub fn upsert_pending_op(&self, op: &PendingOp) -> DesktopResult<()> {
        let conn = self.lock_conn()?;
        let envelope_json = serde_json::to_string(&op.envelope)
            .map_err(|e| DesktopError::storage(format!("序列化待同步信封失败: {e}")))?;
        conn.execute(
            "INSERT INTO pending_ops (id, record_scope, expected_revision, deleted, envelope_json, queued_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(id) DO UPDATE SET
                record_scope = excluded.record_scope,
                expected_revision = excluded.expected_revision,
                deleted = excluded.deleted,
                envelope_json = excluded.envelope_json,
                queued_at = excluded.queued_at",
            params![
                op.id.to_string(),
                scope_to_str(op.record_scope),
                op.expected_revision,
                i64::from(op.deleted),
                envelope_json,
                op.queued_at,
            ],
        )
        .map_err(|e| DesktopError::storage(format!("写入待同步操作失败: {e}")))?;
        Ok(())
    }

    pub fn remove_pending_ops(&self, ids: &[Uuid]) -> DesktopResult<()> {
        if ids.is_empty() {
            return Ok(());
        }
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction()
            .map_err(|e| DesktopError::storage(format!("开启清理待同步事务失败: {e}")))?;
        {
            let mut stmt = tx
                .prepare("DELETE FROM pending_ops WHERE id = ?1")
                .map_err(|e| DesktopError::storage(format!("准备清理待同步语句失败: {e}")))?;
            for id in ids {
                stmt.execute(params![id.to_string()])
                    .map_err(|e| DesktopError::storage(format!("删除待同步项失败: {e}")))?;
            }
        }
        tx.commit()
            .map_err(|e| DesktopError::storage(format!("提交清理待同步事务失败: {e}")))?;
        Ok(())
    }

    pub fn list_conflicts(&self) -> DesktopResult<Vec<StoredConflict>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT id, record_scope, expected_revision, local_deleted,
                        local_envelope_json, server_record_json, detected_at
                 FROM conflicts",
            )
            .map_err(|e| DesktopError::storage(format!("准备查询冲突语句失败: {e}")))?;

        let rows = stmt
            .query_map([], |row| {
                let id_str: String = row.get(0)?;
                let scope_str: String = row.get(1)?;
                let expected_revision: i64 = row.get(2)?;
                let local_deleted: i64 = row.get(3)?;
                let local_envelope_json: String = row.get(4)?;
                let server_record_json: String = row.get(5)?;
                let detected_at: String = row.get(6)?;
                Ok((
                    id_str,
                    scope_str,
                    expected_revision,
                    local_deleted != 0,
                    local_envelope_json,
                    server_record_json,
                    detected_at,
                ))
            })
            .map_err(|e| DesktopError::storage(format!("查询冲突失败: {e}")))?;

        let mut out = Vec::new();
        for item in rows {
            let (
                id_str,
                scope_str,
                expected_revision,
                local_deleted,
                local_envelope_json,
                server_record_json,
                detected_at,
            ) = item.map_err(|e| DesktopError::storage(format!("读取冲突行失败: {e}")))?;
            let id = Uuid::parse_str(&id_str)
                .map_err(|e| DesktopError::storage(format!("解析冲突 UUID 失败: {e}")))?;
            let record_scope = str_to_scope(&scope_str)?;
            let local_envelope: CipherEnvelope = serde_json::from_str(&local_envelope_json)
                .map_err(|e| DesktopError::storage(format!("解析本地冲突信封失败: {e}")))?;
            let server_record: StoredServerRecord = serde_json::from_str(&server_record_json)
                .map_err(|e| DesktopError::storage(format!("解析服务端冲突记录失败: {e}")))?;
            out.push(StoredConflict {
                id,
                record_scope,
                expected_revision,
                local_deleted,
                local_envelope,
                server_record,
                detected_at,
            });
        }
        Ok(out)
    }

    pub fn upsert_conflicts(&self, conflicts: &[StoredConflict]) -> DesktopResult<()> {
        if conflicts.is_empty() {
            return Ok(());
        }
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction()
            .map_err(|e| DesktopError::storage(format!("开启写入冲突事务失败: {e}")))?;
        {
            let mut stmt = tx
                .prepare(
                    "INSERT INTO conflicts (id, record_scope, expected_revision, local_deleted, local_envelope_json, server_record_json, detected_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                     ON CONFLICT(id) DO UPDATE SET
                        record_scope = excluded.record_scope,
                        expected_revision = excluded.expected_revision,
                        local_deleted = excluded.local_deleted,
                        local_envelope_json = excluded.local_envelope_json,
                        server_record_json = excluded.server_record_json,
                        detected_at = excluded.detected_at",
                )
                .map_err(|e| DesktopError::storage(format!("准备写入冲突语句失败: {e}")))?;

            for c in conflicts {
                let local_envelope_json = serde_json::to_string(&c.local_envelope)
                    .map_err(|e| DesktopError::storage(format!("序列化本地冲突信封失败: {e}")))?;
                let server_record_json = serde_json::to_string(&c.server_record)
                    .map_err(|e| DesktopError::storage(format!("序列化服务端冲突记录失败: {e}")))?;
                stmt.execute(params![
                    c.id.to_string(),
                    scope_to_str(c.record_scope),
                    c.expected_revision,
                    i64::from(c.local_deleted),
                    local_envelope_json,
                    server_record_json,
                    c.detected_at,
                ])
                .map_err(|e| DesktopError::storage(format!("写入冲突失败: {e}")))?;
            }
        }
        tx.commit()
            .map_err(|e| DesktopError::storage(format!("提交冲突事务失败: {e}")))?;
        Ok(())
    }

    pub fn remove_conflict(&self, id: Uuid) -> DesktopResult<()> {
        let conn = self.lock_conn()?;
        conn.execute("DELETE FROM conflicts WHERE id = ?1", params![id.to_string()])
            .map_err(|e| DesktopError::storage(format!("删除冲突失败: {e}")))?;
        Ok(())
    }

    /// 清空当前账户全部密文记录、待同步队列与冲突缓存（保留 serverUrl 与偏好设置）
    pub fn clear_vault_data(&self) -> DesktopResult<()> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction()
            .map_err(|e| DesktopError::storage(format!("开启清空 Vault 数据事务失败: {e}")))?;
        tx.execute("DELETE FROM kv WHERE key = ?1", params![KV_ACCOUNT])
            .map_err(|e| DesktopError::storage(format!("清除账户元数据失败: {e}")))?;
        tx.execute("DELETE FROM records", [])
            .map_err(|e| DesktopError::storage(format!("清空密文记录表失败: {e}")))?;
        tx.execute("DELETE FROM pending_ops", [])
            .map_err(|e| DesktopError::storage(format!("清空待同步表失败: {e}")))?;
        tx.execute("DELETE FROM conflicts", [])
            .map_err(|e| DesktopError::storage(format!("清空冲突表失败: {e}")))?;
        tx.commit()
            .map_err(|e| DesktopError::storage(format!("提交清空事务失败: {e}")))?;
        Ok(())
    }
}

// ==================== Tauri IPC 命令 ====================

#[tauri::command]
pub fn storage_get_server_url(state: State<'_, AppState>) -> DesktopResult<Option<String>> {
    state.store.get_server_url()
}

#[tauri::command]
pub fn storage_set_server_url(url: String, state: State<'_, AppState>) -> DesktopResult<()> {
    #[cfg(target_os = "macos")]
    {
        let _transition = state.local_unlock_transition.lock().unwrap();
        if let Some(account) = state
            .store
            .get_account()?
            .filter(|account| account.server_url != url)
        {
            state.session_key.clear();
            state.store.set_server_url(&url)?;
            crate::keychain::mac::revoke(&account);
            return Ok(());
        }
    }
    state.store.set_server_url(&url)
}

#[tauri::command]
pub fn storage_get_account(state: State<'_, AppState>) -> DesktopResult<Option<AccountMeta>> {
    state.store.get_account()
}

#[tauri::command]
pub fn storage_set_account(
    account: Option<AccountMeta>,
    state: State<'_, AppState>,
) -> DesktopResult<()> {
    #[cfg(target_os = "macos")]
    {
        let _transition = state.local_unlock_transition.lock().unwrap();
        if let Some(previous) = state.store.get_account()?.filter(|previous| {
            account.as_ref().is_none_or(|next| {
                previous.user_id != next.user_id
                    || previous.device_id != next.device_id
                    || previous.server_url != next.server_url
            })
        }) {
            state.session_key.clear();
            state.store.set_account(account.as_ref())?;
            crate::keychain::mac::revoke(&previous);
            return Ok(());
        }
    }
    state.store.set_account(account.as_ref())
}

#[tauri::command]
pub fn storage_get_preferences(state: State<'_, AppState>) -> DesktopResult<ClientPreferences> {
    state.store.get_preferences()
}

#[tauri::command]
pub fn storage_set_preferences(
    prefs: ClientPreferences,
    state: State<'_, AppState>,
) -> DesktopResult<()> {
    state.store.set_preferences(&prefs)
}

#[tauri::command]
pub fn storage_list_records(
    state: State<'_, AppState>,
) -> DesktopResult<Vec<StoredEncryptedRecord>> {
    state.store.list_records()
}

#[tauri::command]
pub fn storage_get_record(
    id: Uuid,
    state: State<'_, AppState>,
) -> DesktopResult<Option<StoredEncryptedRecord>> {
    state.store.get_record(id)
}

#[tauri::command]
pub fn storage_upsert_records(
    records: Vec<StoredEncryptedRecord>,
    state: State<'_, AppState>,
) -> DesktopResult<()> {
    state.store.upsert_records(&records)
}

#[tauri::command]
pub fn storage_delete_record(id: Uuid, state: State<'_, AppState>) -> DesktopResult<()> {
    state.store.delete_record(id)
}

#[tauri::command]
pub fn storage_list_pending_ops(state: State<'_, AppState>) -> DesktopResult<Vec<PendingOp>> {
    state.store.list_pending_ops()
}

#[tauri::command]
pub fn storage_upsert_pending_op(op: PendingOp, state: State<'_, AppState>) -> DesktopResult<()> {
    state.store.upsert_pending_op(&op)
}

#[tauri::command]
pub fn storage_remove_pending_ops(ids: Vec<Uuid>, state: State<'_, AppState>) -> DesktopResult<()> {
    state.store.remove_pending_ops(&ids)
}

#[tauri::command]
pub fn storage_list_conflicts(state: State<'_, AppState>) -> DesktopResult<Vec<StoredConflict>> {
    state.store.list_conflicts()
}

#[tauri::command]
pub fn storage_upsert_conflicts(
    conflicts: Vec<StoredConflict>,
    state: State<'_, AppState>,
) -> DesktopResult<()> {
    state.store.upsert_conflicts(&conflicts)
}

#[tauri::command]
pub fn storage_remove_conflict(id: Uuid, state: State<'_, AppState>) -> DesktopResult<()> {
    state.store.remove_conflict(id)
}

#[tauri::command]
pub fn storage_clear_vault_data(state: State<'_, AppState>) -> DesktopResult<()> {
    #[cfg(target_os = "macos")]
    {
        let _transition = state.local_unlock_transition.lock().unwrap();
        let previous = state.store.get_account()?;
        state.session_key.clear();
        state.store.clear_vault_data()?;
        if let Some(previous) = previous {
            crate::keychain::mac::revoke(&previous);
        }
        Ok(())
    }
    #[cfg(not(target_os = "macos"))]
    state.store.clear_vault_data()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn sample_envelope(tag: &str) -> CipherEnvelope {
        CipherEnvelope {
            v: 1,
            alg: "xchacha20poly1305".to_string(),
            nonce: "QEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZX".to_string(),
            ct: format!("ct-{tag}"),
        }
    }

    #[test]
    fn opens_with_wal_and_strict_unix_permissions() {
        let tmp = tempdir().unwrap();
        let data_dir = tmp.path().join("zv-desktop-data");
        let store = LocalVaultStore::open_in_dir(&data_dir).unwrap();

        assert!(store.db_path().exists());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir_mode = fs::metadata(&data_dir).unwrap().permissions().mode() & 0o777;
            let db_mode = fs::metadata(store.db_path()).unwrap().permissions().mode() & 0o777;
            assert_eq!(dir_mode, 0o700, "数据目录必须严格为 0700 权限");
            assert_eq!(db_mode, 0o600, "SQLite 文件必须原子创建为 0600 权限");
        }

        let journal_mode: String = store
            .lock_conn()
            .unwrap()
            .query_row("PRAGMA journal_mode;", [], |r| r.get(0))
            .unwrap();
        assert_eq!(journal_mode.to_ascii_lowercase(), "wal");
    }

    #[test]
    fn crud_queue_conflicts_and_clear_vault_preserves_settings() {
        let tmp = tempdir().unwrap();
        let store = LocalVaultStore::open_in_dir(tmp.path()).unwrap();

        // serverUrl & preferences
        assert_eq!(store.get_server_url().unwrap(), None);
        store.set_server_url("https://vault.example.com").unwrap();
        assert_eq!(
            store.get_server_url().unwrap().as_deref(),
            Some("https://vault.example.com")
        );

        let default_prefs = store.get_preferences().unwrap();
        assert_eq!(default_prefs, ClientPreferences::default());
        let custom_prefs = ClientPreferences {
            theme: "dark".to_string(),
            auto_lock_minutes: 5,
            clipboard_clear_seconds: 15,
        };
        store.set_preferences(&custom_prefs).unwrap();
        assert_eq!(store.get_preferences().unwrap(), custom_prefs);

        // account
        let account = AccountMeta {
            server_url: "https://vault.example.com".to_string(),
            user_id: Uuid::new_v4(),
            email: "alice@example.com".to_string(),
            device_id: Uuid::new_v4(),
            access_token: "jwt-access".to_string(),
            access_expires_at: "2026-12-06T15:00:00Z".to_string(),
            refresh_token: "rt-1".to_string(),
            refresh_expires_at: "2027-01-05T05:00:00Z".to_string(),
            kdf: KdfParams::default_production(),
            kdf_salt: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_string(),
            master_wrapped_vault_key: sample_envelope("wrap"),
            last_synced_revision: 12,
        };
        store.set_account(Some(&account)).unwrap();
        assert_eq!(store.get_account().unwrap(), Some(account));

        // records upsert & get & delete
        let r1 = StoredEncryptedRecord {
            id: Uuid::new_v4(),
            record_scope: RecordScope::Item,
            revision: 3,
            deleted: false,
            updated_at: "2026-12-06T12:00:00Z".to_string(),
            envelope: sample_envelope("r1"),
            dirty: false,
        };
        let r2 = StoredEncryptedRecord {
            id: Uuid::new_v4(),
            record_scope: RecordScope::Folder,
            revision: 4,
            deleted: false,
            updated_at: "2026-12-06T12:05:00Z".to_string(),
            envelope: sample_envelope("r2"),
            dirty: true,
        };
        store.upsert_records(&[r1.clone(), r2.clone()]).unwrap();
        assert_eq!(store.list_records().unwrap().len(), 2);
        assert_eq!(store.get_record(r1.id).unwrap(), Some(r1.clone()));
        store.delete_record(r1.id).unwrap();
        assert_eq!(store.get_record(r1.id).unwrap(), None);

        // pending ops 按 queuedAt 升序
        let op_late = PendingOp {
            id: Uuid::new_v4(),
            record_scope: RecordScope::Item,
            expected_revision: 1,
            deleted: false,
            envelope: sample_envelope("late"),
            queued_at: "2026-12-06T12:10:00Z".to_string(),
        };
        let op_early = PendingOp {
            id: Uuid::new_v4(),
            record_scope: RecordScope::Item,
            expected_revision: 0,
            deleted: false,
            envelope: sample_envelope("early"),
            queued_at: "2026-12-06T12:01:00Z".to_string(),
        };
        store.upsert_pending_op(&op_late).unwrap();
        store.upsert_pending_op(&op_early).unwrap();
        let ops = store.list_pending_ops().unwrap();
        assert_eq!(ops.len(), 2);
        assert_eq!(ops[0].id, op_early.id);
        assert_eq!(ops[1].id, op_late.id);
        store.remove_pending_ops(&[op_early.id]).unwrap();
        assert_eq!(store.list_pending_ops().unwrap().len(), 1);

        // conflicts
        let conflict = StoredConflict {
            id: Uuid::new_v4(),
            record_scope: RecordScope::Item,
            expected_revision: 5,
            local_deleted: false,
            local_envelope: sample_envelope("local"),
            server_record: StoredServerRecord {
                id: Uuid::new_v4(),
                record_scope: RecordScope::Item,
                revision: 6,
                deleted: false,
                updated_at: "2026-12-06T12:09:00Z".to_string(),
                envelope: sample_envelope("server"),
            },
            detected_at: "2026-12-06T12:10:00Z".to_string(),
        };
        store.upsert_conflicts(std::slice::from_ref(&conflict)).unwrap();
        assert_eq!(store.list_conflicts().unwrap(), vec![conflict.clone()]);
        store.remove_conflict(conflict.id).unwrap();
        assert!(store.list_conflicts().unwrap().is_empty());

        // clear_vault_data 清空账户、记录、待同步、冲突，但保留 serverUrl 与 preferences
        store.upsert_conflicts(&[conflict]).unwrap();
        store.clear_vault_data().unwrap();
        assert_eq!(store.get_account().unwrap(), None);
        assert!(store.list_records().unwrap().is_empty());
        assert!(store.list_pending_ops().unwrap().is_empty());
        assert!(store.list_conflicts().unwrap().is_empty());
        assert_eq!(
            store.get_server_url().unwrap().as_deref(),
            Some("https://vault.example.com")
        );
        assert_eq!(store.get_preferences().unwrap(), custom_prefs);
    }

    #[test]
    fn account_meta_rejects_unknown_secret_fields() {
        let bad_json = serde_json::json!({
            "serverUrl": "https://vault.example.com",
            "userId": Uuid::new_v4(),
            "email": "alice@example.com",
            "deviceId": Uuid::new_v4(),
            "accessToken": "a",
            "accessExpiresAt": "2026-12-06T15:00:00Z",
            "refreshToken": "r",
            "refreshExpiresAt": "2027-01-05T05:00:00Z",
            "kdf": KdfParams::default_production(),
            "kdfSalt": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "masterWrappedVaultKey": sample_envelope("w"),
            "lastSyncedRevision": 0,
            "masterPassword": "MUST_NEVER_BE_PERSISTED",
            "vaultKey": "MUST_NEVER_BE_PERSISTED"
        });
        assert!(serde_json::from_value::<AccountMeta>(bad_json).is_err());
    }
}
