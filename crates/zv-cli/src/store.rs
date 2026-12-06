use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, Context, Result};
use chrono::{DateTime, Utc};
use directories::ProjectDirs;
use rand::rngs::OsRng;
use rand::RngCore;
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use uuid::Uuid;
use zv_core::crypto::{CipherEnvelope, KdfParams};
use zv_core::models::{EncryptedRecord, RecordScope};

#[derive(Debug, Clone)]
pub struct AccountRow {
    pub server_url: String,
    pub user_id: Uuid,
    pub email: String,
    pub device_id: Uuid,
    pub kdf: KdfParams,
    pub kdf_salt: String,
    pub master_wrapped_vault_key: CipherEnvelope,
    pub access_token: String,
    pub refresh_token: String,
    pub last_synced_revision: i64,
}

#[derive(Debug, Clone)]
pub struct LocalRecordRow {
    pub id: Uuid,
    pub record_scope: RecordScope,
    pub revision: i64,
    pub base_revision: i64,
    pub deleted: bool,
    pub dirty: bool,
    pub updated_at: DateTime<Utc>,
    pub envelope: CipherEnvelope,
}

/// 解析 CLI 本地数据目录（优先 `ZV_DATA_DIR`）并确保 0700 权限
pub fn resolve_data_dir() -> Result<PathBuf> {
    let dir = if let Ok(custom) = std::env::var("ZV_DATA_DIR") {
        let trimmed = custom.trim();
        if !trimmed.is_empty() {
            PathBuf::from(trimmed)
        } else {
            default_data_dir()?
        }
    } else {
        default_data_dir()?
    };

    if !dir.exists() {
        fs::create_dir_all(&dir)?;
    }
    set_dir_permissions_0700(&dir)?;
    Ok(dir)
}

fn default_data_dir() -> Result<PathBuf> {
    if let Some(proj) = ProjectDirs::from("dev", "zerovault", "zv") {
        return Ok(proj.config_dir().to_path_buf());
    }
    let home = std::env::var("HOME").context("无法确定用户主目录，请设置 ZV_DATA_DIR")?;
    Ok(PathBuf::from(home).join(".config").join("zerovault"))
}

#[cfg(unix)]
pub fn set_dir_permissions_0700(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    Ok(())
}

#[cfg(not(unix))]
pub fn set_dir_permissions_0700(_path: &Path) -> Result<()> {
    Ok(())
}

#[cfg(unix)]
pub fn set_file_permissions_0600(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(())
}

#[cfg(not(unix))]
pub fn set_file_permissions_0600(_path: &Path) -> Result<()> {
    Ok(())
}

/// 原子写文件并锁定 `0600` 权限，同时拒绝符号链接，避免创建与授权之间的权限竞态
pub fn write_file_atomic_0600(path: &Path, content: &[u8]) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                bail!("拒绝向符号链接路径写入敏感文件: {}", path.display());
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }

    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    if !parent.exists() {
        fs::create_dir_all(parent)?;
    }

    let tmp_name = format!(".zv-tmp-{}-{:016x}", std::process::id(), OsRng.next_u64());
    let tmp_path = parent.join(tmp_name);

    let write_res: Result<()> = (|| {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp_path)?;
        file.write_all(content)?;
        file.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err.into());
    }
    set_file_permissions_0600(path)?;
    Ok(())
}

fn db_sidecar_path(db_path: &Path, suffix: &str) -> PathBuf {
    let mut os: OsString = db_path.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

/// 收敛 SQLite 主库及 `-wal`/`-shm` 附属文件权限为 `0600`
pub fn enforce_db_sidecar_permissions(db_path: &Path) -> Result<()> {
    set_file_permissions_0600(db_path)?;
    for suffix in ["-wal", "-shm"] {
        let sidecar = db_sidecar_path(db_path, suffix);
        if fs::symlink_metadata(&sidecar).is_ok() {
            set_file_permissions_0600(&sidecar)?;
        }
    }
    Ok(())
}

/// CLI 本地加密缓存与离线队列存储（SQLite，仅存密文信封）
pub struct LocalStore {
    conn: Connection,
}

impl LocalStore {
    pub fn open(data_dir: &Path) -> Result<Self> {
        let db_path = data_dir.join("vault.db");
        match fs::symlink_metadata(&db_path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    bail!("拒绝打开符号链接数据库文件: {}", db_path.display());
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let mut opts = OpenOptions::new();
                opts.write(true).create_new(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    opts.mode(0o600);
                }
                let _ = opts.open(&db_path)?;
            }
            Err(e) => return Err(e.into()),
        }

        let conn = Connection::open(&db_path)?;
        set_file_permissions_0600(&db_path)?;

        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA foreign_keys = ON;
            PRAGMA busy_timeout = 5000;

            CREATE TABLE IF NOT EXISTS config (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS account (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                server_url TEXT NOT NULL,
                user_id TEXT NOT NULL,
                email TEXT NOT NULL,
                device_id TEXT NOT NULL,
                kdf_json TEXT NOT NULL,
                kdf_salt TEXT NOT NULL,
                master_wrapped_vault_key_json TEXT NOT NULL,
                access_token TEXT NOT NULL,
                refresh_token TEXT NOT NULL,
                last_synced_revision INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS local_records (
                id TEXT PRIMARY KEY,
                record_scope TEXT NOT NULL,
                revision INTEGER NOT NULL DEFAULT 0,
                base_revision INTEGER NOT NULL DEFAULT 0,
                deleted INTEGER NOT NULL DEFAULT 0,
                dirty INTEGER NOT NULL DEFAULT 0,
                updated_at TEXT NOT NULL,
                envelope_json TEXT NOT NULL
            );
            ",
        )?;

        enforce_db_sidecar_permissions(&db_path)?;
        Ok(Self { conn })
    }

    pub fn set_server_url(&self, server_url: &str) -> Result<()> {
        let clean = server_url.trim().trim_end_matches('/').to_string();
        self.conn.execute(
            "INSERT INTO config (key, value) VALUES ('server_url', ?1)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            [&clean],
        )?;
        Ok(())
    }

    pub fn get_server_url(&self) -> Result<Option<String>> {
        let cfg: Option<String> = self
            .conn
            .query_row(
                "SELECT value FROM config WHERE key = 'server_url'",
                [],
                |row| row.get(0),
            )
            .optional()?;
        if cfg.is_some() {
            return Ok(cfg);
        }
        Ok(self.load_account()?.map(|a| a.server_url))
    }

    pub fn save_account(&mut self, acc: &AccountRow, clear_local_records: bool) -> Result<()> {
        let kdf_json = serde_json::to_string(&acc.kdf)?;
        let wrap_json = serde_json::to_string(&acc.master_wrapped_vault_key)?;
        let clean_server = acc.server_url.trim().trim_end_matches('/').to_string();

        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if clear_local_records {
            tx.execute("DELETE FROM local_records", [])?;
        }
        tx.execute(
            "INSERT INTO config (key, value) VALUES ('server_url', ?1)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            [&clean_server],
        )?;
        tx.execute(
            "INSERT INTO account (
                id, server_url, user_id, email, device_id, kdf_json, kdf_salt,
                master_wrapped_vault_key_json, access_token, refresh_token, last_synced_revision
            ) VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
            ON CONFLICT(id) DO UPDATE SET
                server_url = excluded.server_url,
                user_id = excluded.user_id,
                email = excluded.email,
                device_id = excluded.device_id,
                kdf_json = excluded.kdf_json,
                kdf_salt = excluded.kdf_salt,
                master_wrapped_vault_key_json = excluded.master_wrapped_vault_key_json,
                access_token = excluded.access_token,
                refresh_token = excluded.refresh_token,
                last_synced_revision = excluded.last_synced_revision",
            params![
                clean_server,
                acc.user_id.to_string(),
                acc.email,
                acc.device_id.to_string(),
                kdf_json,
                acc.kdf_salt,
                wrap_json,
                acc.access_token,
                acc.refresh_token,
                acc.last_synced_revision
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn load_account(&self) -> Result<Option<AccountRow>> {
        self.conn
            .query_row(
                "SELECT server_url, user_id, email, device_id, kdf_json, kdf_salt,
                        master_wrapped_vault_key_json, access_token, refresh_token,
                        last_synced_revision
                 FROM account WHERE id = 1",
                [],
                |row| {
                    let server_url: String = row.get(0)?;
                    let user_id_s: String = row.get(1)?;
                    let email: String = row.get(2)?;
                    let device_id_s: String = row.get(3)?;
                    let kdf_json: String = row.get(4)?;
                    let kdf_salt: String = row.get(5)?;
                    let wrap_json: String = row.get(6)?;
                    let access_token: String = row.get(7)?;
                    let refresh_token: String = row.get(8)?;
                    let last_synced_revision: i64 = row.get(9)?;
                    Ok((
                        server_url,
                        user_id_s,
                        email,
                        device_id_s,
                        kdf_json,
                        kdf_salt,
                        wrap_json,
                        access_token,
                        refresh_token,
                        last_synced_revision,
                    ))
                },
            )
            .optional()?
            .map(
                |(
                    server_url,
                    user_id_s,
                    email,
                    device_id_s,
                    kdf_json,
                    kdf_salt,
                    wrap_json,
                    access_token,
                    refresh_token,
                    last_synced_revision,
                )| {
                    Ok(AccountRow {
                        server_url,
                        user_id: Uuid::parse_str(&user_id_s)?,
                        email,
                        device_id: Uuid::parse_str(&device_id_s)?,
                        kdf: serde_json::from_str(&kdf_json)?,
                        kdf_salt,
                        master_wrapped_vault_key: serde_json::from_str(&wrap_json)?,
                        access_token,
                        refresh_token,
                        last_synced_revision,
                    })
                },
            )
            .transpose()
    }

    pub fn require_account(&self) -> Result<AccountRow> {
        self.load_account()?
            .ok_or_else(|| anyhow!("当前未登录任何 ZeroVault 账号，请先执行 `zv register` 或 `zv login`"))
    }

    pub fn update_tokens(&self, access_token: &str, refresh_token: &str) -> Result<()> {
        self.conn.execute(
            "UPDATE account SET access_token = ?1, refresh_token = ?2 WHERE id = 1",
            params![access_token, refresh_token],
        )?;
        Ok(())
    }

    pub fn clear_tokens(&self) -> Result<()> {
        self.conn.execute(
            "UPDATE account SET access_token = '', refresh_token = '' WHERE id = 1",
            [],
        )?;
        Ok(())
    }

    pub fn upsert_local_record(&self, row: &LocalRecordRow) -> Result<()> {
        let env_json = serde_json::to_string(&row.envelope)?;
        self.conn.execute(
            "INSERT INTO local_records (
                id, record_scope, revision, base_revision, deleted, dirty, updated_at, envelope_json
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(id) DO UPDATE SET
                record_scope = excluded.record_scope,
                revision = excluded.revision,
                base_revision = excluded.base_revision,
                deleted = excluded.deleted,
                dirty = excluded.dirty,
                updated_at = excluded.updated_at,
                envelope_json = excluded.envelope_json",
            params![
                row.id.to_string(),
                row.record_scope.to_string(),
                row.revision,
                row.base_revision,
                i64::from(row.deleted),
                i64::from(row.dirty),
                row.updated_at.to_rfc3339(),
                env_json
            ],
        )?;
        Ok(())
    }

    pub fn list_local_records(&self, scope_filter: Option<RecordScope>) -> Result<Vec<LocalRecordRow>> {
        let mut out = Vec::new();
        let sql = if scope_filter.is_some() {
            "SELECT id, record_scope, revision, base_revision, deleted, dirty, updated_at, envelope_json
             FROM local_records WHERE record_scope = ?1"
        } else {
            "SELECT id, record_scope, revision, base_revision, deleted, dirty, updated_at, envelope_json
             FROM local_records"
        };

        let mut stmt = self.conn.prepare(sql)?;
        let rows = if let Some(scope) = scope_filter {
            stmt.query_map([scope.to_string()], Self::map_record_row)?
        } else {
            stmt.query_map([], Self::map_record_row)?
        };

        for item in rows {
            out.push(item?);
        }
        Ok(out)
    }

    pub fn count_dirty_records(&self) -> Result<usize> {
        let count: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM local_records WHERE dirty = 1",
            [],
            |row| row.get(0),
        )?;
        Ok(count.max(0) as usize)
    }

    pub fn list_dirty_records(&self) -> Result<Vec<LocalRecordRow>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, record_scope, revision, base_revision, deleted, dirty, updated_at, envelope_json
             FROM local_records WHERE dirty = 1",
        )?;
        let rows = stmt.query_map([], Self::map_record_row)?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item?);
        }
        Ok(out)
    }

    pub fn mark_record_synced(
        &self,
        id: Uuid,
        new_revision: i64,
        updated_at: DateTime<Utc>,
    ) -> Result<()> {
        self.conn.execute(
            "UPDATE local_records
             SET revision = ?1, base_revision = ?1, dirty = 0, updated_at = ?2
             WHERE id = ?3",
            params![new_revision, updated_at.to_rfc3339(), id.to_string()],
        )?;
        Ok(())
    }

    pub fn apply_pulled_records(
        &mut self,
        records: &[EncryptedRecord],
        latest_revision: i64,
    ) -> Result<()> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        for rec in records {
            let env_json = serde_json::to_string(&rec.envelope)?;
            tx.execute(
                "INSERT INTO local_records (
                    id, record_scope, revision, base_revision, deleted, dirty, updated_at, envelope_json
                 ) VALUES (?1, ?2, ?3, ?3, ?4, 0, ?5, ?6)
                 ON CONFLICT(id) DO UPDATE SET
                    record_scope = excluded.record_scope,
                    revision = excluded.revision,
                    base_revision = excluded.base_revision,
                    deleted = excluded.deleted,
                    dirty = 0,
                    updated_at = excluded.updated_at,
                    envelope_json = excluded.envelope_json
                 WHERE local_records.dirty = 0",
                params![
                    rec.id.to_string(),
                    rec.record_scope.to_string(),
                    rec.revision,
                    i64::from(rec.deleted),
                    rec.updated_at.to_rfc3339(),
                    env_json
                ],
            )?;
        }
        tx.execute(
            "UPDATE account SET last_synced_revision = ?1 WHERE id = 1",
            [latest_revision],
        )?;
        tx.commit()?;
        Ok(())
    }

    fn map_record_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<LocalRecordRow> {
        let id_s: String = row.get(0)?;
        let scope_s: String = row.get(1)?;
        let revision: i64 = row.get(2)?;
        let base_revision: i64 = row.get(3)?;
        let deleted_i: i64 = row.get(4)?;
        let dirty_i: i64 = row.get(5)?;
        let updated_s: String = row.get(6)?;
        let env_json: String = row.get(7)?;

        let to_err = |e: String| {
            rusqlite::Error::FromSqlConversionFailure(
                0,
                rusqlite::types::Type::Text,
                Box::new(std::io::Error::new(std::io::ErrorKind::InvalidData, e)),
            )
        };

        let scope = match scope_s.as_str() {
            "item" => RecordScope::Item,
            "folder" => RecordScope::Folder,
            other => return Err(to_err(format!("invalid scope {other}"))),
        };

        Ok(LocalRecordRow {
            id: Uuid::parse_str(&id_s).map_err(|e| to_err(e.to_string()))?,
            record_scope: scope,
            revision,
            base_revision,
            deleted: deleted_i != 0,
            dirty: dirty_i != 0,
            updated_at: DateTime::parse_from_rfc3339(&updated_s)
                .map(|d| d.with_timezone(&Utc))
                .map_err(|e| to_err(e.to_string()))?,
            envelope: serde_json::from_str(&env_json).map_err(|e| to_err(e.to_string()))?,
        })
    }
}
