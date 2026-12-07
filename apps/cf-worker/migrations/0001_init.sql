-- ZeroVault Cloudflare D1 初始化迁移（与 crates/zv-server SQLite Schema v1 协议对齐）
-- 说明：所有密文信封均由客户端端到端 XChaCha20-Poly1305 加密，服务端不接触任何明文或主密码。

CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    email TEXT NOT NULL UNIQUE,
    kdf_json TEXT NOT NULL,
    kdf_salt TEXT NOT NULL,
    auth_verifier_hash TEXT NOT NULL,
    recovery_auth_verifier_hash TEXT NOT NULL,
    master_wrapped_vault_key_json TEXT NOT NULL,
    recovery_wrapped_vault_key_json TEXT NOT NULL,
    current_revision INTEGER NOT NULL DEFAULT 0 CHECK (current_revision >= 0),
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

CREATE INDEX IF NOT EXISTS idx_used_refresh_tokens_used_at ON used_refresh_tokens(used_at);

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

-- 只保存短期租约标识与过期秒，用于跨用户分片的连接配额。
CREATE TABLE IF NOT EXISTS ws_leases (
    id TEXT PRIMARY KEY,
    expires_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_ws_leases_expiry ON ws_leases(expires_at);
