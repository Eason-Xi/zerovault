import { ApiError } from '../errors.js';
import {
  MAX_SYNC_BATCH,
  validateRecordEnvelope,
  validateRecordScope,
  validateUuid,
} from '../crypto/validation.js';
import type {
  CipherEnvelope,
  DeviceRecord,
  EncryptedRecord,
  KdfParams,
  RecordScope,
  RefreshOutcome,
  SyncAccepted,
  SyncConflict,
  SyncPullOutcome,
  SyncPushChange,
  SyncPushOutcome,
  UserRecord,
} from '../types.js';

/** 已使用 Refresh Token 保留天数 */
const USED_TOKEN_RETENTION_DAYS = 90;
/** 已撤销或已过期陈旧设备清理窗口（天） */
const STALE_DEVICE_RETENTION_DAYS = 30;
/** 单用户最大活跃设备会话数（超出自动撤销最久未活跃设备） */
const MAX_ACTIVE_DEVICES_PER_USER = 64;
const MAX_PULL_ENVELOPE_BYTES = 8 * 1024 * 1024;
const MAX_CONFLICT_BYTES = 8 * 1024 * 1024;
// D1 单个绑定值最多 2 MB，给 JSON 编码和批量请求保留余量。
const MAX_WRITE_CHUNK_BYTES = 1024 * 1024;

interface UserRow {
  id: string;
  email: string;
  kdf_json: string;
  kdf_salt: string;
  auth_verifier_hash: string;
  recovery_auth_verifier_hash: string;
  master_wrapped_vault_key_json: string;
  recovery_wrapped_vault_key_json: string;
  current_revision: number;
  created_at: string;
  updated_at: string;
}

interface DeviceRow {
  id: string;
  user_id: string;
  device_name: string;
  platform: string;
  refresh_token_hash: string;
  refresh_expires_at: string;
  revoked: number;
  created_at: string;
  last_seen_at: string;
}

interface VaultRecordRow {
  id: string;
  record_scope: string;
  revision: number;
  deleted: number;
  updated_at: string;
  envelope_json: string;
}

function rowToEncryptedRecord(row: VaultRecordRow): EncryptedRecord {
  return {
    id: row.id,
    record_scope: parseScopeColumn(row.record_scope),
    revision: Number(row.revision),
    deleted: Number(row.deleted) !== 0,
    updated_at: row.updated_at,
    envelope: parseJsonColumn<CipherEnvelope>(row.envelope_json, 'envelope'),
  };
}

function isUniqueConstraintError(err: unknown): boolean {
  const msg = err instanceof Error ? err.message : String(err);
  return msg.includes('UNIQUE constraint failed') || msg.includes('PRIMARY KEY constraint failed');
}

function parseJsonColumn<T>(raw: string, label: string): T {
  try {
    return JSON.parse(raw) as T;
  } catch (err) {
    throw ApiError.internal(`invalid ${label} json in d1: ${String(err)}`);
  }
}

function parseScopeColumn(raw: string): RecordScope {
  if (raw === 'item' || raw === 'folder') {
    return raw;
  }
  throw ApiError.internal(`invalid record_scope in d1: ${raw}`);
}

function rowToUser(row: UserRow): UserRecord {
  return {
    id: row.id,
    email: row.email,
    kdf: parseJsonColumn<KdfParams>(row.kdf_json, 'kdf'),
    kdf_salt: row.kdf_salt,
    auth_verifier_hash: row.auth_verifier_hash,
    recovery_auth_verifier_hash: row.recovery_auth_verifier_hash,
    master_wrapped_vault_key: parseJsonColumn<CipherEnvelope>(
      row.master_wrapped_vault_key_json,
      'master_wrapped_vault_key',
    ),
    recovery_wrapped_vault_key: parseJsonColumn<CipherEnvelope>(
      row.recovery_wrapped_vault_key_json,
      'recovery_wrapped_vault_key',
    ),
    current_revision: Number(row.current_revision),
    created_at: row.created_at,
    updated_at: row.updated_at,
  };
}

function rowToDevice(row: DeviceRow): DeviceRecord {
  return {
    id: row.id,
    user_id: row.user_id,
    device_name: row.device_name,
    platform: row.platform,
    refresh_token_hash: row.refresh_token_hash,
    refresh_expires_at: row.refresh_expires_at,
    revoked: Number(row.revoked) !== 0,
    created_at: row.created_at,
    last_seen_at: row.last_seen_at,
  };
}

function subtractDaysIso(nowIso: string, days: number): string {
  const ms = Date.parse(nowIso);
  return new Date(ms - days * 86_400_000).toISOString();
}

export async function findUserByEmail(
  db: D1Database,
  canonicalEmail: string,
): Promise<UserRecord | null> {
  const row = await db
    .prepare(
      `SELECT id, email, kdf_json, kdf_salt, auth_verifier_hash,
              recovery_auth_verifier_hash, master_wrapped_vault_key_json,
              recovery_wrapped_vault_key_json, current_revision, created_at, updated_at
       FROM users WHERE email = ?1`,
    )
    .bind(canonicalEmail)
    .first<UserRow>();
  return row ? rowToUser(row) : null;
}

export async function findUserById(db: D1Database, userId: string): Promise<UserRecord | null> {
  const row = await db
    .prepare(
      `SELECT id, email, kdf_json, kdf_salt, auth_verifier_hash,
              recovery_auth_verifier_hash, master_wrapped_vault_key_json,
              recovery_wrapped_vault_key_json, current_revision, created_at, updated_at
       FROM users WHERE id = ?1`,
    )
    .bind(userId)
    .first<UserRow>();
  return row ? rowToUser(row) : null;
}

export async function createUserWithDevice(
  db: D1Database,
  user: UserRecord,
  device: DeviceRecord,
): Promise<void> {
  const existing = await db
    .prepare('SELECT id FROM users WHERE email = ?1 OR id = ?2')
    .bind(user.email, user.id)
    .first<{ id: string }>();

  if (existing) {
    throw ApiError.conflict('EMAIL_OR_USER_EXISTS', '该邮箱或用户标识已被注册');
  }

  try {
    await db.batch([
      db
        .prepare(
          `INSERT INTO users (
              id, email, kdf_json, kdf_salt, auth_verifier_hash,
              recovery_auth_verifier_hash, master_wrapped_vault_key_json,
              recovery_wrapped_vault_key_json, current_revision, created_at, updated_at
           ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)`,
        )
        .bind(
          user.id,
          user.email,
          JSON.stringify(user.kdf),
          user.kdf_salt,
          user.auth_verifier_hash,
          user.recovery_auth_verifier_hash,
          JSON.stringify(user.master_wrapped_vault_key),
          JSON.stringify(user.recovery_wrapped_vault_key),
          user.current_revision,
          user.created_at,
          user.updated_at,
        ),
      db
        .prepare(
          `INSERT INTO devices (
              id, user_id, device_name, platform, refresh_token_hash,
              refresh_expires_at, revoked, created_at, last_seen_at
           ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)`,
        )
        .bind(
          device.id,
          device.user_id,
          device.device_name,
          device.platform,
          device.refresh_token_hash,
          device.refresh_expires_at,
          device.revoked ? 1 : 0,
          device.created_at,
          device.last_seen_at,
        ),
    ]);
  } catch (err) {
    if (isUniqueConstraintError(err)) {
      throw ApiError.conflict('EMAIL_OR_USER_EXISTS', '该邮箱或用户标识已被注册');
    }
    throw ApiError.internal(err);
  }
}

export async function createDevice(
  db: D1Database,
  device: DeviceRecord,
  verifiedHash: string,
): Promise<string[]> {
  const staleCutoff = subtractDaysIso(device.created_at, STALE_DEVICE_RETENTION_DAYS);

  const [insert, , revoked] = await db.batch<{ id: string }>([
    db
      .prepare(
        `INSERT INTO devices (
            id, user_id, device_name, platform, refresh_token_hash,
            refresh_expires_at, revoked, created_at, last_seen_at
         ) SELECT ?1, id, ?2, ?3, ?4, ?5, 0, ?6, ?6
           FROM users WHERE id = ?7 AND auth_verifier_hash = ?8`,
      )
      .bind(
        device.id, device.device_name, device.platform, device.refresh_token_hash,
        device.refresh_expires_at, device.created_at, device.user_id, verifiedHash,
      ),
    db
      .prepare(
        `DELETE FROM devices
         WHERE user_id = ?1
           AND EXISTS (SELECT 1 FROM devices WHERE id = ?3)
           AND (refresh_expires_at < ?2 OR (revoked != 0 AND last_seen_at < ?2))`,
      )
      .bind(device.user_id, staleCutoff, device.id),
    db
      .prepare(
        `UPDATE devices SET revoked = 1
         WHERE id IN (
             SELECT id FROM devices
             WHERE user_id = ?1 AND revoked = 0 AND refresh_expires_at > ?2 AND id != ?4
               AND EXISTS (SELECT 1 FROM devices WHERE id = ?4)
             ORDER BY last_seen_at DESC, id
             LIMIT -1 OFFSET ?3
         ) RETURNING id`,
      )
      .bind(device.user_id, device.created_at, MAX_ACTIVE_DEVICES_PER_USER - 1, device.id),
  ]);
  if (!insert?.meta.changes) {
    throw ApiError.unauthorized('INVALID_CREDENTIALS', '邮箱或认证凭证无效');
  }
  return revoked?.results.map(({ id }) => id) ?? [];
}

export async function getDevice(db: D1Database, deviceId: string): Promise<DeviceRecord | null> {
  const row = await db
    .prepare(
      `SELECT id, user_id, device_name, platform, refresh_token_hash,
              refresh_expires_at, revoked, created_at, last_seen_at
       FROM devices WHERE id = ?1`,
    )
    .bind(deviceId)
    .first<DeviceRow>();
  return row ? rowToDevice(row) : null;
}

export async function listDevices(db: D1Database, userId: string): Promise<DeviceRecord[]> {
  const res = await db
    .prepare(
      `SELECT id, user_id, device_name, platform, refresh_token_hash,
              refresh_expires_at, revoked, created_at, last_seen_at
       FROM devices
       WHERE user_id = ?1
       ORDER BY created_at DESC`,
    )
    .bind(userId)
    .all<DeviceRow>();
  return (res.results ?? []).map(rowToDevice);
}

export async function revokeDevice(
  db: D1Database,
  userId: string,
  deviceId: string,
): Promise<boolean> {
  const res = await db
    .prepare('UPDATE devices SET revoked = 1 WHERE id = ?1 AND user_id = ?2')
    .bind(deviceId, userId)
    .run();
  return (res.meta.changes ?? 0) > 0;
}

/**
 * 原子轮换 Refresh Token 并执行重放检测：
 * - 利用 `used_refresh_tokens(token_hash PRIMARY KEY)` + `D1.batch` 原子提交防止并发双花
 * - 若命中重放则立即将整台设备置为 `revoked = 1` 并返回 `kind: 'reused'`
 */
export async function rotateRefreshToken(
  db: D1Database,
  oldHash: string,
  newHash: string,
  newExpiresAtIso: string,
  nowIso: string,
): Promise<RefreshOutcome> {
  const retentionCutoff = subtractDaysIso(nowIso, USED_TOKEN_RETENTION_DAYS);

  // 惰性清理超过 90 天的历史重放记录（非关键路径，失败不阻断）
  await db
    .prepare('DELETE FROM used_refresh_tokens WHERE used_at < ?1')
    .bind(retentionCutoff)
    .run()
    .catch(() => {});

  const [, , rotation, used] = await db.batch<{ user_id: string; device_id: string }>([
    db.prepare(
      `UPDATE devices SET revoked = 1
       WHERE id = (SELECT device_id FROM used_refresh_tokens WHERE token_hash = ?) AND revoked = 0`,
    ).bind(oldHash),
    db.prepare(
      `INSERT INTO used_refresh_tokens (token_hash, user_id, device_id, used_at)
       SELECT refresh_token_hash, user_id, id, ?2 FROM devices
       WHERE refresh_token_hash = ?1 AND revoked = 0 AND refresh_expires_at > ?2
       ON CONFLICT(token_hash) DO NOTHING`,
    ).bind(oldHash, nowIso),
    db.prepare(
      `UPDATE devices SET refresh_token_hash = ?1, refresh_expires_at = ?2, last_seen_at = ?3
       WHERE refresh_token_hash = ?4 AND changes() = 1`,
    ).bind(newHash, newExpiresAtIso, nowIso, oldHash),
    db.prepare('SELECT user_id, device_id FROM used_refresh_tokens WHERE token_hash = ?').bind(oldHash),
  ]);
  const device = used?.results[0];
  if (!device) return { kind: 'invalid' };
  const session = { userId: device.user_id, deviceId: device.device_id };
  return rotation?.meta.changes
    ? { kind: 'rotated', ...session, newRefreshExpiresAt: newExpiresAtIso }
    : { kind: 'reused', ...session };
}

export async function rotatePasswordAtomic(
  db: D1Database,
  params: {
    userId: string;
    currentDeviceId: string;
    oldAuthHash: string;
    oldRecoveryHash: string;
    newKdf: KdfParams;
    newKdfSalt: string;
    newAuthHash: string;
    newWrappedVaultKey: CipherEnvelope;
    nowIso: string;
  },
): Promise<void> {
  const [updated] = await db.batch([
    db
      .prepare(
        `UPDATE users
         SET kdf_json = ?1, kdf_salt = ?2, auth_verifier_hash = ?3,
             master_wrapped_vault_key_json = ?4, updated_at = ?5
         WHERE id = ?6 AND auth_verifier_hash = ?7 AND recovery_auth_verifier_hash = ?8
           AND EXISTS (SELECT 1 FROM devices WHERE id = ?9 AND user_id = ?6 AND revoked = 0)`,
      )
      .bind(
        JSON.stringify(params.newKdf),
        params.newKdfSalt,
        params.newAuthHash,
        JSON.stringify(params.newWrappedVaultKey),
        params.nowIso,
        params.userId,
        params.oldAuthHash,
        params.oldRecoveryHash,
        params.currentDeviceId,
      ),
    db
      .prepare('UPDATE devices SET revoked = 1 WHERE user_id = ?1 AND id != ?2 AND changes() = 1')
      .bind(params.userId, params.currentDeviceId),
  ]);
  if (!updated?.meta.changes) {
    throw ApiError.unauthorized('INVALID_CREDENTIALS', '原主密码认证凭证校验失败');
  }
}

export async function recoverPasswordAtomic(
  db: D1Database,
  params: {
    userId: string;
    oldRecoveryHash: string;
    newKdf: KdfParams;
    newKdfSalt: string;
    newAuthHash: string;
    newWrappedVaultKey: CipherEnvelope;
    newRecovery?: { hash: string; wrappedVaultKey: CipherEnvelope };
    nowIso: string;
  },
): Promise<void> {
  const updateUserStmt = params.newRecovery
    ? db
        .prepare(
          `UPDATE users
           SET kdf_json = ?1, kdf_salt = ?2, auth_verifier_hash = ?3,
               master_wrapped_vault_key_json = ?4,
               recovery_auth_verifier_hash = ?5,
               recovery_wrapped_vault_key_json = ?6,
               updated_at = ?7
           WHERE id = ?8 AND recovery_auth_verifier_hash = ?9`,
        )
        .bind(
          JSON.stringify(params.newKdf),
          params.newKdfSalt,
          params.newAuthHash,
          JSON.stringify(params.newWrappedVaultKey),
          params.newRecovery.hash,
          JSON.stringify(params.newRecovery.wrappedVaultKey),
          params.nowIso,
          params.userId,
          params.oldRecoveryHash,
        )
    : db
        .prepare(
          `UPDATE users
           SET kdf_json = ?1, kdf_salt = ?2, auth_verifier_hash = ?3,
               master_wrapped_vault_key_json = ?4, updated_at = ?5
           WHERE id = ?6 AND recovery_auth_verifier_hash = ?7`,
        )
        .bind(
          JSON.stringify(params.newKdf),
          params.newKdfSalt,
          params.newAuthHash,
          JSON.stringify(params.newWrappedVaultKey),
          params.nowIso,
          params.userId,
          params.oldRecoveryHash,
        );

  const [updated] = await db.batch([
    updateUserStmt,
    db.prepare('UPDATE devices SET revoked = 1 WHERE user_id = ?1 AND changes() = 1').bind(params.userId),
  ]);
  if (!updated?.meta.changes) {
    throw ApiError.unauthorized('INVALID_RECOVERY_CREDENTIALS', '邮箱或恢复码凭证无效');
  }
}

export async function rotateRecoveryAtomic(
  db: D1Database,
  params: {
    userId: string;
    currentDeviceId: string;
    oldAuthHash: string;
    oldRecoveryHash: string;
    newRecoveryAuthHash: string;
    newRecoveryWrappedVaultKey: CipherEnvelope;
    nowIso: string;
  },
): Promise<void> {
  const updated = await db
    .prepare(
      `UPDATE users
       SET recovery_auth_verifier_hash = ?1,
           recovery_wrapped_vault_key_json = ?2,
           updated_at = ?3
       WHERE id = ?4 AND auth_verifier_hash = ?5 AND recovery_auth_verifier_hash = ?6
         AND EXISTS (SELECT 1 FROM devices WHERE id = ?7 AND user_id = ?4 AND revoked = 0)`,
    )
    .bind(
      params.newRecoveryAuthHash,
      JSON.stringify(params.newRecoveryWrappedVaultKey),
      params.nowIso,
      params.userId,
      params.oldAuthHash,
      params.oldRecoveryHash,
      params.currentDeviceId,
    )
    .run();
  if (!updated.meta.changes) {
    throw ApiError.unauthorized('INVALID_CREDENTIALS', '主密码认证凭证校验失败');
  }
}

/**
 * 增量拉取当前用户加密记录（使用 D1.batch 在单次原子快照中同时读取 current_revision 与记录列表）
 */
export async function pullSync(
  db: D1Database,
  userId: string,
  sinceRevision: number,
  limit?: number,
): Promise<SyncPullOutcome> {
  const userStmt = db
    .prepare('SELECT current_revision FROM users WHERE id = ?1')
    .bind(userId);

  const recordsStmt = db.prepare(
    `WITH candidates AS MATERIALIZED (
       SELECT revision, length(envelope_json) AS bytes
       FROM vault_records WHERE user_id = ?1 AND revision > ?2 ORDER BY revision LIMIT ?3
     ), page AS (
       SELECT revision, sum(bytes) OVER (ORDER BY revision) AS cumulative_bytes FROM candidates
     )
     SELECT r.id, r.record_scope, r.revision, r.deleted, r.updated_at, r.envelope_json
     FROM vault_records AS r JOIN page ON r.revision = page.revision
     WHERE r.user_id = ?1 AND page.cumulative_bytes <= ?4 ORDER BY r.revision`,
  ).bind(userId, sinceRevision, limit ?? MAX_SYNC_BATCH, MAX_PULL_ENVELOPE_BYTES);

  const [userRes, recordsRes] = await db.batch([userStmt, recordsStmt]);
  const userRows = (userRes?.results ?? []) as Array<{ current_revision: number }>;
  if (userRows.length === 0) {
    throw ApiError.unauthorized('USER_NOT_FOUND', '用户不存在');
  }

  const latestRevision = Number(userRows[0]!.current_revision);
  const rawRows = (recordsRes?.results ?? []) as VaultRecordRow[];

  const records = rawRows.map(rowToEncryptedRecord);

  return {
    latest_revision: latestRevision,
    has_more: (records.at(-1)?.revision ?? sinceRevision) < latestRevision,
    records,
  };
}

/**
 * 规范化并前置校验同步推送变更数组
 */
export function validatePushChanges(rawChanges: unknown): SyncPushChange[] {
  if (!Array.isArray(rawChanges)) {
    throw ApiError.badRequest('INVALID_JSON', 'changes 必须为数组');
  }
  if (rawChanges.length > MAX_SYNC_BATCH) {
    throw ApiError.badRequest('BATCH_TOO_LARGE', `单次同步变更最多允许 ${MAX_SYNC_BATCH} 条记录`);
  }

  const validated: SyncPushChange[] = [];
  for (const item of rawChanges) {
    if (!item || typeof item !== 'object') {
      throw ApiError.badRequest('INVALID_JSON', '变更条目格式无效');
    }
    const obj = item as Record<string, unknown>;
    const id = validateUuid(obj.id, 'INVALID_JSON', '记录 id 必须为合法 UUID');
    const scope = validateRecordScope(obj.record_scope);
    if (
      typeof obj.expected_revision !== 'number' ||
      !Number.isInteger(obj.expected_revision) ||
      obj.expected_revision < 0
    ) {
      throw ApiError.badRequest('INVALID_REVISION', 'expected_revision 不能为负数');
    }
    if (typeof obj.deleted !== 'boolean') {
      throw ApiError.badRequest('INVALID_JSON', 'deleted 必须为布尔值');
    }
    const envelope = validateRecordEnvelope(obj.envelope);

    validated.push({
      id,
      record_scope: scope,
      expected_revision: obj.expected_revision,
      deleted: obj.deleted,
      envelope,
    });
  }

  return validated;
}

/**
 * 批量乐观并发推送密文变更（在按 user_id 分片的 VaultHub Durable Object 串行写队列内调用，
 * 并通过 D1.batch 原子提交全部写入与 users.current_revision 更新，严防乱序与静默覆盖）。
 */
export async function pushSyncInD1(
  db: D1Database,
  userId: string,
  changes: SyncPushChange[],
  nowIso: string,
  deviceId?: string,
): Promise<SyncPushOutcome> {
  const userRow = await db
    .prepare('SELECT current_revision FROM users WHERE id = ?1')
    .bind(userId)
    .first<{ current_revision: number }>();

  if (!userRow) {
    throw ApiError.unauthorized('USER_NOT_FOUND', '用户不存在');
  }

  const initialRev = Number(userRow.current_revision);
  if (changes.length === 0) {
    return {
      new_revision: initialRev,
      accepted: [],
      conflicts: [],
    };
  }

  // 首轮只读元数据，按需读取冲突密文，避免批量读取无关的大信封。
  const uniqueIds = [...new Set(changes.map(({ id }) => id))];
  const { results: metadata } = await db.prepare(
    `SELECT id, record_scope, revision, length(envelope_json) AS bytes
     FROM vault_records WHERE user_id = ?1 AND id IN (SELECT value FROM json_each(?2))`,
  ).bind(userId, JSON.stringify(uniqueIds)).all<{ id: string; record_scope: string; revision: number; bytes: number }>();
  const stored = new Map(metadata.map((row) => [row.id, row]));

  let runningRev = initialRev;
  const accepted: SyncAccepted[] = [];
  const pendingConflicts: Array<Omit<SyncConflict, 'server_record'> & { record?: EncryptedRecord }> = [];
  const writes = new Map<string, EncryptedRecord>();
  let conflictBytes = 0;
  for (const change of changes) {
    const { id, record_scope, expected_revision, deleted, envelope } = change;
    const staged = writes.get(id);
    const existing = staged ?? stored.get(id);
    if (existing) {
      if (existing.record_scope !== record_scope) {
        throw ApiError.badRequest('SCOPE_MISMATCH', '不允许修改已存在记录的 record_scope');
      }
      if (existing.revision !== expected_revision) {
        conflictBytes += staged ? JSON.stringify(staged.envelope).length : stored.get(id)!.bytes;
        if (conflictBytes > MAX_CONFLICT_BYTES) {
          throw ApiError.payloadTooLarge('冲突记录密文超过单批响应上限，请分批提交');
        }
        pendingConflicts.push({ id, record_scope, expected_revision, record: staged });
        continue;
      }
    } else if (expected_revision !== 0) {
      throw ApiError.badRequest('INVALID_REVISION', '新建记录时 expected_revision 必须为 0');
    }
    runningRev += 1;
    const result = { id, record_scope, revision: runningRev, updated_at: nowIso };
    writes.set(id, { ...result, deleted, envelope });
    accepted.push(result);
  }

  const conflictIds = [...new Set(pendingConflicts.filter(({ record }) => !record).map(({ id }) => id))];
  const serverRecords = new Map<string, EncryptedRecord>();
  if (conflictIds.length > 0) {
    const { results } = await db.prepare(
      `SELECT id, record_scope, revision, deleted, updated_at, envelope_json
       FROM vault_records WHERE user_id = ?1 AND id IN (SELECT value FROM json_each(?2))`,
    ).bind(userId, JSON.stringify(conflictIds)).all<VaultRecordRow>();
    for (const row of results) serverRecords.set(row.id, rowToEncryptedRecord(row));
  }
  const conflicts: SyncConflict[] = pendingConflicts.map(({ record, ...conflict }) => {
    const current = record ?? serverRecords.get(conflict.id);
    if (!current) throw ApiError.internal('missing conflict record');
    return { ...conflict, server_record: current };
  });

  if (writes.size > 0) {
    const writeStmts = [db.prepare(
      `UPDATE users SET updated_at = ?1,
         current_revision = CASE WHEN current_revision = ?2
           AND (?3 IS NULL OR EXISTS (SELECT 1 FROM devices WHERE id = ?3 AND user_id = ?4 AND revoked = 0))
           THEN ?5 ELSE -1 END
       WHERE id = ?4`,
    ).bind(nowIso, initialRev, deviceId ?? null, userId, runningRev)];

    // CHECK 约束拒绝条件失效的写入，D1 回滚整批，避免部分写入或跳号。
    const prepareChunk = (records: string[]) => db.prepare(
      `INSERT INTO vault_records (user_id, id, record_scope, revision, deleted, updated_at, envelope_json)
       SELECT ?1, value->>'id', value->>'record_scope', value->>'revision',
              value->>'deleted', ?2, value->'envelope' FROM json_each(?3) WHERE true
       ON CONFLICT(user_id, id) DO UPDATE SET revision = excluded.revision, deleted = excluded.deleted,
         updated_at = excluded.updated_at, envelope_json = excluded.envelope_json`,
    ).bind(userId, nowIso, `[${records.join(',')}]`);
    let chunk: string[] = [];
    let chunkBytes = 2;
    for (const record of writes.values()) {
      const encoded = JSON.stringify(record);
      if (chunkBytes + encoded.length + 1 > MAX_WRITE_CHUNK_BYTES) {
        writeStmts.push(prepareChunk(chunk));
        chunk = [];
        chunkBytes = 2;
      }
      chunk.push(encoded);
      chunkBytes += encoded.length + 1;
    }
    writeStmts.push(prepareChunk(chunk));
    try {
      await db.batch(writeStmts);
    } catch (error) {
      if (deviceId && (await getDevice(db, deviceId))?.revoked !== false) {
        throw ApiError.unauthorized('SESSION_REVOKED', '该设备会话已被撤销或已退出登录');
      }
      throw error;
    }
  }

  return {
    new_revision: runningRev,
    accepted,
    conflicts,
  };
}
