import type { ApiClient } from '../api/client.js';
import type { CryptoProvider } from '../crypto/provider.js';
import {
  API_ERROR_MESSAGES_ZH,
  FATAL_SESSION_ERROR_CODES,
  formatErrorMessage,
  WS_CLOSE_CODE,
  ZvApiError,
} from '../errors.js';
import type { StorageProvider } from '../storage/provider.js';
import type {
  VaultUpdatedEvent,
  WsAuthErrorEvent,
  WsAuthRequest,
} from '../types/api.js';
import type {
  Folder,
  RecordScope,
  SyncPushChange,
  VaultItem,
} from '../types/models.js';
import type {
  ConflictResolutionStrategy,
  PendingOp,
  StoredConflict,
  StoredEncryptedRecord,
} from '../types/storage.js';
import { generateUuid } from '../utils/encoding.js';

export type WsConnectionStatus =
  | 'disconnected'
  | 'connecting'
  | 'connected'
  | 'reconnecting';

export interface SyncStatus {
  isSyncing: boolean;
  isOnline: boolean;
  wsStatus: WsConnectionStatus;
  lastSyncedAt: string | null;
  lastError: string | null;
  pendingCount: number;
  conflictCount: number;
  latestRevision: number;
}

export interface SyncRunResult {
  pushed: number;
  conflicts: number;
  pulled: number;
  latestRevision: number;
}

export interface WebSocketCloseEventLike {
  code?: number;
  reason?: string;
}

export interface WebSocketLike {
  readonly readyState: number;
  onopen: ((ev: unknown) => void) | null;
  onmessage: ((ev: { data: unknown }) => void) | null;
  onerror: ((ev: unknown) => void) | null;
  onclose: ((ev: WebSocketCloseEventLike) => void) | null;
  send(data: string): void;
  close(code?: number, reason?: string): void;
}

export type WebSocketFactory = (url: string) => WebSocketLike;

export interface SyncEngineOptions {
  api: ApiClient;
  storage: StorageProvider;
  crypto: CryptoProvider;
  getVaultKeyB64: () => string | null;
  webSocketFactory?: WebSocketFactory;
  onStatusChange?: (status: SyncStatus) => void;
  onVaultRecordsUpdated?: () => Promise<void> | void;
  onSessionRevoked?: (error: ZvApiError) => Promise<void> | void;
  wsAuthTimeoutMs?: number;
  wsBaseRetryMs?: number;
  wsMaxRetryMs?: number;
  wsRateLimitMinRetryMs?: number;
  wsMaxReconnectAttempts?: number;
  wsMaxAuthFailures?: number;
  pullPageLimit?: number;
  maxPullPages?: number;
}

const MAX_PUSH_BATCH = 500;
const MAX_PUSH_BATCH_BYTES = 2 * 1024 * 1024;
const DEFAULT_PULL_PAGE_LIMIT = 500;
const DEFAULT_MAX_PULL_PAGES = 200;
const DEFAULT_WS_AUTH_TIMEOUT_MS = 8_000;
const DEFAULT_WS_BASE_RETRY_MS = 1_000;
const DEFAULT_WS_MAX_RETRY_MS = 30_000;
const DEFAULT_WS_RATE_LIMIT_MIN_RETRY_MS = 5_000;
const DEFAULT_WS_MAX_RECONNECT_ATTEMPTS = 10;
const DEFAULT_WS_MAX_AUTH_FAILURES = 3;

function formatCopyTimestamp(date: Date): string {
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())} ${pad(date.getHours())}:${pad(date.getMinutes())}`;
}

/**
 * 离线优先双向增量同步引擎与 WebSocket 实时订阅控制器
 */
export class SyncEngine {
  private readonly api: ApiClient;
  private readonly storage: StorageProvider;
  private readonly crypto: CryptoProvider;
  private readonly getVaultKeyB64: () => string | null;
  private readonly wsFactory?: WebSocketFactory;
  private readonly onStatusChange?: (status: SyncStatus) => void;
  private readonly onVaultRecordsUpdated?: () => Promise<void> | void;
  private readonly onSessionRevoked?: (error: ZvApiError) => Promise<void> | void;

  private readonly wsAuthTimeoutMs: number;
  private readonly wsBaseRetryMs: number;
  private readonly wsMaxRetryMs: number;
  private readonly wsRateLimitMinRetryMs: number;
  private readonly wsMaxReconnectAttempts: number;
  private readonly wsMaxAuthFailures: number;
  private readonly pullPageLimit: number;
  private readonly maxPullPages: number;

  private syncInFlight: Promise<SyncRunResult> | null = null;
  private syncQueued = false;

  private ws: WebSocketLike | null = null;
  private wsStarted = false;
  private wsReconnectAttempt = 0;
  private wsConsecutiveAuthFailures = 0;
  private wsReconnectTimer: ReturnType<typeof setTimeout> | null = null;
  private wsAuthTimer: ReturnType<typeof setTimeout> | null = null;
  private onlineListenerCleanup: (() => void) | null = null;

  private status: SyncStatus = {
    isSyncing: false,
    isOnline:
      typeof navigator !== 'undefined' && typeof navigator.onLine === 'boolean'
        ? navigator.onLine
        : true,
    wsStatus: 'disconnected',
    lastSyncedAt: null,
    lastError: null,
    pendingCount: 0,
    conflictCount: 0,
    latestRevision: 0,
  };

  constructor(options: SyncEngineOptions) {
    this.api = options.api;
    this.storage = options.storage;
    this.crypto = options.crypto;
    this.getVaultKeyB64 = options.getVaultKeyB64;
    this.wsFactory =
      options.webSocketFactory ??
      (typeof WebSocket !== 'undefined'
        ? (url) => new WebSocket(url) as unknown as WebSocketLike
        : undefined);
    this.onStatusChange = options.onStatusChange;
    this.onVaultRecordsUpdated = options.onVaultRecordsUpdated;
    this.onSessionRevoked = options.onSessionRevoked;

    this.wsAuthTimeoutMs = options.wsAuthTimeoutMs ?? DEFAULT_WS_AUTH_TIMEOUT_MS;
    this.wsBaseRetryMs = options.wsBaseRetryMs ?? DEFAULT_WS_BASE_RETRY_MS;
    this.wsMaxRetryMs = options.wsMaxRetryMs ?? DEFAULT_WS_MAX_RETRY_MS;
    this.wsRateLimitMinRetryMs =
      options.wsRateLimitMinRetryMs ?? DEFAULT_WS_RATE_LIMIT_MIN_RETRY_MS;
    this.wsMaxReconnectAttempts =
      options.wsMaxReconnectAttempts ?? DEFAULT_WS_MAX_RECONNECT_ATTEMPTS;
    this.wsMaxAuthFailures = options.wsMaxAuthFailures ?? DEFAULT_WS_MAX_AUTH_FAILURES;
    this.pullPageLimit = Math.min(
      1000,
      Math.max(1, Math.trunc(options.pullPageLimit ?? DEFAULT_PULL_PAGE_LIMIT)),
    );
    this.maxPullPages = Math.max(1, Math.trunc(options.maxPullPages ?? DEFAULT_MAX_PULL_PAGES));
  }

  getStatus(): SyncStatus {
    return { ...this.status };
  }

  private emitStatus(patch: Partial<SyncStatus>): void {
    this.status = { ...this.status, ...patch };
    this.onStatusChange?.(this.getStatus());
  }

  async refreshCountsFromStorage(): Promise<void> {
    const [account, ops, conflicts] = await Promise.all([
      this.storage.getAccount(),
      this.storage.listPendingOps(),
      this.storage.listConflicts(),
    ]);
    this.emitStatus({
      pendingCount: ops.length,
      conflictCount: conflicts.length,
      latestRevision: account?.lastSyncedRevision ?? 0,
    });
  }

  /**
   * 加密记录写入本地缓存并加入离线待推送队列
   */
  async enqueueLocalMutation(params: {
    id: string;
    recordScope: RecordScope;
    deleted: boolean;
    updatedAt: string;
    envelope: StoredEncryptedRecord['envelope'];
  }): Promise<void> {
    const existingRecord = await this.storage.getRecord(params.id);
    const existingPendingOps = await this.storage.listPendingOps();
    const existingPending = existingPendingOps.find((op) => op.id === params.id);

    // 若该记录已有尚未同步的变更，保留最初拉取时的 expectedRevision 基准
    const expectedRevision =
      existingPending?.expectedRevision ?? existingRecord?.revision ?? 0;

    const storedRecord: StoredEncryptedRecord = {
      id: params.id,
      record_scope: params.recordScope,
      revision: expectedRevision,
      deleted: params.deleted,
      updated_at: params.updatedAt,
      envelope: params.envelope,
      dirty: true,
    };

    const pendingOp: PendingOp = {
      id: params.id,
      recordScope: params.recordScope,
      expectedRevision,
      deleted: params.deleted,
      envelope: params.envelope,
      queuedAt: new Date().toISOString(),
    };

    await this.storage.upsertRecords([storedRecord]);
    await this.storage.upsertPendingOp(pendingOp);
    await this.refreshCountsFromStorage();
  }

  /**
   * 执行单飞双向增量同步（先推离线队列并捕获冲突，再拉增量）
   */
  async syncNow(): Promise<SyncRunResult> {
    if (this.syncInFlight) {
      this.syncQueued = true;
      return this.syncInFlight;
    }

    const run = (async (): Promise<SyncRunResult> => {
      this.emitStatus({ isSyncing: true, lastError: null });
      let totalPushed = 0;
      let totalConflicts = 0;
      let totalPulled = 0;
      let latestRevision = this.status.latestRevision;

      try {
        do {
          this.syncQueued = false;
          const account = await this.storage.getAccount();
          if (!account) {
            break;
          }

          // 1. 推送本地离线变更队列（同时限制单批条数 <= 500 与序列化体积 <= 2 MiB，避免触碰服务端 4 MiB Body 上限）
          const allOps = await this.storage.listPendingOps();
          let offset = 0;
          while (offset < allOps.length) {
            const batchOps: PendingOp[] = [];
            let estimatedBytes = 16;
            while (offset < allOps.length && batchOps.length < MAX_PUSH_BATCH) {
              const candidate = allOps[offset]!;
              const itemBytes =
                160 +
                candidate.envelope.ct.length +
                candidate.envelope.nonce.length +
                candidate.envelope.alg.length;
              if (batchOps.length > 0 && estimatedBytes + itemBytes > MAX_PUSH_BATCH_BYTES) {
                break;
              }
              batchOps.push(candidate);
              estimatedBytes += itemBytes;
              offset += 1;
            }
            const changes: SyncPushChange[] = batchOps.map((op) => ({
              id: op.id,
              record_scope: op.recordScope,
              expected_revision: op.expectedRevision,
              deleted: op.deleted,
              envelope: op.envelope,
            }));

            const pushResp = await this.api.pushSync({ changes });
            const opById = new Map(batchOps.map((op) => [op.id, op]));
            const currentOpsNow = await this.storage.listPendingOps();
            const currentOpMap = new Map(currentOpsNow.map((op) => [op.id, op]));

            const acceptedIdsToRemove: string[] = [];
            const recordsToUpsert: StoredEncryptedRecord[] = [];

            for (const acc of pushResp.accepted) {
              totalPushed += 1;
              const sentOp = opById.get(acc.id);
              const latestOp = currentOpMap.get(acc.id);
              const stillMatches =
                sentOp && latestOp && latestOp.queuedAt === sentOp.queuedAt;

              if (stillMatches) {
                acceptedIdsToRemove.push(acc.id);
                recordsToUpsert.push({
                  id: acc.id,
                  record_scope: acc.record_scope,
                  revision: acc.revision,
                  deleted: sentOp.deleted,
                  updated_at: acc.updated_at,
                  envelope: sentOp.envelope,
                  dirty: false,
                });
              }
            }

            if (recordsToUpsert.length > 0) {
              await this.storage.upsertRecords(recordsToUpsert);
            }
            if (acceptedIdsToRemove.length > 0) {
              await this.storage.removePendingOps(acceptedIdsToRemove);
            }

            // 捕获冲突并安全保存本地草案 + 服务端最新记录
            if (pushResp.conflicts.length > 0) {
              const conflictsToSave: StoredConflict[] = [];
              const conflictBaseRecords: StoredEncryptedRecord[] = [];
              const conflictOpIdsToRemove: string[] = [];
              const nowIso = new Date().toISOString();

              for (const conflict of pushResp.conflicts) {
                totalConflicts += 1;
                const sentOp = opById.get(conflict.id);
                if (sentOp) {
                  conflictsToSave.push({
                    id: conflict.id,
                    recordScope: conflict.record_scope,
                    expectedRevision: conflict.expected_revision,
                    localDeleted: sentOp.deleted,
                    localEnvelope: sentOp.envelope,
                    serverRecord: conflict.server_record,
                    detectedAt: nowIso,
                  });
                  const latestOp = currentOpMap.get(conflict.id);
                  if (latestOp && latestOp.queuedAt === sentOp.queuedAt) {
                    conflictOpIdsToRemove.push(conflict.id);
                  }
                }
                conflictBaseRecords.push({
                  ...conflict.server_record,
                  dirty: false,
                });
              }

              if (conflictBaseRecords.length > 0) {
                await this.storage.upsertRecords(conflictBaseRecords);
              }
              if (conflictsToSave.length > 0) {
                await this.storage.upsertConflicts(conflictsToSave);
              }
              if (conflictOpIdsToRemove.length > 0) {
                await this.storage.removePendingOps(conflictOpIdsToRemove);
              }
            }
          }

          // 2. 分页拉取自 lastSyncedRevision 以来的全部远端增量（绝不用 push 的 new_revision 跳过拉取）
          const latestAccount = await this.storage.getAccount();
          if (!latestAccount) {
            break;
          }

          let cursor = latestAccount.lastSyncedRevision;
          let pageCount = 0;

          while (true) {
            const currentAccount = await this.storage.getAccount();
            if (!currentAccount) {
              break;
            }

            const pullResp = await this.api.pullSync(cursor, this.pullPageLimit);
            pageCount += 1;
            latestRevision = pullResp.latest_revision;
            totalPulled += pullResp.records.length;

            if (pullResp.records.length > 0) {
              const activePendingOps = await this.storage.listPendingOps();
              const pendingSet = new Set(activePendingOps.map((op) => op.id));
              const activeConflicts = await this.storage.listConflicts();
              const conflictSet = new Set(activeConflicts.map((c) => c.id));

              const toApply: StoredEncryptedRecord[] = [];
              for (const rec of pullResp.records) {
                // 若本地有尚未推送或待人工解决冲突的草案，不静默覆盖本地记录
                if (pendingSet.has(rec.id) || conflictSet.has(rec.id)) {
                  continue;
                }
                toApply.push({
                  ...rec,
                  dirty: false,
                });
              }
              if (toApply.length > 0) {
                await this.storage.upsertRecords(toApply);
              }
            }

            const hasMore = Boolean(pullResp.has_more);
            if (!hasMore) {
              const freshAccount = await this.storage.getAccount();
              if (freshAccount) {
                await this.storage.setAccount({
                  ...freshAccount,
                  lastSyncedRevision: pullResp.latest_revision,
                });
              }
              break;
            }

            if (pullResp.records.length === 0) {
              throw new ZvApiError(
                0,
                'SYNC_PAGINATION_STALLED',
                API_ERROR_MESSAGES_ZH.SYNC_PAGINATION_STALLED!,
              );
            }

            const nextCursor = pullResp.records[pullResp.records.length - 1]!.revision;
            if (nextCursor <= cursor) {
              throw new ZvApiError(
                0,
                'SYNC_PAGINATION_STALLED',
                API_ERROR_MESSAGES_ZH.SYNC_PAGINATION_STALLED!,
              );
            }

            cursor = nextCursor;
            const freshAccount = await this.storage.getAccount();
            if (freshAccount) {
              await this.storage.setAccount({
                ...freshAccount,
                lastSyncedRevision: cursor,
              });
            }

            if (pageCount >= this.maxPullPages) {
              throw new ZvApiError(
                0,
                'SYNC_PAGINATION_LIMIT',
                API_ERROR_MESSAGES_ZH.SYNC_PAGINATION_LIMIT!,
              );
            }
          }
        } while (this.syncQueued);

        await this.refreshCountsFromStorage();
        this.emitStatus({
          isSyncing: false,
          lastSyncedAt: new Date().toISOString(),
          lastError: null,
          latestRevision,
        });
        await this.onVaultRecordsUpdated?.();

        if (
          this.wsStarted &&
          !this.ws &&
          !this.wsReconnectTimer &&
          this.status.isOnline &&
          this.status.wsStatus === 'disconnected'
        ) {
          this.wsReconnectAttempt = 0;
          this.wsConsecutiveAuthFailures = 0;
          void this.connectWebSocket();
        }

        return {
          pushed: totalPushed,
          conflicts: totalConflicts,
          pulled: totalPulled,
          latestRevision,
        };
      } catch (err) {
        const message = formatErrorMessage(err);
        await this.refreshCountsFromStorage();
        this.emitStatus({
          isSyncing: false,
          lastError: message,
        });
        throw err;
      } finally {
        this.syncInFlight = null;
      }
    })();

    this.syncInFlight = run;
    return run;
  }

  /**
   * 显式解决同步冲突：
   * - keep_local：采用本地草案并以服务端最新 revision 重新推送
   * - keep_remote：采用服务端版本并丢弃冲突草案
   * - keep_both：保留服务端原条目，将本地草案解密后赋予新 UUID 另存为副本
   */
  async resolveConflict(
    conflictId: string,
    strategy: ConflictResolutionStrategy,
  ): Promise<void> {
    const conflicts = await this.storage.listConflicts();
    const conflict = conflicts.find((c) => c.id === conflictId);
    if (!conflict) {
      return;
    }

    const account = await this.storage.getAccount();
    if (!account) {
      throw new Error('账户不存在，无法解决冲突');
    }

    if (strategy === 'keep_remote') {
      await this.storage.upsertRecords([
        {
          ...conflict.serverRecord,
          dirty: false,
        },
      ]);
      await this.storage.removeConflict(conflictId);
      await this.refreshCountsFromStorage();
      await this.onVaultRecordsUpdated?.();
      return;
    }

    if (strategy === 'keep_local') {
      const nowIso = new Date().toISOString();
      await this.storage.upsertRecords([
        {
          id: conflict.id,
          record_scope: conflict.recordScope,
          revision: conflict.serverRecord.revision,
          deleted: conflict.localDeleted,
          updated_at: nowIso,
          envelope: conflict.localEnvelope,
          dirty: true,
        },
      ]);
      await this.storage.upsertPendingOp({
        id: conflict.id,
        recordScope: conflict.recordScope,
        expectedRevision: conflict.serverRecord.revision,
        deleted: conflict.localDeleted,
        envelope: conflict.localEnvelope,
        queuedAt: nowIso,
      });
      await this.storage.removeConflict(conflictId);
      await this.refreshCountsFromStorage();
      await this.onVaultRecordsUpdated?.();
      if (this.status.isOnline) {
        await this.syncNow().catch(() => {});
      }
      return;
    }

    // keep_both：原 ID 保留远端记录，本地草案用新 UUID 加密入队
    const vaultKeyB64 = this.getVaultKeyB64();
    if (!vaultKeyB64) {
      throw new Error('密码库已锁定，请先解锁后再保留冲突副本');
    }

    const now = new Date();
    const nowIso = now.toISOString();
    const newId = generateUuid();
    const suffix = `（冲突副本 ${formatCopyTimestamp(now)}）`;

    let copyData: VaultItem | Folder;
    if (conflict.recordScope === 'item') {
      const localItem = await this.crypto.decryptRecord<VaultItem>({
        vault_key_b64: vaultKeyB64,
        user_id: account.userId,
        record_id: conflict.id,
        record_scope: 'item',
        envelope: conflict.localEnvelope,
      });
      copyData = {
        ...localItem,
        id: newId,
        name: `${localItem.name}${suffix}`,
        updated_at: nowIso,
        deleted_at: conflict.localDeleted ? nowIso : null,
      };
    } else {
      const localFolder = await this.crypto.decryptRecord<Folder>({
        vault_key_b64: vaultKeyB64,
        user_id: account.userId,
        record_id: conflict.id,
        record_scope: 'folder',
        envelope: conflict.localEnvelope,
      });
      copyData = {
        ...localFolder,
        id: newId,
        name: `${localFolder.name}${suffix}`,
        updated_at: nowIso,
        deleted_at: conflict.localDeleted ? nowIso : null,
      };
    }

    const newEnvelope = await this.crypto.encryptRecord({
      vault_key_b64: vaultKeyB64,
      user_id: account.userId,
      record_id: newId,
      record_scope: conflict.recordScope,
      data: copyData,
    });

    await this.storage.upsertRecords([
      {
        ...conflict.serverRecord,
        dirty: false,
      },
      {
        id: newId,
        record_scope: conflict.recordScope,
        revision: 0,
        deleted: conflict.localDeleted,
        updated_at: nowIso,
        envelope: newEnvelope,
        dirty: true,
      },
    ]);
    await this.storage.upsertPendingOp({
      id: newId,
      recordScope: conflict.recordScope,
      expectedRevision: 0,
      deleted: conflict.localDeleted,
      envelope: newEnvelope,
      queuedAt: nowIso,
    });
    await this.storage.removeConflict(conflictId);
    await this.refreshCountsFromStorage();
    await this.onVaultRecordsUpdated?.();
    if (this.status.isOnline) {
      await this.syncNow().catch(() => {});
    }
  }

  /**
   * 启动 WebSocket 实时订阅与浏览器在线状态监听
   */
  startRealtime(): void {
    if (this.wsStarted) {
      return;
    }
    this.wsStarted = true;
    this.installNetworkListeners();
    void this.connectWebSocket();
  }

  /**
   * 停止 WebSocket 实时订阅并清理定时器
   */
  stopRealtime(): void {
    this.wsStarted = false;
    this.wsReconnectAttempt = 0;
    this.wsConsecutiveAuthFailures = 0;
    this.clearWsReconnectTimer();
    this.clearWsAuthTimer();
    if (this.onlineListenerCleanup) {
      this.onlineListenerCleanup();
      this.onlineListenerCleanup = null;
    }
    this.closeCurrentSocket();
    this.emitStatus({ wsStatus: 'disconnected' });
  }

  private clearWsReconnectTimer(): void {
    if (this.wsReconnectTimer) {
      clearTimeout(this.wsReconnectTimer);
      this.wsReconnectTimer = null;
    }
  }

  private clearWsAuthTimer(): void {
    if (this.wsAuthTimer) {
      clearTimeout(this.wsAuthTimer);
      this.wsAuthTimer = null;
    }
  }

  private closeCurrentSocket(): void {
    if (!this.ws) {
      return;
    }
    const socket = this.ws;
    this.ws = null;
    socket.onopen = null;
    socket.onmessage = null;
    socket.onerror = null;
    socket.onclose = null;
    try {
      socket.close(1000, 'session closed');
    } catch {
      // 忽略关闭异常
    }
  }

  private async dispatchSessionRevoked(error: ZvApiError): Promise<void> {
    if (this.onSessionRevoked) {
      await this.onSessionRevoked(error);
    } else {
      await this.api.notifySessionRevoked(error);
    }
  }

  private installNetworkListeners(): void {
    if (typeof window === 'undefined' || this.onlineListenerCleanup) {
      return;
    }
    const handleOnline = () => {
      this.emitStatus({ isOnline: true });
      if (this.wsStarted) {
        this.wsReconnectAttempt = 0;
        this.wsConsecutiveAuthFailures = 0;
        void this.connectWebSocket();
        void this.syncNow().catch(() => {});
      }
    };
    const handleOffline = () => {
      this.clearWsReconnectTimer();
      this.clearWsAuthTimer();
      this.closeCurrentSocket();
      this.emitStatus({ isOnline: false, wsStatus: 'disconnected' });
    };
    window.addEventListener('online', handleOnline);
    window.addEventListener('offline', handleOffline);
    this.onlineListenerCleanup = () => {
      window.removeEventListener('online', handleOnline);
      window.removeEventListener('offline', handleOffline);
    };
  }

  private async connectWebSocket(): Promise<void> {
    if (!this.wsStarted || !this.wsFactory || !this.status.isOnline) {
      return;
    }
    this.clearWsReconnectTimer();
    this.clearWsAuthTimer();
    this.closeCurrentSocket();

    const account = await this.storage.getAccount();
    if (!account || !this.wsStarted) {
      return;
    }

    let token = account.accessToken;
    const expiresMs = Date.parse(account.accessExpiresAt);
    if (Number.isFinite(expiresMs) && expiresMs - Date.now() <= 10_000 && account.refreshToken) {
      try {
        const refreshed = await this.api.refreshWithSingleFlight(account.refreshToken);
        token = refreshed.access_token;
      } catch (err) {
        if (err instanceof ZvApiError && FATAL_SESSION_ERROR_CODES.has(err.code)) {
          this.stopRealtime();
          return;
        }
        const retryAfterMs =
          err instanceof ZvApiError && err.retryAfterSeconds
            ? err.retryAfterSeconds * 1000
            : undefined;
        this.scheduleWsReconnect(retryAfterMs ? { minDelayMs: retryAfterMs } : undefined);
        return;
      }
    }

    if (!this.wsStarted) {
      return;
    }

    const wasReconnect = this.wsReconnectAttempt > 0;
    const usedRefreshToken = account.refreshToken;
    this.emitStatus({
      wsStatus: wasReconnect ? 'reconnecting' : 'connecting',
    });

    let socket: WebSocketLike;
    try {
      socket = this.wsFactory(this.api.buildWebSocketUrl());
    } catch {
      this.scheduleWsReconnect();
      return;
    }

    this.ws = socket;
    let authenticated = false;
    let lastAuthError: WsAuthErrorEvent | null = null;

    socket.onopen = () => {
      if (this.ws !== socket) return;
      this.clearWsAuthTimer();
      this.wsAuthTimer = setTimeout(() => {
        this.wsAuthTimer = null;
        if (this.ws === socket && !authenticated) {
          try {
            socket.close(WS_CLOSE_CODE.AUTH_TIMEOUT, 'AUTH_TIMEOUT');
          } catch {
            // 忽略关闭异常
          }
        }
      }, this.wsAuthTimeoutMs);
      if (typeof (this.wsAuthTimer as unknown as { unref?: () => void }).unref === 'function') {
        (this.wsAuthTimer as unknown as { unref: () => void }).unref();
      }

      const authFrame: WsAuthRequest = {
        type: 'auth',
        access_token: token,
      };
      try {
        socket.send(JSON.stringify(authFrame));
      } catch {
        this.clearWsAuthTimer();
        try {
          socket.close(WS_CLOSE_CODE.AUTH_ERROR_OR_EXPIRED, 'SEND_AUTH_FAILED');
        } catch {
          // 忽略关闭异常
        }
      }
    };

    socket.onmessage = (ev) => {
      if (this.ws !== socket || typeof ev.data !== 'string') return;
      try {
        const msg = JSON.parse(ev.data) as Partial<
          VaultUpdatedEvent | WsAuthErrorEvent | { type?: string }
        >;
        if (msg.type === 'auth_ok') {
          this.clearWsAuthTimer();
          authenticated = true;
          this.wsReconnectAttempt = 0;
          this.wsConsecutiveAuthFailures = 0;
          this.emitStatus({ wsStatus: 'connected' });
          if (wasReconnect) {
            void this.syncNow().catch(() => {});
          }
          return;
        }
        if (msg.type === 'auth_error') {
          this.clearWsAuthTimer();
          const errPayload = msg as Partial<WsAuthErrorEvent>;
          lastAuthError = {
            type: 'auth_error',
            code: typeof errPayload.code === 'string' ? errPayload.code : 'INVALID_TOKEN',
            message:
              typeof errPayload.message === 'string'
                ? errPayload.message
                : 'WebSocket 首帧认证失败',
          };
          return;
        }
        if (
          msg.type === 'vault_updated' &&
          authenticated &&
          typeof (msg as Partial<VaultUpdatedEvent>).revision === 'number'
        ) {
          const updated = msg as VaultUpdatedEvent;
          void this.handleVaultUpdatedEvent(updated.revision, updated.source_device_id);
        }
      } catch {
        // 忽略非法 WS 帧
      }
    };

    socket.onerror = () => {
      // 由 onclose 统一触发状态迁移与重连控制
    };

    socket.onclose = (ev) => {
      if (this.ws !== socket) return;
      this.clearWsAuthTimer();
      this.ws = null;

      if (!this.wsStarted) {
        this.emitStatus({ wsStatus: 'disconnected' });
        return;
      }

      const closeCode = typeof ev?.code === 'number' ? ev.code : 0;
      const closeReason = typeof ev?.reason === 'string' ? ev.reason : '';
      const errCode = lastAuthError?.code || closeReason;

      // 1. 服务端主动撤销会话 / 踢出设备 / 改密 / 恢复（4003 或认证帧返回致命会话错误码）
      if (
        closeCode === WS_CLOSE_CODE.SESSION_REVOKED ||
        FATAL_SESSION_ERROR_CODES.has(errCode)
      ) {
        this.stopRealtime();
        const revokedCode = FATAL_SESSION_ERROR_CODES.has(errCode)
          ? errCode
          : 'SESSION_REVOKED';
        const revokedMessage =
          lastAuthError?.message ||
          API_ERROR_MESSAGES_ZH[revokedCode] ||
          '当前设备会话已失效或已被撤销，请重新登录';
        void this.dispatchSessionRevoked(new ZvApiError(401, revokedCode, revokedMessage));
        return;
      }

      // 2. 协议格式错误（不可自愈，避免无意义重试）
      if (errCode === 'INVALID_AUTH_FRAME' || errCode === 'QUERY_TOKEN_FORBIDDEN') {
        this.stopRealtime();
        this.emitStatus({
          wsStatus: 'disconnected',
          lastError: formatErrorMessage(
            new ZvApiError(400, errCode, lastAuthError?.message || ''),
          ),
        });
        return;
      }

      // 3. Access JWT 过期或首帧鉴权失败（4001）：尝试单飞 Refresh 后重连，限制连续失败次数防死循环
      if (closeCode === WS_CLOSE_CODE.AUTH_ERROR_OR_EXPIRED) {
        this.wsConsecutiveAuthFailures += 1;
        if (this.wsConsecutiveAuthFailures > this.wsMaxAuthFailures) {
          this.stopRealtime();
          this.emitStatus({
            wsStatus: 'disconnected',
            lastError: '实时同步认证连续失败次数过多，已暂停自动重连，请重新登录或手动重试',
          });
          return;
        }
        void this.handleTokenExpiredReconnect(usedRefreshToken);
        return;
      }

      // 4. 并发配额或速率限制（4029）：强制长退避重连
      if (closeCode === WS_CLOSE_CODE.RATE_LIMITED || errCode === 'RATE_LIMITED') {
        this.scheduleWsReconnect({ minDelayMs: this.wsRateLimitMinRetryMs });
        return;
      }

      // 5. 认证超时（4008）或其他普通断连：指数退避并受最大重连上限保护
      this.scheduleWsReconnect();
    };
  }

  private async handleTokenExpiredReconnect(usedRefreshToken: string): Promise<void> {
    if (!this.wsStarted) {
      return;
    }

    try {
      await this.api.refreshWithSingleFlight(usedRefreshToken);
    } catch (err) {
      if (!this.wsStarted) {
        return;
      }
      if (err instanceof ZvApiError && FATAL_SESSION_ERROR_CODES.has(err.code)) {
        this.stopRealtime();
        return;
      }
      const retryAfterMs =
        err instanceof ZvApiError && err.retryAfterSeconds
          ? err.retryAfterSeconds * 1000
          : undefined;
      this.scheduleWsReconnect(retryAfterMs ? { minDelayMs: retryAfterMs } : undefined);
      return;
    }

    if (!this.wsStarted) {
      return;
    }

    if (this.wsConsecutiveAuthFailures <= 1) {
      this.scheduleWsReconnect({ immediateDelayMs: 50 });
    } else {
      this.scheduleWsReconnect();
    }
  }

  private async handleVaultUpdatedEvent(
    revision: number,
    sourceDeviceId?: string,
  ): Promise<void> {
    const account = await this.storage.getAccount();
    if (!account) return;
    if (sourceDeviceId && sourceDeviceId === account.deviceId) {
      return;
    }
    if (revision > account.lastSyncedRevision) {
      await this.syncNow().catch(() => {});
    }
  }

  private scheduleWsReconnect(options?: {
    minDelayMs?: number;
    immediateDelayMs?: number;
  }): void {
    if (!this.wsStarted) {
      return;
    }
    if (!this.status.isOnline) {
      this.emitStatus({ wsStatus: 'disconnected' });
      return;
    }
    if (this.wsReconnectAttempt >= this.wsMaxReconnectAttempts) {
      this.clearWsReconnectTimer();
      this.emitStatus({
        wsStatus: 'disconnected',
        lastError: '实时同步重连次数已达上限，已暂停自动重连（仍可手动同步）',
      });
      return;
    }

    this.clearWsReconnectTimer();
    let delayMs: number;
    if (options?.immediateDelayMs !== undefined) {
      delayMs = Math.max(0, options.immediateDelayMs);
    } else {
      const exp = Math.min(this.wsMaxRetryMs, this.wsBaseRetryMs * 2 ** this.wsReconnectAttempt);
      const maxJitter = Math.min(500, Math.max(1, Math.floor(exp / 2)));
      const jitter = Math.floor(Math.random() * maxJitter);
      delayMs = Math.max(exp + jitter, options?.minDelayMs ?? 0);
    }

    this.wsReconnectAttempt += 1;
    this.emitStatus({ wsStatus: 'reconnecting' });
    this.wsReconnectTimer = setTimeout(() => {
      this.wsReconnectTimer = null;
      void this.connectWebSocket();
    }, delayMs);
    if (typeof (this.wsReconnectTimer as unknown as { unref?: () => void }).unref === 'function') {
      (this.wsReconnectTimer as unknown as { unref: () => void }).unref();
    }
  }
}
