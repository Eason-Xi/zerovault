import type { ApiClient } from '../api/client.js';
import type { CryptoProvider } from '../crypto/provider.js';
import { formatErrorMessage } from '../errors.js';
import type { StorageProvider } from '../storage/provider.js';
import type { VaultUpdatedEvent } from '../types/api.js';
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

export interface WebSocketLike {
  readonly readyState: number;
  onopen: ((ev: unknown) => void) | null;
  onmessage: ((ev: { data: unknown }) => void) | null;
  onerror: ((ev: unknown) => void) | null;
  onclose: ((ev: unknown) => void) | null;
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
}

const MAX_PUSH_BATCH = 500;
const WS_BASE_RETRY_MS = 1_000;
const WS_MAX_RETRY_MS = 30_000;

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

  private syncInFlight: Promise<SyncRunResult> | null = null;
  private syncQueued = false;

  private ws: WebSocketLike | null = null;
  private wsStarted = false;
  private wsReconnectAttempt = 0;
  private wsReconnectTimer: ReturnType<typeof setTimeout> | null = null;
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

          // 1. 推送本地离线变更队列（分批 <= 500）
          const allOps = await this.storage.listPendingOps();
          for (let i = 0; i < allOps.length; i += MAX_PUSH_BATCH) {
            const batchOps = allOps.slice(i, i + MAX_PUSH_BATCH);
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

          // 2. 拉取自 lastSyncedRevision 以来的全部远端增量（绝不用 push 的 new_revision 跳过拉取）
          const latestAccount = await this.storage.getAccount();
          if (!latestAccount) {
            break;
          }
          const pullResp = await this.api.pullSync(latestAccount.lastSyncedRevision);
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

          await this.storage.setAccount({
            ...latestAccount,
            lastSyncedRevision: pullResp.latest_revision,
          });
        } while (this.syncQueued);

        await this.refreshCountsFromStorage();
        this.emitStatus({
          isSyncing: false,
          lastSyncedAt: new Date().toISOString(),
          lastError: null,
          latestRevision,
        });
        await this.onVaultRecordsUpdated?.();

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
    if (this.wsReconnectTimer) {
      clearTimeout(this.wsReconnectTimer);
      this.wsReconnectTimer = null;
    }
    if (this.onlineListenerCleanup) {
      this.onlineListenerCleanup();
      this.onlineListenerCleanup = null;
    }
    if (this.ws) {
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
    this.emitStatus({ wsStatus: 'disconnected' });
  }

  private installNetworkListeners(): void {
    if (typeof window === 'undefined' || this.onlineListenerCleanup) {
      return;
    }
    const handleOnline = () => {
      this.emitStatus({ isOnline: true });
      if (this.wsStarted) {
        this.wsReconnectAttempt = 0;
        void this.connectWebSocket();
        void this.syncNow().catch(() => {});
      }
    };
    const handleOffline = () => {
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
      } catch {
        this.scheduleWsReconnect();
        return;
      }
    }

    if (!this.wsStarted) {
      return;
    }

    this.emitStatus({
      wsStatus: this.wsReconnectAttempt > 0 ? 'reconnecting' : 'connecting',
    });

    let socket: WebSocketLike;
    try {
      socket = this.wsFactory(this.api.buildWebSocketUrl(token));
    } catch {
      this.scheduleWsReconnect();
      return;
    }

    this.ws = socket;
    socket.onopen = () => {
      if (this.ws !== socket) return;
      this.wsReconnectAttempt = 0;
      this.emitStatus({ wsStatus: 'connected' });
    };

    socket.onmessage = (ev) => {
      if (this.ws !== socket || typeof ev.data !== 'string') return;
      try {
        const msg = JSON.parse(ev.data) as Partial<VaultUpdatedEvent>;
        if (msg.type === 'vault_updated' && typeof msg.revision === 'number') {
          void this.handleVaultUpdatedEvent(msg.revision, msg.source_device_id);
        }
      } catch {
        // 忽略非法 WS 帧
      }
    };

    socket.onerror = () => {
      // 由 onclose 统一触发重连
    };

    socket.onclose = () => {
      if (this.ws !== socket) return;
      this.ws = null;
      if (this.wsStarted) {
        this.scheduleWsReconnect();
      } else {
        this.emitStatus({ wsStatus: 'disconnected' });
      }
    };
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

  private scheduleWsReconnect(): void {
    if (!this.wsStarted) {
      return;
    }
    if (this.wsReconnectTimer) {
      clearTimeout(this.wsReconnectTimer);
    }
    const exp = Math.min(WS_MAX_RETRY_MS, WS_BASE_RETRY_MS * 2 ** this.wsReconnectAttempt);
    const jitter = Math.floor(Math.random() * 500);
    this.wsReconnectAttempt += 1;
    this.emitStatus({ wsStatus: 'reconnecting' });
    this.wsReconnectTimer = setTimeout(() => {
      this.wsReconnectTimer = null;
      void this.connectWebSocket();
    }, exp + jitter);
    if (typeof (this.wsReconnectTimer as unknown as { unref?: () => void }).unref === 'function') {
      (this.wsReconnectTimer as unknown as { unref: () => void }).unref();
    }
  }
}
