import { ApiClient, type FetchLike, validateServerUrl } from '../api/client.js';
import type { CryptoProvider } from '../crypto/provider.js';
import { formatErrorMessage, ZvApiError } from '../errors.js';
import type { StorageProvider } from '../storage/provider.js';
import { SyncEngine, type SyncRunResult, type SyncStatus } from '../sync/engine.js';
import type { DeviceSummary, HealthResponse } from '../types/api.js';
import type {
  AuditReport,
  KdfParams,
  PassphraseOptions,
  PassphraseResult,
  PasswordOptions,
  TotpCode,
  TotpConfig,
  VaultExportData,
} from '../types/crypto.js';
import {
  type Folder,
  isPurgedItem,
  type ItemData,
  PURGED_ITEM_TAG,
  type VaultItem,
} from '../types/models.js';
import {
  type AccountMeta,
  type ClientPreferences,
  type ConflictResolutionStrategy,
  type DecryptedConflict,
  DEFAULT_CLIENT_PREFERENCES,
  type StoredConflict,
} from '../types/storage.js';
import {
  base64UrlToBytes,
  bytesToBase64Url,
  canonicalizeEmail,
  generateUuid,
  zeroizeBytes,
} from '../utils/encoding.js';
import {
  type ClipboardCountdownState,
  type ClipboardWriter,
  SecureClipboard,
} from './clipboard.js';

export type VaultSessionStatus = 'unauthenticated' | 'locked' | 'unlocked';

export interface VaultSessionSnapshot {
  status: VaultSessionStatus;
  serverUrl: string;
  account: AccountMeta | null;
  preferences: ClientPreferences;
  items: VaultItem[];
  folders: Folder[];
  conflicts: DecryptedConflict[];
  syncStatus: SyncStatus;
  clipboard: ClipboardCountdownState;
  sessionNotice: string | null;
}

export interface RegisterInput {
  registrationCode?: string;
  serverUrl: string;
  email: string;
  masterPassword: string;
  deviceName?: string;
  platform?: string;
  kdf?: KdfParams;
}

export interface LoginInput {
  serverUrl: string;
  email: string;
  masterPassword: string;
  deviceName?: string;
  platform?: string;
}

export interface RecoverAccountInput {
  serverUrl: string;
  email: string;
  recoveryKey: string;
  newMasterPassword: string;
  newKdf?: KdfParams;
  rotateRecoveryKey?: boolean;
}

export interface CreateItemInput {
  name: string;
  folder_id?: string | null;
  tags?: string[];
  favorite?: boolean;
  custom_fields?: VaultItem['custom_fields'];
  notes?: string | null;
  data: ItemData;
}

export type UpdateItemPatch = Partial<
  Pick<
    VaultItem,
    'name' | 'folder_id' | 'tags' | 'favorite' | 'custom_fields' | 'notes' | 'data'
  >
>;

export interface ImportSummary {
  foldersImported: number;
  itemsImported: number;
}

export interface VaultSessionOptions {
  crypto: CryptoProvider;
  storage: StorageProvider;
  defaultServerUrl?: string;
  fetchFn?: FetchLike;
  allowInsecureHttp?: boolean;
  clipboardWriter?: ClipboardWriter;
  clearNativeSession?: () => Promise<void>;
  webSocketFactory?: ConstructorParameters<typeof SyncEngine>[0]['webSocketFactory'];
}

/**
 * ZeroVault 客户端会话状态机
 *
 * 状态转移：unauthenticated <-> locked <-> unlocked
 * 安全约束：
 * - 仅在 unlocked 状态于内存保留 VaultKey 字节缓冲及解密条目；
 * - 锁定或登出时立即以 0x00 覆写密钥缓冲并清空内存引用，同时清理剪贴板。
 */
export class VaultSession {
  readonly crypto: CryptoProvider;
  readonly storage: StorageProvider;
  readonly api: ApiClient;
  readonly syncEngine: SyncEngine;
  readonly clipboard: SecureClipboard;

  private readonly defaultServerUrl: string;
  private readonly listeners = new Set<() => void>();

  private status: VaultSessionStatus = 'unauthenticated';
  private serverUrl = '';
  private account: AccountMeta | null = null;
  private preferences: ClientPreferences = { ...DEFAULT_CLIENT_PREFERENCES };
  private readonly clearNativeSession?: () => Promise<void>;
  private nativeClear = Promise.resolve();
  private unlockGeneration = 0;
  private signingOut = false;
  private nativeVaultHandle: string | null = null;
  private vaultKeyBytes: Uint8Array | null = null;

  private items: VaultItem[] = [];
  private folders: Folder[] = [];
  private conflicts: DecryptedConflict[] = [];
  private sessionNotice: string | null = null;
  private idleTimer: ReturnType<typeof setTimeout> | null = null;

  private snapshotCache: VaultSessionSnapshot;

  constructor(options: VaultSessionOptions) {
    this.crypto = options.crypto;
    this.storage = options.storage;
    this.clearNativeSession = options.clearNativeSession;
    this.defaultServerUrl = options.defaultServerUrl ?? '';

    this.api = new ApiClient({
      serverUrl: this.defaultServerUrl,
      fetchFn: options.fetchFn,
      allowInsecureHttp: options.allowInsecureHttp,
      getAuthTokens: () =>
        this.account
          ? {
              accessToken: this.account.accessToken,
              accessExpiresAt: this.account.accessExpiresAt,
              refreshToken: this.account.refreshToken,
            }
          : null,
      onTokensRefreshed: async (session) => {
        if (!this.account) return;
        this.account = {
          ...this.account,
          accessToken: session.access_token,
          accessExpiresAt: new Date(
            Date.now() + session.expires_in * 1000,
          ).toISOString(),
          refreshToken: session.refresh_token,
          refreshExpiresAt: session.refresh_expires_at || this.account.refreshExpiresAt,
        };
        await this.storage.setAccount(this.account);
        this.emit();
      },
      onSessionRevoked: async (err) => {
        if (this.status === 'unauthenticated' && !this.account) {
          return;
        }
        await this.forceSignOut(
          err.code === 'REFRESH_TOKEN_REUSED'
            ? '检测到刷新令牌重放异常，当前设备会话已被安全撤销，请重新登录。'
            : '当前设备会话已失效或被其他设备踢出，请重新登录。',
        );
      },
    });

    this.syncEngine = new SyncEngine({
      api: this.api,
      storage: this.storage,
      crypto: this.crypto,
      getVaultKeyB64: () => this.getVaultKeyB64(),
      webSocketFactory: options.webSocketFactory,
      onStatusChange: () => this.emit(),
      onVaultRecordsUpdated: async () => {
        if (this.status === 'unlocked') {
          await this.reloadDecryptedCache();
        }
      },
    });

    this.clipboard = new SecureClipboard({
      writer: options.clipboardWriter,
      onStateChange: () => this.emit(),
    });

    this.snapshotCache = this.buildSnapshot();
  }

  private getVaultKeyB64(): string | null {
    if (this.nativeVaultHandle) return this.nativeVaultHandle;
    if (!this.vaultKeyBytes) return null;
    return bytesToBase64Url(this.vaultKeyBytes);
  }

  private setVaultKeyB64(vaultKeyB64: string): void {
    this.clearVaultKeyMemory();
    this.vaultKeyBytes = base64UrlToBytes(vaultKeyB64);
  }

  private clearVaultKeyMemory(): void {
    this.nativeVaultHandle = null;
    if (this.vaultKeyBytes) {
      zeroizeBytes(this.vaultKeyBytes);
      this.vaultKeyBytes = null;
    }
  }

  /**
   * 测试或安全审计探针：获取内部密钥缓冲引用（锁定时全为 0）
   */
  inspectVaultKeyBufferForTesting(): Uint8Array | null {
    return this.vaultKeyBytes;
  }

  subscribe = (listener: () => void): (() => void) => {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  };

  getSnapshot = (): VaultSessionSnapshot => {
    return this.snapshotCache;
  };

  private buildSnapshot(): VaultSessionSnapshot {
    return {
      status: this.status,
      serverUrl: this.serverUrl,
      account: this.account,
      preferences: this.preferences,
      items: this.items,
      folders: this.folders,
      conflicts: this.conflicts,
      syncStatus: this.syncEngine.getStatus(),
      clipboard: this.clipboard.getState(),
      sessionNotice: this.sessionNotice,
    };
  }

  private emit(): void {
    this.snapshotCache = this.buildSnapshot();
    for (const listener of this.listeners) {
      listener();
    }
  }

  clearSessionNotice(): void {
    if (this.sessionNotice !== null) {
      this.sessionNotice = null;
      this.emit();
    }
  }

  /** 初始化会话：加载持久化配置、账户元数据，决定初始处于 unauthenticated 还是 locked */
  async initialize(): Promise<void> {
    await this.crypto.init?.();
    const [storedUrl, storedAccount, prefs] = await Promise.all([
      this.storage.getServerUrl(),
      this.storage.getAccount(),
      this.storage.getPreferences(),
    ]);

    this.preferences = prefs;
    const effectiveUrl =
      storedAccount?.serverUrl || storedUrl || this.defaultServerUrl || '';
    this.serverUrl = effectiveUrl;
    if (effectiveUrl) {
      this.api.setServerUrl(effectiveUrl);
    }

    this.account = storedAccount;
    this.status = storedAccount ? 'locked' : 'unauthenticated';
    await this.syncEngine.refreshCountsFromStorage();
    this.emit();
  }

  async setServerUrl(url: string): Promise<void> {
    const clean = validateServerUrl(url, {
      allowInsecureHttp: this.api.isInsecureHttpAllowed(),
    });
    if (this.account && clean !== this.account.serverUrl) {
      throw new Error('请先退出当前账户后再修改服务端地址');
    }
    await this.storage.setServerUrl(clean);
    this.serverUrl = clean;
    this.api.setServerUrl(clean);
    this.emit();
  }

  async checkServerHealth(serverUrl?: string): Promise<HealthResponse> {
    if (serverUrl !== undefined) {
      await this.setServerUrl(serverUrl);
    }
    return this.api.health();
  }

  /**
   * 注册新账号并自动解锁进入工作台，返回一次性展示的格式化恢复码
   */
  async register(input: RegisterInput): Promise<{ recoveryKeyFormatted: string }> {
    await this.setServerUrl(input.serverUrl);
    const email = canonicalizeEmail(input.email);
    const prepared = await this.crypto.prepareRegister({
      email,
      masterPassword: input.masterPassword,
      kdf: input.kdf,
    });

    const authResp = await this.api.register({
      ...prepared.bundle,
      registration_code: input.registrationCode,
      device_name: input.deviceName ?? 'Web Browser',
      platform: input.platform ?? 'web',
    });

    const account: AccountMeta = {
      serverUrl: this.serverUrl,
      userId: authResp.user_id,
      email,
      deviceId: authResp.device_id,
      accessToken: authResp.access_token,
      accessExpiresAt: new Date(
        Date.now() + authResp.expires_in * 1000,
      ).toISOString(),
      refreshToken: authResp.refresh_token,
      refreshExpiresAt: authResp.refresh_expires_at,
      kdf: prepared.bundle.kdf,
      kdfSalt: prepared.bundle.kdf_salt,
      masterWrappedVaultKey: prepared.bundle.master_wrapped_vault_key,
      lastSyncedRevision: 0,
    };

    await this.storage.clearVaultData();
    await this.storage.setAccount(account);
    this.account = account;
    this.setVaultKeyB64(prepared.vault_key_b64);
    this.items = [];
    this.folders = [];
    this.conflicts = [];
    this.sessionNotice = null;
    this.status = 'unlocked';

    await this.syncEngine.refreshCountsFromStorage();
    this.syncEngine.startRealtime();
    this.resetIdleTimer();
    this.emit();

    return { recoveryKeyFormatted: prepared.recovery_key_formatted };
  }

  /**
   * 使用邮箱 + 主密码在线登录，并自动拉取及解密密码库
   */
  async login(input: LoginInput): Promise<void> {
    await this.setServerUrl(input.serverUrl);
    const email = canonicalizeEmail(input.email);
    const pre = await this.api.prelogin({ email });
    const mat = await this.crypto.deriveLoginKeys({
      masterPassword: input.masterPassword,
      kdfSalt: pre.kdf_salt,
      kdf: pre.kdf,
    });

    const loginResp = await this.api.login({
      email,
      auth_verifier: mat.auth_verifier,
      device_name: input.deviceName ?? 'Web Browser',
      platform: input.platform ?? 'web',
    });

    const unwrapped = await this.crypto.unwrapVaultKey({
      userId: loginResp.user_id,
      wrapKeyB64: mat.master_wrap_key_b64,
      envelope: loginResp.master_wrapped_vault_key,
      isRecovery: false,
    });

    const account: AccountMeta = {
      serverUrl: this.serverUrl,
      userId: loginResp.user_id,
      email,
      deviceId: loginResp.device_id,
      accessToken: loginResp.access_token,
      accessExpiresAt: new Date(
        Date.now() + loginResp.expires_in * 1000,
      ).toISOString(),
      refreshToken: loginResp.refresh_token,
      refreshExpiresAt: loginResp.refresh_expires_at,
      kdf: loginResp.kdf,
      kdfSalt: loginResp.kdf_salt,
      masterWrappedVaultKey: loginResp.master_wrapped_vault_key,
      lastSyncedRevision: 0,
    };

    await this.storage.clearVaultData();
    await this.storage.setAccount(account);
    this.account = account;
    this.setVaultKeyB64(unwrapped.vault_key_b64);
    this.sessionNotice = null;
    this.status = 'unlocked';

    await this.reloadDecryptedCache();
    this.syncEngine.startRealtime();
    this.resetIdleTimer();
    this.emit();

    // 首次登录拉取远端全量密文；如暂离线不阻塞解锁本地
    await this.syncEngine.syncNow().catch(() => {});
  }

  /**
   * 锁屏状态使用主密码本地解封 VaultKey（支持完全离线解锁）
   */
  async unlock(masterPassword: string): Promise<void> {
    const generation = ++this.unlockGeneration;
    const account = this.account;
    if (!account) {
      throw new Error('当前无已登录账户');
    }

    await this.nativeClear;
    this.checkUnlock(generation, account);
    const mat = await this.crypto.deriveLoginKeys({
      masterPassword,
      kdfSalt: account.kdfSalt,
      kdf: account.kdf,
    });

    const unwrapped = await this.crypto.unwrapVaultKey({
      userId: account.userId,
      wrapKeyB64: mat.master_wrap_key_b64,
      envelope: account.masterWrappedVaultKey,
      isRecovery: false,
    });

    this.checkUnlock(generation, account);
    this.setVaultKeyB64(unwrapped.vault_key_b64);
    await this.finishUnlock(generation, account);
  }

  /** 桌面端本机认证返回仅供原生密码学调用的会话句柄。 */
  async unlockWithNative(open: () => Promise<string>): Promise<void> {
    const account = this.account;
    if (!this.clearNativeSession || this.status !== 'locked' || !account) {
      throw new Error('当前无法使用本机解锁');
    }
    const generation = ++this.unlockGeneration;
    await this.nativeClear;
    this.checkUnlock(generation, account);
    const handle = await open();
    this.checkUnlock(generation, account);
    if (!handle.startsWith('native:')) throw new Error('本机解锁返回无效');
    this.clearVaultKeyMemory();
    this.nativeVaultHandle = handle;
    await this.finishUnlock(generation, account);
  }

  private checkUnlock(generation: number, account: AccountMeta): void {
    if (generation !== this.unlockGeneration || this.signingOut || this.status !== 'locked'
        || this.account?.userId !== account.userId || this.account.deviceId !== account.deviceId
        || this.serverUrl !== account.serverUrl) {
      throw new Error('解锁期间会话已变化，请重新操作');
    }
  }

  private async finishUnlock(generation: number, account: AccountMeta): Promise<void> {
    try {
      await this.reloadDecryptedCache(false);
      this.checkUnlock(generation, account);
    } catch (err) {
      if (generation === this.unlockGeneration) await this.lock();
      throw err;
    }
    this.status = 'unlocked';
    this.sessionNotice = null;
    this.syncEngine.startRealtime();
    this.resetIdleTimer();
    this.emit();

    if (this.syncEngine.getStatus().isOnline) {
      void this.syncEngine.syncNow().catch(() => {});
    }
  }

  private invalidateUnlock(): void {
    ++this.unlockGeneration;
    if (this.clearNativeSession) {
      this.nativeClear = this.clearNativeSession().catch(() => {});
    }
  }

  /**
   * 锁定密码库：立即覆写内存密钥并清空明文条目、关闭 WS、清除剪贴板
   */
  async lock(): Promise<void> {
    this.invalidateUnlock();
    this.clearIdleTimer();
    this.syncEngine.stopRealtime();
    this.clearVaultKeyMemory();
    this.items = [];
    this.folders = [];
    this.conflicts = [];
    if (this.account) {
      this.status = 'locked';
    } else {
      this.status = 'unauthenticated';
    }
    this.emit();
    await this.clipboard.clearNow();
  }

  /**
   * 主动退出登录：先关闭实时通道防止竞态 4003 误报，再通知服务端吊销当前设备并清除全部本地缓存
   */
  async logout(): Promise<void> {
    if (this.signingOut) return;
    this.signingOut = true;
    try {
      await this.lock();
      if (this.account) {
        await this.api.logout().catch(() => {});
      }
      await this.forceSignOut(null);
    } finally {
      this.signingOut = false;
    }
  }

  private async forceSignOut(notice: string | null): Promise<void> {
    this.invalidateUnlock();
    this.clearIdleTimer();
    this.syncEngine.stopRealtime();
    this.clearVaultKeyMemory();
    this.items = [];
    this.folders = [];
    this.conflicts = [];
    this.account = null;
    this.status = 'unauthenticated';
    this.sessionNotice = notice;
    await this.clipboard.clearNow();
    await this.storage.clearVaultData();
    await this.syncEngine.refreshCountsFromStorage();
    this.emit();
  }

  /**
   * 已解锁状态下修改主密码（无需重加密密码库条目，服务端原子撤销其他设备）
   */
  async rotateMasterPassword(params: {
    oldMasterPassword: string;
    newMasterPassword: string;
    newKdf?: KdfParams;
  }): Promise<void> {
    const account = this.requireUnlockedAccount();
    const vaultKeyB64 = this.requireVaultKeyB64();

    const oldMat = await this.crypto.deriveLoginKeys({
      masterPassword: params.oldMasterPassword,
      kdfSalt: account.kdfSalt,
      kdf: account.kdf,
    });

    const payload = await this.crypto.prepareRotatePassword({
      userId: account.userId,
      vaultKeyB64,
      oldAuthVerifier: oldMat.auth_verifier,
      newMasterPassword: params.newMasterPassword,
      newKdf: params.newKdf,
    });

    await this.api.rotatePassword(payload);

    this.account = {
      ...account,
      kdf: payload.new_kdf,
      kdfSalt: payload.new_kdf_salt,
      masterWrappedVaultKey: payload.new_master_wrapped_vault_key,
    };
    await this.storage.setAccount(this.account);
    this.emit();
  }

  /**
   * 使用恢复码重置主密码（可选同步轮换恢复码，服务端撤销所有旧设备）
   */
  async recoverWithRecoveryKey(
    input: RecoverAccountInput,
  ): Promise<{ newRecoveryKeyFormatted?: string }> {
    const targetUrl = validateServerUrl(input.serverUrl, {
      allowInsecureHttp: this.api.isInsecureHttpAllowed(),
    });
    if (!this.account || targetUrl === this.account.serverUrl) {
      await this.setServerUrl(targetUrl);
    } else {
      throw new Error('请先退出当前账户后再恢复其他服务器上的账户');
    }

    const email = canonicalizeEmail(input.email);
    const recKeys = await this.crypto.deriveRecoveryKeys({
      recoveryKey: input.recoveryKey,
    });

    const challenge = await this.api.recoverChallenge({
      email,
      recovery_auth_verifier: recKeys.recovery_auth_verifier,
    });

    const complete = await this.crypto.prepareRecoveryComplete({
      userId: challenge.user_id,
      recoveryKey: input.recoveryKey,
      recoveryWrappedVaultKey: challenge.recovery_wrapped_vault_key,
      newMasterPassword: input.newMasterPassword,
      newKdf: input.newKdf,
      rotateRecoveryKey: input.rotateRecoveryKey,
    });

    await this.api.recoverComplete({
      email,
      ...complete.payload,
    });

    // 若当前本地恰好登录的是同一个账户，清理旧设备凭据以免后续操作使用已失效令牌
    if (this.account && this.account.userId === challenge.user_id) {
      await this.forceSignOut('主密码已通过恢复码重置，请使用新主密码重新登录。');
    }

    return {
      ...(complete.new_recovery_key_formatted
        ? { newRecoveryKeyFormatted: complete.new_recovery_key_formatted }
        : {}),
    };
  }

  /**
   * 已解锁状态下重新生成并轮换恢复码（旧恢复码立即作废，无需更改主密码）
   */
  async rotateRecoveryKey(params: {
    masterPassword: string;
  }): Promise<{ recoveryKeyFormatted: string }> {
    const account = this.requireUnlockedAccount();
    const vaultKeyB64 = this.requireVaultKeyB64();
    if (typeof this.crypto.prepareRotateRecovery !== 'function') {
      throw new Error('当前密码学提供器不支持恢复码轮换');
    }

    const mat = await this.crypto.deriveLoginKeys({
      masterPassword: params.masterPassword,
      kdfSalt: account.kdfSalt,
      kdf: account.kdf,
    });

    const prepared = await this.crypto.prepareRotateRecovery({
      userId: account.userId,
      vaultKeyB64,
      authVerifier: mat.auth_verifier,
    });

    await this.api.rotateRecovery(prepared.payload);
    return { recoveryKeyFormatted: prepared.recovery_key_formatted };
  }

  // ==================== 密码库条目 & 文件夹 CRUD ====================

  async createItem(input: CreateItemInput): Promise<VaultItem> {
    const account = this.requireUnlockedAccount();
    const vaultKeyB64 = this.requireVaultKeyB64();
    const nowIso = new Date().toISOString();

    const item: VaultItem = {
      id: generateUuid(),
      name: input.name.trim() || '未命名条目',
      folder_id: input.folder_id ?? null,
      tags: input.tags ?? [],
      favorite: Boolean(input.favorite),
      custom_fields: input.custom_fields ?? [],
      notes: input.notes ?? null,
      data: input.data,
      created_at: nowIso,
      updated_at: nowIso,
      deleted_at: null,
    };

    await this.encryptAndQueueItem(account, vaultKeyB64, item, false);
    this.items = [...this.items, item];
    this.emit();
    this.triggerBackgroundSync();
    return item;
  }

  async updateItem(id: string, patch: UpdateItemPatch): Promise<VaultItem> {
    const account = this.requireUnlockedAccount();
    const vaultKeyB64 = this.requireVaultKeyB64();
    const existing = this.items.find((it) => it.id === id);
    if (!existing) {
      throw new Error('目标条目不存在');
    }

    const nowIso = new Date().toISOString();
    let nextData = patch.data ?? existing.data;

    // Login 条目修改密码时自动将原密码归档至 password_history
    if (
      existing.data.type === 'login' &&
      nextData.type === 'login' &&
      existing.data.password &&
      nextData.password !== existing.data.password
    ) {
      const prevPw = existing.data.password;
      const baseHistory = nextData.password_history ?? existing.data.password_history ?? [];
      const alreadyRecorded = baseHistory[baseHistory.length - 1]?.password === prevPw;
      if (!alreadyRecorded) {
        nextData = {
          ...nextData,
          password_history: [
            ...baseHistory,
            { password: prevPw, changed_at: nowIso },
          ],
        };
      }
    }

    const updated: VaultItem = {
      ...existing,
      ...patch,
      name: patch.name !== undefined ? patch.name.trim() || '未命名条目' : existing.name,
      data: nextData,
      updated_at: nowIso,
    };

    await this.encryptAndQueueItem(account, vaultKeyB64, updated, Boolean(updated.deleted_at));
    this.items = this.items.map((it) => (it.id === id ? updated : it));
    this.emit();
    this.triggerBackgroundSync();
    return updated;
  }

  async toggleFavorite(id: string): Promise<VaultItem> {
    const existing = this.items.find((it) => it.id === id);
    if (!existing) {
      throw new Error('目标条目不存在');
    }
    return this.updateItem(id, { favorite: !existing.favorite });
  }

  /** 软删除至回收站 */
  async softDeleteItem(id: string): Promise<void> {
    const account = this.requireUnlockedAccount();
    const vaultKeyB64 = this.requireVaultKeyB64();
    const existing = this.items.find((it) => it.id === id);
    if (!existing) return;

    const nowIso = new Date().toISOString();
    const updated: VaultItem = {
      ...existing,
      deleted_at: nowIso,
      updated_at: nowIso,
    };
    await this.encryptAndQueueItem(account, vaultKeyB64, updated, true);
    this.items = this.items.map((it) => (it.id === id ? updated : it));
    this.emit();
    this.triggerBackgroundSync();
  }

  /** 从回收站恢复 */
  async restoreItem(id: string): Promise<void> {
    const account = this.requireUnlockedAccount();
    const vaultKeyB64 = this.requireVaultKeyB64();
    const existing = this.items.find((it) => it.id === id);
    if (!existing || isPurgedItem(existing)) return;

    const nowIso = new Date().toISOString();
    const updated: VaultItem = {
      ...existing,
      deleted_at: null,
      updated_at: nowIso,
    };
    await this.encryptAndQueueItem(account, vaultKeyB64, updated, false);
    this.items = this.items.map((it) => (it.id === id ? updated : it));
    this.emit();
    this.triggerBackgroundSync();
  }

  /** 彻底删除（以合法空壳墓碑覆写密文内容并保持 deleted=true，兼顾安全擦除与 zv-cli 兼容性） */
  async purgeItem(id: string): Promise<void> {
    const account = this.requireUnlockedAccount();
    const vaultKeyB64 = this.requireVaultKeyB64();
    const existing = this.items.find((it) => it.id === id);
    if (!existing) return;

    const nowIso = new Date().toISOString();
    const tombstoned: VaultItem = {
      id: existing.id,
      name: '',
      folder_id: null,
      tags: [PURGED_ITEM_TAG],
      favorite: false,
      custom_fields: [],
      notes: null,
      data: { type: 'secure_note', content: '' },
      created_at: existing.created_at,
      updated_at: nowIso,
      deleted_at: existing.deleted_at ?? nowIso,
    };

    await this.encryptAndQueueItem(account, vaultKeyB64, tombstoned, true);
    this.items = this.items.filter((it) => it.id !== id);
    this.emit();
    this.triggerBackgroundSync();
  }

  /** 清空回收站中全部非墓碑软删除条目 */
  async emptyTrash(): Promise<number> {
    const trashItems = this.items.filter((it) => it.deleted_at && !isPurgedItem(it));
    for (const item of trashItems) {
      await this.purgeItem(item.id);
    }
    return trashItems.length;
  }

  async createFolder(name: string): Promise<Folder> {
    const account = this.requireUnlockedAccount();
    const vaultKeyB64 = this.requireVaultKeyB64();
    const clean = name.trim();
    if (!clean) {
      throw new Error('文件夹名称不能为空');
    }

    const nowIso = new Date().toISOString();
    const folder: Folder = {
      id: generateUuid(),
      name: clean,
      created_at: nowIso,
      updated_at: nowIso,
      deleted_at: null,
    };
    await this.encryptAndQueueFolder(account, vaultKeyB64, folder, false);
    this.folders = [...this.folders, folder];
    this.emit();
    this.triggerBackgroundSync();
    return folder;
  }

  async renameFolder(id: string, name: string): Promise<Folder> {
    const account = this.requireUnlockedAccount();
    const vaultKeyB64 = this.requireVaultKeyB64();
    const existing = this.folders.find((f) => f.id === id && !f.deleted_at);
    if (!existing) {
      throw new Error('文件夹不存在');
    }
    const clean = name.trim();
    if (!clean) {
      throw new Error('文件夹名称不能为空');
    }

    const updated: Folder = {
      ...existing,
      name: clean,
      updated_at: new Date().toISOString(),
    };
    await this.encryptAndQueueFolder(account, vaultKeyB64, updated, false);
    this.folders = this.folders.map((f) => (f.id === id ? updated : f));
    this.emit();
    this.triggerBackgroundSync();
    return updated;
  }

  async deleteFolder(id: string): Promise<void> {
    const account = this.requireUnlockedAccount();
    const vaultKeyB64 = this.requireVaultKeyB64();
    const existing = this.folders.find((f) => f.id === id && !f.deleted_at);
    if (!existing) return;

    const nowIso = new Date().toISOString();
    // 解除该文件夹下所有条目的 folder_id 关联
    const affectedItems = this.items.filter((it) => it.folder_id === id);
    const updatedItems: VaultItem[] = [];
    for (const item of affectedItems) {
      const next: VaultItem = { ...item, folder_id: null, updated_at: nowIso };
      await this.encryptAndQueueItem(
        account,
        vaultKeyB64,
        next,
        Boolean(next.deleted_at),
      );
      updatedItems.push(next);
    }

    const deletedFolder: Folder = {
      ...existing,
      deleted_at: nowIso,
      updated_at: nowIso,
    };
    await this.encryptAndQueueFolder(account, vaultKeyB64, deletedFolder, true);

    const updatedMap = new Map(updatedItems.map((it) => [it.id, it]));
    this.items = this.items.map((it) => updatedMap.get(it.id) ?? it);
    this.folders = this.folders.filter((f) => f.id !== id);
    this.emit();
    this.triggerBackgroundSync();
  }

  // ==================== 同步与冲突处理 ====================

  async syncNow(): Promise<SyncRunResult> {
    const res = await this.syncEngine.syncNow();
    if (this.status === 'unlocked') {
      await this.reloadDecryptedCache();
    }
    return res;
  }

  async resolveConflict(
    conflictId: string,
    strategy: ConflictResolutionStrategy,
  ): Promise<void> {
    await this.syncEngine.resolveConflict(conflictId, strategy);
    if (this.status === 'unlocked') {
      await this.reloadDecryptedCache();
    }
  }

  // ==================== 本地能力（生成器 / TOTP / 审计 / URI / 导入导出） ====================

  generatePassword(options?: Partial<PasswordOptions>): Promise<string> {
    return this.crypto.generatePassword(options);
  }

  generatePassphrase(
    options?: Partial<PassphraseOptions>,
  ): Promise<PassphraseResult> {
    return this.crypto.generatePassphrase(options);
  }

  generateTotp(input: string, unixSecs?: number): Promise<TotpCode> {
    return this.crypto.totpGenerate({ input, unixSecs });
  }

  parseTotpUri(uri: string): Promise<TotpConfig> {
    return this.crypto.totpParseUri(uri);
  }

  buildTotpUri(config: TotpConfig): Promise<string> {
    return this.crypto.totpBuildUri(config);
  }

  async runSecurityAudit(now = new Date()): Promise<AuditReport> {
    const activeItems = this.items.filter((it) => !it.deleted_at);
    return this.crypto.auditVault({
      items: activeItems,
      currentYear: now.getFullYear(),
      currentMonth: now.getMonth() + 1,
    });
  }

  findMatchingLogins(targetUrl: string): Promise<VaultItem[]> {
    const activeItems = this.items.filter((it) => !it.deleted_at);
    return this.crypto.findMatchingItems({ items: activeItems, targetUrl });
  }

  private buildExportData(): VaultExportData {
    return {
      exported_at: new Date().toISOString(),
      folders: this.folders.filter((f) => !f.deleted_at),
      items: this.items.filter((it) => !it.deleted_at),
    };
  }

  exportZvbak(backupPassword: string, kdf?: KdfParams): Promise<string> {
    return this.crypto.exportZvbak({
      data: this.buildExportData(),
      backupPassword,
      kdf,
    });
  }

  exportBitwardenJson(): Promise<string> {
    return this.crypto.exportBitwardenJson(this.buildExportData());
  }

  previewImportZvbak(
    zvbakJson: string,
    backupPassword: string,
  ): Promise<VaultExportData> {
    return this.crypto.importZvbak({ zvbakJson, backupPassword });
  }

  previewImportBitwardenJson(jsonStr: string): Promise<VaultExportData> {
    return this.crypto.importBitwardenJson(jsonStr);
  }

  previewImportCsv(csvStr: string): Promise<VaultExportData> {
    return this.crypto.importCsv(csvStr);
  }

  /**
   * 将预览解析出的导入数据赋予新 UUID 并加密写入当前密码库
   */
  async commitImportedData(data: VaultExportData): Promise<ImportSummary> {
    const account = this.requireUnlockedAccount();
    const vaultKeyB64 = this.requireVaultKeyB64();
    const nowIso = new Date().toISOString();

    const folderIdMap = new Map<string, string>();
    const newFolders: Folder[] = [];

    for (const srcFolder of data.folders) {
      if (srcFolder.deleted_at) continue;
      // 若同名文件夹已存在则直接复用，否则新建
      const existing = this.folders.find(
        (f) => !f.deleted_at && f.name.toLowerCase() === srcFolder.name.trim().toLowerCase(),
      );
      if (existing) {
        folderIdMap.set(srcFolder.id, existing.id);
      } else {
        const newId = generateUuid();
        folderIdMap.set(srcFolder.id, newId);
        const folder: Folder = {
          id: newId,
          name: srcFolder.name.trim() || '导入文件夹',
          created_at: nowIso,
          updated_at: nowIso,
          deleted_at: null,
        };
        await this.encryptAndQueueFolder(account, vaultKeyB64, folder, false);
        newFolders.push(folder);
      }
    }

    const newItems: VaultItem[] = [];
    for (const srcItem of data.items) {
      if (srcItem.deleted_at || isPurgedItem(srcItem)) continue;
      const mappedFolderId = srcItem.folder_id
        ? (folderIdMap.get(srcItem.folder_id) ?? null)
        : null;
      const item: VaultItem = {
        ...srcItem,
        id: generateUuid(),
        folder_id: mappedFolderId,
        created_at: srcItem.created_at || nowIso,
        updated_at: nowIso,
        deleted_at: null,
      };
      await this.encryptAndQueueItem(account, vaultKeyB64, item, false);
      newItems.push(item);
    }

    if (newFolders.length > 0) {
      this.folders = [...this.folders, ...newFolders];
    }
    if (newItems.length > 0) {
      this.items = [...this.items, ...newItems];
    }

    this.emit();
    this.triggerBackgroundSync();

    return {
      foldersImported: newFolders.length,
      itemsImported: newItems.length,
    };
  }

  // ==================== 设备管理与偏好设置 ====================

  listDevices(): Promise<DeviceSummary[]> {
    return this.api.listDevices().then((r) => r.devices);
  }

  async revokeDevice(deviceId: string): Promise<void> {
    const isCurrent = Boolean(this.account && deviceId === this.account.deviceId);
    if (isCurrent) {
      this.syncEngine.stopRealtime();
    }
    try {
      await this.api.revokeDevice(deviceId);
    } catch (err) {
      if (isCurrent && this.status === 'unlocked') {
        this.syncEngine.startRealtime();
      }
      throw err;
    }
    if (isCurrent) {
      await this.forceSignOut('已注销当前设备会话。');
    }
  }

  async updatePreferences(patch: Partial<ClientPreferences>): Promise<void> {
    this.preferences = {
      ...this.preferences,
      ...patch,
    };
    if (this.status === 'unlocked') {
      this.resetIdleTimer();
    }
    this.emit();
    await this.storage.setPreferences(this.preferences);
  }

  /** 上报用户活动以顺延空闲自动锁定计时器 */
  recordUserActivity(): void {
    if (this.status === 'unlocked') {
      this.resetIdleTimer();
    }
  }

  async copySecret(text: string, label?: string): Promise<void> {
    await this.clipboard.copy(text, {
      label,
      autoClearSeconds: this.preferences.clipboardClearSeconds,
    });
  }

  // ==================== 内部加解密与维护辅助 ====================

  private requireUnlockedAccount(): AccountMeta {
    if (this.status !== 'unlocked' || !this.account) {
      throw new Error('密码库尚未解锁');
    }
    return this.account;
  }

  private requireVaultKeyB64(): string {
    const key = this.getVaultKeyB64();
    if (!key) {
      throw new Error('VaultKey 未驻留内存，请重新解锁');
    }
    return key;
  }

  private async encryptAndQueueItem(
    account: AccountMeta,
    vaultKeyB64: string,
    item: VaultItem,
    deleted: boolean,
  ): Promise<void> {
    const envelope = await this.crypto.encryptRecord({
      vault_key_b64: vaultKeyB64,
      user_id: account.userId,
      record_id: item.id,
      record_scope: 'item',
      data: item,
    });
    await this.syncEngine.enqueueLocalMutation({
      id: item.id,
      recordScope: 'item',
      deleted,
      updatedAt: item.updated_at,
      envelope,
    });
  }

  private async encryptAndQueueFolder(
    account: AccountMeta,
    vaultKeyB64: string,
    folder: Folder,
    deleted: boolean,
  ): Promise<void> {
    const envelope = await this.crypto.encryptRecord({
      vault_key_b64: vaultKeyB64,
      user_id: account.userId,
      record_id: folder.id,
      record_scope: 'folder',
      data: folder,
    });
    await this.syncEngine.enqueueLocalMutation({
      id: folder.id,
      recordScope: 'folder',
      deleted,
      updatedAt: folder.updated_at,
      envelope,
    });
  }

  private async reloadDecryptedCache(emit = true): Promise<void> {
    const generation = this.unlockGeneration;
    const account = this.account;
    const vaultKeyB64 = this.getVaultKeyB64();
    if (!account || !vaultKeyB64) {
      return;
    }

    const [storedRecords, storedConflicts] = await Promise.all([
      this.storage.listRecords(),
      this.storage.listConflicts(),
    ]);

    const nextItems: VaultItem[] = [];
    const nextFolders: Folder[] = [];

    for (const row of storedRecords) {
      try {
        if (row.record_scope === 'item') {
          const item = await this.crypto.decryptRecord<VaultItem>({
            vault_key_b64: vaultKeyB64,
            user_id: account.userId,
            record_id: row.id,
            record_scope: 'item',
            envelope: row.envelope,
          });
          if (item.id !== row.id) {
            continue;
          }
          if (!isPurgedItem(item)) {
            nextItems.push(item);
          }
        } else {
          const folder = await this.crypto.decryptRecord<Folder>({
            vault_key_b64: vaultKeyB64,
            user_id: account.userId,
            record_id: row.id,
            record_scope: 'folder',
            envelope: row.envelope,
          });
          if (folder.id !== row.id) {
            continue;
          }
          if (!folder.deleted_at) {
            nextFolders.push(folder);
          }
        }
      } catch {
        // 忽略无法解密的异常记录（避免单条损坏阻断整个工作台）
      }
    }

    const nextConflicts: DecryptedConflict[] = [];
    for (const c of storedConflicts) {
      const decrypted = await this.decryptConflict(account.userId, vaultKeyB64, c);
      if (decrypted) {
        nextConflicts.push(decrypted);
      }
    }

    if (generation !== this.unlockGeneration || this.getVaultKeyB64() !== vaultKeyB64) return;
    this.items = nextItems;
    this.folders = nextFolders;
    this.conflicts = nextConflicts;
    if (emit) this.emit();
  }

  private async decryptConflict(
    userId: string,
    vaultKeyB64: string,
    c: StoredConflict,
  ): Promise<DecryptedConflict | null> {
    try {
      if (c.recordScope === 'item') {
        const [localItem, serverItem] = await Promise.all([
          this.crypto.decryptRecord<VaultItem>({
            vault_key_b64: vaultKeyB64,
            user_id: userId,
            record_id: c.id,
            record_scope: 'item',
            envelope: c.localEnvelope,
          }),
          this.crypto.decryptRecord<VaultItem>({
            vault_key_b64: vaultKeyB64,
            user_id: userId,
            record_id: c.id,
            record_scope: 'item',
            envelope: c.serverRecord.envelope,
          }),
        ]);
        return {
          id: c.id,
          recordScope: 'item',
          expectedRevision: c.expectedRevision,
          detectedAt: c.detectedAt,
          localDeleted: c.localDeleted,
          localItem,
          serverDeleted: c.serverRecord.deleted,
          serverRevision: c.serverRecord.revision,
          serverUpdatedAt: c.serverRecord.updated_at,
          serverItem,
        };
      }
      const [localFolder, serverFolder] = await Promise.all([
        this.crypto.decryptRecord<Folder>({
          vault_key_b64: vaultKeyB64,
          user_id: userId,
          record_id: c.id,
          record_scope: 'folder',
          envelope: c.localEnvelope,
        }),
        this.crypto.decryptRecord<Folder>({
          vault_key_b64: vaultKeyB64,
          user_id: userId,
          record_id: c.id,
          record_scope: 'folder',
          envelope: c.serverRecord.envelope,
        }),
      ]);
      return {
        id: c.id,
        recordScope: 'folder',
        expectedRevision: c.expectedRevision,
        detectedAt: c.detectedAt,
        localDeleted: c.localDeleted,
        localFolder,
        serverDeleted: c.serverRecord.deleted,
        serverRevision: c.serverRecord.revision,
        serverUpdatedAt: c.serverRecord.updated_at,
        serverFolder,
      };
    } catch {
      return null;
    }
  }

  private triggerBackgroundSync(): void {
    if (!this.syncEngine.getStatus().isOnline) {
      return;
    }
    void this.syncEngine.syncNow().catch((err) => {
      if (err instanceof ZvApiError && err.status === 401) {
        // 已由 ApiClient onSessionRevoked 统一处理
        return;
      }
      void formatErrorMessage(err);
    });
  }

  private clearIdleTimer(): void {
    if (this.idleTimer !== null) {
      clearTimeout(this.idleTimer);
      this.idleTimer = null;
    }
  }

  private resetIdleTimer(): void {
    this.clearIdleTimer();
    const mins = this.preferences.autoLockMinutes;
    if (mins <= 0 || this.status !== 'unlocked') {
      return;
    }
    this.idleTimer = setTimeout(() => {
      void this.lock();
    }, mins * 60_000);
    if (typeof (this.idleTimer as unknown as { unref?: () => void }).unref === 'function') {
      (this.idleTimer as unknown as { unref: () => void }).unref();
    }
  }
}
