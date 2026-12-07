import {
  ApiClient,
  base64UrlToBytes,
  bytesToBase64Url,
  canonicalizeEmail,
  type ClientPreferences,
  type CreateItemInput,
  type CryptoProvider,
  DEFAULT_CLIENT_PREFERENCES,
  type FetchLike,
  generateUuid,
  type HealthResponse,
  isPurgedItem,
  type PassphraseOptions,
  type PassphraseResult,
  type PasswordOptions,
  SyncEngine,
  type SyncRunResult,
  type SyncStatus,
  type TotpCode,
  type UpdateItemPatch,
  validateServerUrl,
  type VaultItem,
  type VaultSessionStatus,
  zeroizeBytes,
} from '@zerovault/client';
import {
  ALARM_AUTO_LOCK,
  ALARM_CLIPBOARD_CLEAR,
  ALARM_PERIODIC_SYNC,
  DEFAULT_EXTENSION_PREFERENCES,
  DEFAULT_SERVER_URL,
  type ExtensionPreferences,
  PERIODIC_SYNC_INTERVAL_MINUTES,
} from '../shared/constants.js';
import type {
  ActiveTabContext,
  ClipboardStatusSnapshot,
  ContentPageContext,
  ExtensionStateSnapshot,
  FillCredentialPayload,
  FormSubmissionDecision,
} from '../types/messages.js';
import { toPublicAccountSummary } from '../types/messages.js';
import {
  BackgroundClipboardManager,
  type ClipboardClearOutcome,
  type ClipboardDriver,
} from './clipboard.js';
import {
  classifyTargetUrl,
  extractServerOrigin,
  findSafeMatchingLogins,
  isDomainExcluded,
  isInsecureRemoteHttpUrl,
  normalizeExcludedDomain,
} from './security.js';
import { ChromeStorageProvider, SessionVaultKeyStore } from './storage.js';

export interface AlarmsAdapter {
  create(name: string, info: chrome.alarms.AlarmCreateInfo): Promise<void> | void;
  clear(name: string): Promise<boolean> | boolean;
}

const defaultAlarmsAdapter: AlarmsAdapter = {
  create(name, info) {
    return chrome.alarms?.create(name, info);
  },
  clear(name) {
    return chrome.alarms?.clear(name) ?? false;
  },
};

export interface ExtensionVaultEngineOptions {
  crypto: CryptoProvider;
  storage?: ChromeStorageProvider;
  sessionStore?: SessionVaultKeyStore;
  alarms?: AlarmsAdapter;
  clipboard?: BackgroundClipboardManager;
  clipboardDriver?: ClipboardDriver;
  fetchFn?: FetchLike;
  allowInsecureHttp?: boolean;
  defaultServerUrl?: string;
  onStateChanged?: () => Promise<void> | void;
}

/**
 * MV3 Service Worker 托管的 ZeroVault 密码库核心引擎
 *
 * - 复用 @zerovault/client 的 CryptoProvider (zv-wasm)、ApiClient 与 SyncEngine；
 * - VaultKey 仅保存在内存 Uint8Array 与受限 TRUSTED_CONTEXTS 的 chrome.storage.session；
 * - 使用 chrome.alarms 驱动空闲自动锁定与周期增量同步（不硬编码 WS ?token=）。
 */
export class ExtensionVaultEngine {
  readonly crypto: CryptoProvider;
  readonly storage: ChromeStorageProvider;
  readonly sessionStore: SessionVaultKeyStore;
  readonly clipboard: BackgroundClipboardManager;
  api!: ApiClient;
  syncEngine!: SyncEngine;

  private readonly alarms: AlarmsAdapter;
  private readonly defaultServerUrl: string;
  private readonly fetchFn?: FetchLike;
  private readonly allowInsecureHttpDefault: boolean;
  private readonly onStateChanged?: () => Promise<void> | void;

  private initPromise: Promise<void> | null = null;
  private ready = false;

  private status: VaultSessionStatus = 'unauthenticated';
  private serverUrl = '';
  private account: Awaited<ReturnType<ChromeStorageProvider['getAccount']>> = null;
  private preferences: ClientPreferences = { ...DEFAULT_CLIENT_PREFERENCES };
  private extPreferences: ExtensionPreferences = {
    ...DEFAULT_EXTENSION_PREFERENCES,
    excludedDomains: [],
  };
  private vaultKeyBytes: Uint8Array | null = null;
  private unlockedAt = 0;
  private lastActivityAt = 0;

  private items: VaultItem[] = [];
  private sessionNotice: string | null = null;

  constructor(options: ExtensionVaultEngineOptions) {
    this.crypto = options.crypto;
    this.storage = options.storage ?? new ChromeStorageProvider();
    this.sessionStore = options.sessionStore ?? new SessionVaultKeyStore();
    this.alarms = options.alarms ?? defaultAlarmsAdapter;
    this.clipboard =
      options.clipboard ??
      new BackgroundClipboardManager({
        sessionStore: this.sessionStore,
        alarms: this.alarms,
        driver: options.clipboardDriver,
      });
    this.defaultServerUrl = options.defaultServerUrl ?? DEFAULT_SERVER_URL;
    this.fetchFn = options.fetchFn;
    this.allowInsecureHttpDefault = Boolean(options.allowInsecureHttp);
    this.onStateChanged = options.onStateChanged;

    this.rebuildApiAndSync(this.defaultServerUrl, this.allowInsecureHttpDefault);
  }

  private rebuildApiAndSync(serverUrl: string, allowInsecureHttp: boolean): void {
    this.api = new ApiClient({
      serverUrl,
      fetchFn: this.fetchFn,
      allowInsecureHttp,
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
          accessExpiresAt: new Date(Date.now() + session.expires_in * 1000).toISOString(),
          refreshToken: session.refresh_token,
          refreshExpiresAt: session.refresh_expires_at || this.account.refreshExpiresAt,
        };
        await this.storage.setAccount(this.account);
      },
      onSessionRevoked: async (err) => {
        await this.forceSignOut(
          err.code === 'REFRESH_TOKEN_REUSED'
            ? '检测到刷新令牌重放异常，当前扩展会话已被安全撤销，请重新登录。'
            : '当前设备会话已失效或已被其他设备撤销，请重新登录。',
        );
      },
    });

    this.syncEngine = new SyncEngine({
      api: this.api,
      storage: this.storage,
      crypto: this.crypto,
      getVaultKeyB64: () => this.getVaultKeyB64(),
      onVaultRecordsUpdated: async () => {
        if (this.status === 'unlocked') {
          await this.reloadDecryptedCache();
        }
      },
    });
  }

  /** 测试探针：检查当前内存 VaultKey 缓冲 */
  inspectVaultKeyBufferForTesting(): Uint8Array | null {
    return this.vaultKeyBytes;
  }

  getStatus(): VaultSessionStatus {
    return this.status;
  }

  getSyncStatus(): SyncStatus {
    return this.syncEngine.getStatus();
  }

  private getVaultKeyB64(): string | null {
    if (!this.vaultKeyBytes) return null;
    return bytesToBase64Url(this.vaultKeyBytes);
  }

  private setVaultKeyB64(vaultKeyB64: string): void {
    this.clearVaultKeyMemory();
    this.vaultKeyBytes = base64UrlToBytes(vaultKeyB64);
  }

  private clearVaultKeyMemory(): void {
    if (this.vaultKeyBytes) {
      zeroizeBytes(this.vaultKeyBytes);
      this.vaultKeyBytes = null;
    }
  }

  /**
   * 懒加载/唤醒初始化：兼容 MV3 Service Worker 休眠后重新拉起的状态恢复与过期检查
   */
  async ensureReady(): Promise<void> {
    if (this.ready) {
      return;
    }
    if (!this.initPromise) {
      this.initPromise = this.doInitialize().catch((err) => {
        this.initPromise = null;
        throw err;
      });
    }
    await this.initPromise;
  }

  private async doInitialize(): Promise<void> {
    await Promise.all([this.sessionStore.init(), this.crypto.init?.()]);
    const [storedUrl, storedAccount, prefs, extPrefs, sessionState] =
      await Promise.all([
        this.storage.getServerUrl(),
        this.storage.getAccount(),
        this.storage.getPreferences(),
        this.storage.getExtensionPreferences(),
        this.sessionStore.load(),
      ]);

    this.preferences = prefs;
    this.extPreferences = extPrefs;
    const candidateServerUrl = storedAccount?.serverUrl || storedUrl || this.defaultServerUrl;
    const candidateOrigin = extractServerOrigin(candidateServerUrl);
    const allowInsecureForCandidate =
      this.allowInsecureHttpDefault ||
      (Boolean(extPrefs.confirmedInsecureServerOrigin) &&
        candidateOrigin === extPrefs.confirmedInsecureServerOrigin);

    try {
      const validated = validateServerUrl(candidateServerUrl, {
        allowInsecureHttp: allowInsecureForCandidate,
      });
      this.serverUrl = validated;
      if (allowInsecureForCandidate !== this.api.isInsecureHttpAllowed()) {
        this.rebuildApiAndSync(validated, allowInsecureForCandidate);
      } else {
        this.api.setServerUrl(validated);
      }
    } catch {
      // 若历史存储了未获确认的非回环 HTTP 地址，冷启动安全回落到默认地址
      this.serverUrl = this.defaultServerUrl;
      this.api.setServerUrl(this.defaultServerUrl);
    }

    this.account = storedAccount;

    await this.clipboard.initialize();
    await this.syncEngine.refreshCountsFromStorage();

    if (!storedAccount) {
      this.status = 'unauthenticated';
      await this.sessionStore.clear();
      this.ready = true;
      return;
    }

    if (sessionState && sessionState.userId === storedAccount.userId) {
      // 若浏览器休眠期间已经跨过预计锁定时间，唤醒后立即执行锁定并擦除密钥
      if (sessionState.lockAt !== null && Date.now() >= sessionState.lockAt) {
        this.ready = true;
        await this.lock();
        return;
      }

      this.setVaultKeyB64(sessionState.vaultKeyB64);
      this.unlockedAt = sessionState.unlockedAt;
      this.lastActivityAt = sessionState.lastActivityAt;
      this.status = 'unlocked';
      await this.reloadDecryptedCache();
      await this.scheduleUnlockedAlarms(sessionState.lockAt);
    } else {
      if (sessionState) {
        // 清理账户不匹配的历史残留会话密钥（FIN-06）
        await this.sessionStore.clear();
      }
      this.status = 'locked';
    }

    this.ready = true;
  }

  private async notifyChanged(): Promise<void> {
    await this.onStateChanged?.();
  }

  private computeLockAt(nowMs: number): number | null {
    const mins = this.preferences.autoLockMinutes;
    if (mins <= 0) return null;
    return nowMs + mins * 60_000;
  }

  private async persistSessionAndScheduleAlarms(): Promise<void> {
    const account = this.account;
    const vaultKeyB64 = this.getVaultKeyB64();
    if (!account || !vaultKeyB64) return;

    const now = Date.now();
    if (!this.unlockedAt) {
      this.unlockedAt = now;
    }
    this.lastActivityAt = now;
    const lockAt = this.computeLockAt(now);

    await this.sessionStore.save({
      userId: account.userId,
      vaultKeyB64,
      unlockedAt: this.unlockedAt,
      lastActivityAt: this.lastActivityAt,
      lockAt,
    });
    await this.scheduleUnlockedAlarms(lockAt);
  }

  private async scheduleUnlockedAlarms(lockAt: number | null): Promise<void> {
    if (lockAt !== null) {
      await this.alarms.create(ALARM_AUTO_LOCK, { when: lockAt });
    } else {
      await this.alarms.clear(ALARM_AUTO_LOCK);
    }
    await this.alarms.create(ALARM_PERIODIC_SYNC, {
      periodInMinutes: PERIODIC_SYNC_INTERVAL_MINUTES,
    });
  }

  async touchActivity(): Promise<void> {
    await this.ensureReady();
    if (this.status !== 'unlocked') return;
    await this.persistSessionAndScheduleAlarms();
  }

  async scheduleClipboardClear(params: {
    digestHex: string;
    clearSeconds: number;
    label?: string;
  }): Promise<{ scheduled: boolean; clipboard: ClipboardStatusSnapshot | null }> {
    await this.ensureReady();
    const snapshot = await this.clipboard.scheduleByDigest(params);
    return { scheduled: Boolean(snapshot), clipboard: snapshot };
  }

  async copyTextWithAutoClear(
    text: string,
    label: string,
    clearSeconds?: number,
  ): Promise<{ written: boolean; digestHex: string; clipboard: ClipboardStatusSnapshot | null }> {
    await this.ensureReady();
    const effectiveSecs =
      clearSeconds !== undefined ? clearSeconds : this.preferences.clipboardClearSeconds;
    const res = await this.clipboard.copyText(text, {
      clearSeconds: effectiveSecs,
      label,
    });
    return { written: res.written, digestHex: res.digestHex, clipboard: res.snapshot };
  }

  async clearClipboardNow(): Promise<ClipboardClearOutcome> {
    await this.ensureReady();
    return this.clipboard.clearIfMatchesNow();
  }

  async handleOffscreenClipboardCleared(params: {
    digestHex: string;
    cleared: boolean;
    matched: boolean;
  }): Promise<void> {
    await this.ensureReady();
    await this.clipboard.handleOffscreenCleared(params);
  }

  async ackClipboardCleared(): Promise<void> {
    await this.ensureReady();
    await this.clipboard.acknowledgeCleared();
  }

  async handleAlarm(name: string): Promise<void> {
    await this.ensureReady();
    if (name === ALARM_AUTO_LOCK) {
      await this.lock();
      return;
    }
    if (name === ALARM_CLIPBOARD_CLEAR) {
      await this.clipboard.clearIfMatchesNow();
      return;
    }
    if (name === ALARM_PERIODIC_SYNC && this.status === 'unlocked') {
      await this.syncNow().catch(() => {});
    }
  }

  async setServerUrl(
    url: string,
    options?: { allowInsecureHttp?: boolean },
  ): Promise<string> {
    await this.ensureReady();
    // FIN-01：已登录状态下严禁修改服务端地址，避免携带原账户 Bearer Token 发往新地址
    if (this.account !== null) {
      throw new Error('请先退出当前账户后再修改服务端地址');
    }

    const insecure = isInsecureRemoteHttpUrl(url);
    const allowInsecure = Boolean(options?.allowInsecureHttp || this.allowInsecureHttpDefault);
    if (insecure && !allowInsecure) {
      throw new Error(
        '检测到非 HTTPS 远程服务端地址，存在明文传输与中间人篡改风险，请改用 HTTPS 或显式确认风险后再保存',
      );
    }

    const clean = validateServerUrl(url, {
      allowInsecureHttp: allowInsecure,
    });

    const nextConfirmedOrigin = insecure ? extractServerOrigin(clean) : null;
    if (this.extPreferences.confirmedInsecureServerOrigin !== nextConfirmedOrigin) {
      this.extPreferences = {
        ...this.extPreferences,
        confirmedInsecureServerOrigin: nextConfirmedOrigin,
      };
      await this.storage.setExtensionPreferences(this.extPreferences);
    }

    if (allowInsecure !== this.api.isInsecureHttpAllowed()) {
      this.rebuildApiAndSync(clean, allowInsecure);
    } else {
      this.api.setServerUrl(clean);
    }

    this.serverUrl = clean;
    await this.storage.setServerUrl(clean);
    return clean;
  }

  async checkServerHealth(
    serverUrl: string,
    options?: { allowInsecureHttp?: boolean },
  ): Promise<HealthResponse> {
    await this.ensureReady();
    const insecure = isInsecureRemoteHttpUrl(serverUrl);
    const allowInsecure = Boolean(options?.allowInsecureHttp || this.allowInsecureHttpDefault);
    if (insecure && !allowInsecure) {
      throw new Error(
        '检测到非 HTTPS 远程服务端地址，存在明文传输与中间人篡改风险，请改用 HTTPS 或显式确认风险后再测试',
      );
    }
    const clean = validateServerUrl(serverUrl, {
      allowInsecureHttp: allowInsecure,
    });
    const probe = new ApiClient({
      serverUrl: clean,
      fetchFn: this.fetchFn,
      allowInsecureHttp: allowInsecure,
    });
    return probe.health();
  }

  async register(params: {
    serverUrl: string;
    email: string;
    masterPassword: string;
    registrationCode?: string;
    allowInsecureHttp?: boolean;
  }): Promise<{ recoveryKeyFormatted: string }> {
    await this.ensureReady();
    await this.setServerUrl(params.serverUrl, {
      allowInsecureHttp: params.allowInsecureHttp,
    });
    const email = canonicalizeEmail(params.email);

    const prepared = await this.crypto.prepareRegister({
      email,
      masterPassword: params.masterPassword,
    });

    const authResp = await this.api.register({
      ...prepared.bundle,
      ...(params.registrationCode ? { registration_code: params.registrationCode } : {}),
      device_name: 'ZeroVault Browser Extension',
      platform: 'extension',
    });

    const account = {
      serverUrl: this.serverUrl,
      userId: authResp.user_id,
      email,
      deviceId: authResp.device_id,
      accessToken: authResp.access_token,
      accessExpiresAt: new Date(Date.now() + authResp.expires_in * 1000).toISOString(),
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
    this.unlockedAt = Date.now();
    this.items = [];
    this.sessionNotice = null;
    this.status = 'unlocked';

    await this.syncEngine.refreshCountsFromStorage();
    await this.persistSessionAndScheduleAlarms();
    await this.notifyChanged();

    return { recoveryKeyFormatted: prepared.recovery_key_formatted };
  }

  async login(params: {
    serverUrl: string;
    email: string;
    masterPassword: string;
    allowInsecureHttp?: boolean;
  }): Promise<void> {
    await this.ensureReady();
    await this.setServerUrl(params.serverUrl, {
      allowInsecureHttp: params.allowInsecureHttp,
    });
    const email = canonicalizeEmail(params.email);

    const pre = await this.api.prelogin({ email });
    const mat = await this.crypto.deriveLoginKeys({
      masterPassword: params.masterPassword,
      kdfSalt: pre.kdf_salt,
      kdf: pre.kdf,
    });

    const loginResp = await this.api.login({
      email,
      auth_verifier: mat.auth_verifier,
      device_name: 'ZeroVault Browser Extension',
      platform: 'extension',
    });

    const unwrapped = await this.crypto.unwrapVaultKey({
      userId: loginResp.user_id,
      wrapKeyB64: mat.master_wrap_key_b64,
      envelope: loginResp.master_wrapped_vault_key,
      isRecovery: false,
    });

    const account = {
      serverUrl: this.serverUrl,
      userId: loginResp.user_id,
      email,
      deviceId: loginResp.device_id,
      accessToken: loginResp.access_token,
      accessExpiresAt: new Date(Date.now() + loginResp.expires_in * 1000).toISOString(),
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
    this.unlockedAt = Date.now();
    this.sessionNotice = null;
    this.status = 'unlocked';

    await this.reloadDecryptedCache();
    await this.persistSessionAndScheduleAlarms();
    await this.syncEngine.syncNow().catch(() => {});
    if (this.status === 'unlocked') {
      await this.reloadDecryptedCache();
    }
    await this.notifyChanged();
  }

  async unlock(masterPassword: string): Promise<void> {
    await this.ensureReady();
    const account = this.account ?? (await this.storage.getAccount());
    if (!account) {
      throw new Error('当前尚未登录 ZeroVault 账户');
    }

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

    this.account = account;
    this.setVaultKeyB64(unwrapped.vault_key_b64);
    this.unlockedAt = Date.now();
    this.sessionNotice = null;
    this.status = 'unlocked';

    await this.reloadDecryptedCache();
    await this.persistSessionAndScheduleAlarms();
    await this.notifyChanged();

    void this.syncEngine
      .syncNow()
      .then(async () => {
        if (this.status === 'unlocked') {
          await this.reloadDecryptedCache();
          await this.notifyChanged();
        }
      })
      .catch(() => {});
  }

  async lock(): Promise<void> {
    await this.alarms.clear(ALARM_AUTO_LOCK);
    await this.alarms.clear(ALARM_PERIODIC_SYNC);
    this.clearVaultKeyMemory();
    this.unlockedAt = 0;
    this.lastActivityAt = 0;
    this.items = [];
    await this.sessionStore.clear();
    // FIN-02: 锁定时立即按 SHA-256 摘要校验清空匹配剪贴板（不误清用户后续复制的其他内容）
    await this.clipboard.clearIfMatchesNow();
    this.status = this.account ? 'locked' : 'unauthenticated';
    await this.notifyChanged();
  }

  async logout(): Promise<void> {
    await this.ensureReady();
    if (this.account) {
      await this.api.logout().catch(() => {});
    }
    await this.forceSignOut(null);
  }

  private async forceSignOut(notice: string | null): Promise<void> {
    await this.alarms.clear(ALARM_AUTO_LOCK);
    await this.alarms.clear(ALARM_PERIODIC_SYNC);
    this.clearVaultKeyMemory();
    this.unlockedAt = 0;
    this.lastActivityAt = 0;
    this.items = [];
    this.account = null;
    this.status = 'unauthenticated';
    this.sessionNotice = notice;
    await this.sessionStore.clear();
    // FIN-02: 退出登录时立即按 SHA-256 摘要校验清空匹配剪贴板并关闭 Offscreen
    await this.clipboard.clearIfMatchesNow();
    await this.storage.clearVaultData();
    if (this.extPreferences.confirmedInsecureServerOrigin) {
      this.extPreferences = {
        ...this.extPreferences,
        confirmedInsecureServerOrigin: null,
      };
      await this.storage.setExtensionPreferences(this.extPreferences);
    }
    await this.syncEngine.refreshCountsFromStorage();
    await this.notifyChanged();
  }

  async syncNow(): Promise<SyncRunResult> {
    await this.ensureReady();
    if (!this.account) {
      throw new Error('请先登录后再同步');
    }
    const res = await this.syncEngine.syncNow();
    this.account = await this.storage.getAccount();
    if (this.status === 'unlocked') {
      await this.reloadDecryptedCache();
    }
    await this.notifyChanged();
    return res;
  }

  async createItem(input: CreateItemInput): Promise<VaultItem> {
    await this.ensureReady();
    const { account, vaultKeyB64 } = this.requireUnlocked();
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

    await this.encryptAndQueueItem(account.userId, vaultKeyB64, item, false);
    this.items = [...this.items, item];
    await this.touchActivity();
    await this.notifyChanged();
    void this.syncEngine.syncNow().catch(() => {});
    return item;
  }

  async updateItem(id: string, patch: UpdateItemPatch): Promise<VaultItem> {
    await this.ensureReady();
    const { account, vaultKeyB64 } = this.requireUnlocked();
    const existing = this.items.find((it) => it.id === id);
    if (!existing) {
      throw new Error('目标条目不存在');
    }

    const nowIso = new Date().toISOString();
    let nextData = patch.data ?? existing.data;

    if (
      existing.data.type === 'login' &&
      nextData.type === 'login' &&
      existing.data.password &&
      nextData.password !== existing.data.password
    ) {
      const prevPw = existing.data.password;
      const history = nextData.password_history ?? existing.data.password_history ?? [];
      if (history[history.length - 1]?.password !== prevPw) {
        nextData = {
          ...nextData,
          password_history: [...history, { password: prevPw, changed_at: nowIso }],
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

    await this.encryptAndQueueItem(account.userId, vaultKeyB64, updated, Boolean(updated.deleted_at));
    this.items = this.items.map((it) => (it.id === id ? updated : it));
    await this.touchActivity();
    await this.notifyChanged();
    void this.syncEngine.syncNow().catch(() => {});
    return updated;
  }

  async softDeleteItem(id: string): Promise<void> {
    await this.ensureReady();
    const { account, vaultKeyB64 } = this.requireUnlocked();
    const existing = this.items.find((it) => it.id === id);
    if (!existing) return;

    const nowIso = new Date().toISOString();
    const updated: VaultItem = {
      ...existing,
      deleted_at: nowIso,
      updated_at: nowIso,
    };

    await this.encryptAndQueueItem(account.userId, vaultKeyB64, updated, true);
    this.items = this.items.map((it) => (it.id === id ? updated : it));
    await this.touchActivity();
    await this.notifyChanged();
    void this.syncEngine.syncNow().catch(() => {});
  }

  async updatePreferences(params: {
    preferences?: Partial<ClientPreferences>;
    extPreferences?: Partial<ExtensionPreferences>;
  }): Promise<void> {
    await this.ensureReady();
    if (params.preferences) {
      this.preferences = {
        ...this.preferences,
        ...params.preferences,
      };
      await this.storage.setPreferences(this.preferences);
      if (this.status === 'unlocked') {
        await this.persistSessionAndScheduleAlarms();
      }
    }

    if (params.extPreferences) {
      const normalizedDomains = params.extPreferences.excludedDomains
        ? Array.from(
            new Set(
              params.extPreferences.excludedDomains
                .map((d) => normalizeExcludedDomain(d))
                .filter((d): d is string => Boolean(d)),
            ),
          )
        : this.extPreferences.excludedDomains;

      this.extPreferences = {
        ...this.extPreferences,
        ...params.extPreferences,
        excludedDomains: normalizedDomains,
      };
      await this.storage.setExtensionPreferences(this.extPreferences);
    }

    await this.notifyChanged();
  }

  async addExcludedDomainFromUrl(url: string): Promise<{
    domain: string;
    excludedDomains: string[];
  }> {
    await this.ensureReady();
    const classified = classifyTargetUrl(url);
    if (!classified.ok || !classified.parsed.hostname) {
      throw new Error('当前页面地址不支持加入排除列表');
    }
    const domain = normalizeExcludedDomain(classified.parsed.hostname);
    if (!domain) {
      throw new Error('无法提取有效域名');
    }
    const nextList = Array.from(new Set([...this.extPreferences.excludedDomains, domain]));
    await this.updatePreferences({
      extPreferences: { excludedDomains: nextList },
    });
    return { domain, excludedDomains: nextList };
  }

  generatePassword(options?: Partial<PasswordOptions>): Promise<string> {
    return this.crypto.generatePassword(options);
  }

  generatePassphrase(options?: Partial<PassphraseOptions>): Promise<PassphraseResult> {
    return this.crypto.generatePassphrase(options);
  }

  generateTotp(input: string, unixSecs?: number): Promise<TotpCode> {
    return this.crypto.totpGenerate({ input, unixSecs });
  }

  async findMatchingLoginsForUrl(url: string): Promise<VaultItem[]> {
    await this.ensureReady();
    if (this.status !== 'unlocked') {
      return [];
    }
    if (isDomainExcluded(url, this.extPreferences.excludedDomains)) {
      return [];
    }
    const activeItems = this.items.filter((it) => !it.deleted_at);
    return findSafeMatchingLogins(this.crypto, activeItems, url);
  }

  async buildFillPayloadForUrl(url: string, itemId: string): Promise<FillCredentialPayload> {
    await this.ensureReady();
    if (this.status !== 'unlocked') {
      throw new Error('密码库已锁定，请先解锁');
    }
    const classified = classifyTargetUrl(url);
    if (!classified.ok) {
      throw new Error('当前页面协议不支持自动填充');
    }
    const matches = await this.findMatchingLoginsForUrl(url);
    const target = matches.find((it) => it.id === itemId);
    if (!target || target.data.type !== 'login') {
      throw new Error('凭据与当前站点不匹配或无权填充');
    }

    let totpCode: string | undefined;
    if (target.data.totp) {
      try {
        const res = await this.crypto.totpGenerate({ input: target.data.totp });
        totpCode = res.code;
      } catch {
        // 忽略无效 TOTP 配置，仍完成账号密码填充
      }
    }

    await this.touchActivity();
    return {
      id: target.id,
      username: target.data.username ?? '',
      password: target.data.password ?? '',
      expectedOrigin: classified.parsed.origin,
      ...(totpCode ? { totpCode } : {}),
    };
  }

  async getContentPageContext(url: string): Promise<ContentPageContext> {
    await this.ensureReady();
    const classified = classifyTargetUrl(url);
    if (!classified.ok) {
      return {
        status: this.status,
        excluded: false,
        enableInlineAutofill: this.extPreferences.enableInlineAutofill,
        enableSavePrompt: this.extPreferences.enableSavePrompt,
        host: '',
        fillable: false,
        matches: [],
      };
    }

    const excluded = isDomainExcluded(url, this.extPreferences.excludedDomains);
    if (this.status !== 'unlocked' || excluded) {
      return {
        status: this.status,
        excluded,
        enableInlineAutofill: this.extPreferences.enableInlineAutofill,
        enableSavePrompt: this.extPreferences.enableSavePrompt,
        host: classified.parsed.hostname,
        fillable: !excluded,
        matches: [],
      };
    }

    const matched = await this.findMatchingLoginsForUrl(url);
    // 最小返回原则：仅给 Content Script 返回 { id, name, username }
    return {
      status: this.status,
      excluded: false,
      enableInlineAutofill: this.extPreferences.enableInlineAutofill,
      enableSavePrompt: this.extPreferences.enableSavePrompt,
      host: classified.parsed.hostname,
      fillable: true,
      matches: matched.map((it) => ({
        id: it.id,
        name: it.name,
        username: it.data.type === 'login' ? (it.data.username ?? '') : '',
      })),
    };
  }

  async evaluateFormSubmission(
    url: string,
    username: string,
    password: string,
  ): Promise<FormSubmissionDecision> {
    await this.ensureReady();
    if (
      this.status !== 'unlocked' ||
      !this.extPreferences.enableSavePrompt ||
      !password
    ) {
      return { action: 'none', host: '' };
    }

    const classified = classifyTargetUrl(url);
    if (!classified.ok || !classified.parsed.hostname) {
      return { action: 'none', host: '' };
    }
    if (isDomainExcluded(url, this.extPreferences.excludedDomains)) {
      return { action: 'none', host: classified.parsed.hostname };
    }

    const host = classified.parsed.hostname;
    const matches = await this.findMatchingLoginsForUrl(url);
    const cleanUser = username.trim().toLowerCase();

    const sameUser = matches.find((it) => {
      if (it.data.type !== 'login') return false;
      const existingUser = (it.data.username ?? '').trim().toLowerCase();
      return cleanUser ? existingUser === cleanUser : existingUser === '';
    });

    if (sameUser && sameUser.data.type === 'login') {
      if (sameUser.data.password === password) {
        return { action: 'none', host };
      }
      return {
        action: 'update',
        host,
        existingItemId: sameUser.id,
        existingItemName: sameUser.name,
      };
    }

    return {
      action: 'create',
      host,
    };
  }

  async commitSavedCredentialFromPage(
    url: string,
    params: {
      mode: 'create' | 'update';
      existingItemId?: string;
      name?: string;
      username: string;
      password: string;
    },
  ): Promise<{ saved: boolean; itemId: string }> {
    await this.ensureReady();
    if (this.status !== 'unlocked') {
      throw new Error('密码库已锁定，无法保存凭据');
    }
    const classified = classifyTargetUrl(url);
    if (!classified.ok || !classified.parsed.hostname) {
      throw new Error('当前页面不支持保存登录凭据');
    }
    if (isDomainExcluded(url, this.extPreferences.excludedDomains)) {
      throw new Error('当前域名已在排除黑名单中');
    }

    if (params.mode === 'update' && params.existingItemId) {
      const existing = this.items.find((it) => it.id === params.existingItemId);
      if (!existing || existing.data.type !== 'login') {
        throw new Error('待更新的凭据不存在');
      }
      const matches = await this.findMatchingLoginsForUrl(url);
      if (!matches.some((m) => m.id === existing.id)) {
        throw new Error('待更新的凭据与当前页面站点不匹配');
      }
      const updated = await this.updateItem(existing.id, {
        data: {
          ...existing.data,
          username: params.username || existing.data.username || '',
          password: params.password,
        },
      });
      return { saved: true, itemId: updated.id };
    }

    const itemName = params.name?.trim() || classified.parsed.hostname;
    const uriToSave =
      classified.parsed.scheme === 'file:'
        ? classified.parsed.href
        : classified.parsed.origin;
    const matchMode = classified.parsed.scheme === 'file:' ? 'exact' : 'domain';

    const created = await this.createItem({
      name: itemName,
      data: {
        type: 'login',
        username: params.username.trim(),
        password: params.password,
        uris: [{ uri: uriToSave, match_mode: matchMode }],
        totp: null,
        password_history: [],
      },
    });
    return { saved: true, itemId: created.id };
  }

  async buildStateSnapshot(activeTab?: {
    tabId?: number | null;
    url?: string;
    title?: string;
  }): Promise<ExtensionStateSnapshot> {
    await this.ensureReady();

    const rawUrl = activeTab?.url ?? '';
    const classified = classifyTargetUrl(rawUrl);
    const excluded =
      classified.ok && isDomainExcluded(rawUrl, this.extPreferences.excludedDomains);

    const activeContext: ActiveTabContext = {
      tabId: activeTab?.tabId ?? null,
      url: rawUrl,
      title: activeTab?.title ?? '',
      host: classified.ok ? classified.parsed.hostname : '',
      scheme: classified.ok ? classified.parsed.scheme : '',
      fillable: classified.ok && !excluded,
      excluded: Boolean(excluded),
      blockReason: !classified.ok
        ? classified.reason
        : excluded
          ? 'EXCLUDED_DOMAIN'
          : undefined,
    };

    const activeItems =
      this.status === 'unlocked' ? this.items.filter((it) => !it.deleted_at) : [];
    const matchingItems =
      this.status === 'unlocked' && activeContext.fillable
        ? await this.findMatchingLoginsForUrl(rawUrl)
        : [];

    const clipboardSnapshot = this.clipboard.getStatusSnapshot();
    const pendingClipboardClear = this.clipboard.hasPendingRetry();

    return {
      status: this.status,
      serverUrl: this.serverUrl,
      account: toPublicAccountSummary(this.account),
      preferences: { ...this.preferences },
      extPreferences: {
        ...this.extPreferences,
        excludedDomains: [...this.extPreferences.excludedDomains],
      },
      syncStatus: this.syncEngine.getStatus(),
      activeTab: activeContext,
      matchingItems,
      items: activeItems,
      sessionNotice: this.sessionNotice,
      ...(pendingClipboardClear ? { pendingClipboardClear: true } : {}),
      ...(clipboardSnapshot ? { clipboard: clipboardSnapshot } : { clipboard: null }),
    };
  }

  private requireUnlocked(): {
    account: NonNullable<ExtensionVaultEngine['account']>;
    vaultKeyB64: string;
  } {
    if (this.status !== 'unlocked' || !this.account) {
      throw new Error('密码库尚未解锁');
    }
    const vaultKeyB64 = this.getVaultKeyB64();
    if (!vaultKeyB64) {
      throw new Error('VaultKey 未驻留会话内存，请重新解锁');
    }
    return { account: this.account, vaultKeyB64 };
  }

  private async encryptAndQueueItem(
    userId: string,
    vaultKeyB64: string,
    item: VaultItem,
    deleted: boolean,
  ): Promise<void> {
    const envelope = await this.crypto.encryptRecord({
      vault_key_b64: vaultKeyB64,
      user_id: userId,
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

  private async reloadDecryptedCache(): Promise<void> {
    const account = this.account;
    const vaultKeyB64 = this.getVaultKeyB64();
    if (!account || !vaultKeyB64) return;

    const storedRecords = await this.storage.listRecords();
    const nextItems: VaultItem[] = [];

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
        }
      } catch {
        // 跳过损坏或 AAD 不匹配的异常条目
      }
    }

    this.items = nextItems;
  }
}
