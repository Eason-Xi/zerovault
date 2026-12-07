import {
  type AccountMeta,
  type ClientPreferences,
  DEFAULT_CLIENT_PREFERENCES,
  type PendingOp,
  type StorageProvider,
  type StoredConflict,
  type StoredEncryptedRecord,
} from '@zerovault/client';
import { isValidSha256Hex } from '../shared/clipboard-crypto.js';
import {
  DEFAULT_EXTENSION_PREFERENCES,
  type ExtensionPreferences,
  SESSION_CLIPBOARD_KEY,
  SESSION_STORAGE_KEY,
  STORAGE_KEYS,
} from '../shared/constants.js';

export interface StorageAreaLike {
  get(keys?: string | string[] | Record<string, unknown> | null): Promise<Record<string, unknown>>;
  set(items: Record<string, unknown>): Promise<void>;
  remove(keys: string | string[]): Promise<void>;
  clear(): Promise<void>;
}

export interface SessionStorageAreaLike extends StorageAreaLike {
  setAccessLevel?(options: {
    accessLevel: 'TRUSTED_CONTEXTS' | 'TRUSTED_AND_UNTRUSTED_CONTEXTS';
  }): Promise<void>;
}

/** 仅保存在受限 chrome.storage.session 中的解锁态会话数据（浏览器关闭即销毁） */
export interface SessionLockState {
  userId: string;
  vaultKeyB64: string;
  unlockedAt: number;
  lastActivityAt: number;
  /** 预期自动锁定的 epoch ms；null 表示仅在浏览器关闭时锁定 */
  lockAt: number | null;
}

/** 仅保存在受限 chrome.storage.session 中的剪贴板待清理记录（绝不存明文，仅存 SHA-256 摘要） */
export interface SessionClipboardState {
  digestHex: string;
  clearAt: number;
  totalSeconds: number;
  label: string;
}

const FORBIDDEN_PERSISTENT_KEYS = new Set([
  'vaultKey',
  'vaultKeyB64',
  'vault_key',
  'vault_key_b64',
  'masterPassword',
  'master_password',
  'masterKey',
  'master_key',
  'recoveryKey',
  'recovery_key',
  'clipboardText',
  'clipboard_text',
  'clipboardPlaintext',
]);

function assertNoForbiddenSecretKeys(value: unknown, path = 'root'): void {
  if (!value || typeof value !== 'object') {
    return;
  }
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i++) {
      assertNoForbiddenSecretKeys(value[i], `${path}[${i}]`);
    }
    return;
  }
  for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
    if (FORBIDDEN_PERSISTENT_KEYS.has(k)) {
      throw new Error(`安全拒绝：严禁向持久化存储写入敏感字段 ${path}.${k}`);
    }
    assertNoForbiddenSecretKeys(v, `${path}.${k}`);
  }
}

function sanitizeAccountMeta(account: AccountMeta): AccountMeta {
  assertNoForbiddenSecretKeys(account, 'account');
  return {
    serverUrl: account.serverUrl,
    userId: account.userId,
    email: account.email,
    deviceId: account.deviceId,
    accessToken: account.accessToken,
    accessExpiresAt: account.accessExpiresAt,
    refreshToken: account.refreshToken,
    refreshExpiresAt: account.refreshExpiresAt,
    kdf: structuredClone(account.kdf),
    kdfSalt: account.kdfSalt,
    masterWrappedVaultKey: structuredClone(account.masterWrappedVaultKey),
    lastSyncedRevision: account.lastSyncedRevision,
  };
}

function clone<T>(value: T): T {
  return structuredClone(value);
}

/**
 * 基于 chrome.storage.local 的 ZeroVault 持久化存储适配器
 *
 * 安全红线：仅保存密文信封（CipherEnvelope）、同步元数据与扩展偏好；
 * 绝不写入明文主密码、明文条目或 VaultKey。
 */
export class ChromeStorageProvider implements StorageProvider {
  private readonly area: StorageAreaLike;
  private writeQueue: Promise<void> = Promise.resolve();

  constructor(area?: StorageAreaLike) {
    this.area = area ?? chrome.storage.local;
  }

  private enqueueWrite<T>(task: () => Promise<T>): Promise<T> {
    const next = this.writeQueue.then(task, task);
    this.writeQueue = next.then(
      () => undefined,
      () => undefined,
    );
    return next;
  }

  private async readMap<T>(key: string): Promise<Record<string, T>> {
    const data = await this.area.get(key);
    const raw = data[key];
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
      return {};
    }
    return raw as Record<string, T>;
  }

  private async writeValue(key: string, value: unknown): Promise<void> {
    assertNoForbiddenSecretKeys(value, key);
    await this.area.set({ [key]: value });
  }

  async getServerUrl(): Promise<string | null> {
    const data = await this.area.get(STORAGE_KEYS.SERVER_URL);
    const val = data[STORAGE_KEYS.SERVER_URL];
    return typeof val === 'string' && val.length > 0 ? val : null;
  }

  async setServerUrl(url: string): Promise<void> {
    await this.enqueueWrite(async () => {
      await this.writeValue(STORAGE_KEYS.SERVER_URL, url);
    });
  }

  async getAccount(): Promise<AccountMeta | null> {
    const data = await this.area.get(STORAGE_KEYS.ACCOUNT);
    const val = data[STORAGE_KEYS.ACCOUNT];
    if (!val || typeof val !== 'object') {
      return null;
    }
    return clone(val as AccountMeta);
  }

  async setAccount(account: AccountMeta | null): Promise<void> {
    await this.enqueueWrite(async () => {
      if (!account) {
        await this.area.remove(STORAGE_KEYS.ACCOUNT);
        return;
      }
      const clean = sanitizeAccountMeta(account);
      await this.writeValue(STORAGE_KEYS.ACCOUNT, clean);
    });
  }

  async getPreferences(): Promise<ClientPreferences> {
    const data = await this.area.get(STORAGE_KEYS.PREFERENCES);
    const val = data[STORAGE_KEYS.PREFERENCES];
    if (!val || typeof val !== 'object') {
      return { ...DEFAULT_CLIENT_PREFERENCES };
    }
    return {
      ...DEFAULT_CLIENT_PREFERENCES,
      ...(val as Partial<ClientPreferences>),
    };
  }

  async setPreferences(prefs: ClientPreferences): Promise<void> {
    await this.enqueueWrite(async () => {
      await this.writeValue(STORAGE_KEYS.PREFERENCES, clone(prefs));
    });
  }

  async getExtensionPreferences(): Promise<ExtensionPreferences> {
    const data = await this.area.get(STORAGE_KEYS.EXT_PREFERENCES);
    const val = data[STORAGE_KEYS.EXT_PREFERENCES];
    if (!val || typeof val !== 'object') {
      return {
        ...DEFAULT_EXTENSION_PREFERENCES,
        excludedDomains: [],
      };
    }
    const raw = val as Partial<ExtensionPreferences>;
    return {
      enableInlineAutofill:
        typeof raw.enableInlineAutofill === 'boolean'
          ? raw.enableInlineAutofill
          : DEFAULT_EXTENSION_PREFERENCES.enableInlineAutofill,
      enableSavePrompt:
        typeof raw.enableSavePrompt === 'boolean'
          ? raw.enableSavePrompt
          : DEFAULT_EXTENSION_PREFERENCES.enableSavePrompt,
      excludedDomains: Array.isArray(raw.excludedDomains)
        ? raw.excludedDomains.filter((d): d is string => typeof d === 'string')
        : [],
      confirmedInsecureServerOrigin:
        typeof raw.confirmedInsecureServerOrigin === 'string' &&
        raw.confirmedInsecureServerOrigin.length > 0
          ? raw.confirmedInsecureServerOrigin
          : null,
    };
  }

  async setExtensionPreferences(prefs: ExtensionPreferences): Promise<void> {
    await this.enqueueWrite(async () => {
      await this.writeValue(STORAGE_KEYS.EXT_PREFERENCES, clone(prefs));
    });
  }

  async listRecords(): Promise<StoredEncryptedRecord[]> {
    const map = await this.readMap<StoredEncryptedRecord>(STORAGE_KEYS.RECORDS);
    return Object.values(map).map((r) => clone(r));
  }

  async getRecord(id: string): Promise<StoredEncryptedRecord | null> {
    const map = await this.readMap<StoredEncryptedRecord>(STORAGE_KEYS.RECORDS);
    const found = map[id];
    return found ? clone(found) : null;
  }

  async upsertRecords(records: StoredEncryptedRecord[]): Promise<void> {
    if (records.length === 0) return;
    await this.enqueueWrite(async () => {
      const map = await this.readMap<StoredEncryptedRecord>(STORAGE_KEYS.RECORDS);
      for (const rec of records) {
        map[rec.id] = clone(rec);
      }
      await this.writeValue(STORAGE_KEYS.RECORDS, map);
    });
  }

  async deleteRecord(id: string): Promise<void> {
    await this.enqueueWrite(async () => {
      const map = await this.readMap<StoredEncryptedRecord>(STORAGE_KEYS.RECORDS);
      delete map[id];
      await this.writeValue(STORAGE_KEYS.RECORDS, map);
    });
  }

  async listPendingOps(): Promise<PendingOp[]> {
    const map = await this.readMap<PendingOp>(STORAGE_KEYS.PENDING_OPS);
    return Object.values(map)
      .map((op) => clone(op))
      .sort((a, b) => a.queuedAt.localeCompare(b.queuedAt));
  }

  async upsertPendingOp(op: PendingOp): Promise<void> {
    await this.enqueueWrite(async () => {
      const map = await this.readMap<PendingOp>(STORAGE_KEYS.PENDING_OPS);
      map[op.id] = clone(op);
      await this.writeValue(STORAGE_KEYS.PENDING_OPS, map);
    });
  }

  async removePendingOps(ids: string[]): Promise<void> {
    if (ids.length === 0) return;
    await this.enqueueWrite(async () => {
      const map = await this.readMap<PendingOp>(STORAGE_KEYS.PENDING_OPS);
      for (const id of ids) {
        delete map[id];
      }
      await this.writeValue(STORAGE_KEYS.PENDING_OPS, map);
    });
  }

  async listConflicts(): Promise<StoredConflict[]> {
    const map = await this.readMap<StoredConflict>(STORAGE_KEYS.CONFLICTS);
    return Object.values(map).map((c) => clone(c));
  }

  async upsertConflicts(conflicts: StoredConflict[]): Promise<void> {
    if (conflicts.length === 0) return;
    await this.enqueueWrite(async () => {
      const map = await this.readMap<StoredConflict>(STORAGE_KEYS.CONFLICTS);
      for (const c of conflicts) {
        map[c.id] = clone(c);
      }
      await this.writeValue(STORAGE_KEYS.CONFLICTS, map);
    });
  }

  async removeConflict(id: string): Promise<void> {
    await this.enqueueWrite(async () => {
      const map = await this.readMap<StoredConflict>(STORAGE_KEYS.CONFLICTS);
      delete map[id];
      await this.writeValue(STORAGE_KEYS.CONFLICTS, map);
    });
  }

  async clearVaultData(): Promise<void> {
    await this.enqueueWrite(async () => {
      await this.area.remove([
        STORAGE_KEYS.ACCOUNT,
        STORAGE_KEYS.RECORDS,
        STORAGE_KEYS.PENDING_OPS,
        STORAGE_KEYS.CONFLICTS,
      ]);
    });
  }
}

/**
 * 受限会话密钥存储（基于 chrome.storage.session，强制 TRUSTED_CONTEXTS）
 *
 * 用于兼容 MV3 Service Worker 30 秒闲置被挂起后的解锁态恢复，
 * 浏览器关闭自动销毁，且绝不暴露给任何 Content Script。
 */
export class SessionVaultKeyStore {
  private readonly area: SessionStorageAreaLike | null;
  private initialized = false;
  private accessTrusted = false;

  constructor(area?: SessionStorageAreaLike | null) {
    if (area !== undefined) {
      this.area = area;
    } else if (typeof chrome !== 'undefined' && chrome.storage?.session) {
      this.area = chrome.storage.session;
    } else {
      this.area = null;
    }
  }

  async init(): Promise<void> {
    if (this.initialized) {
      return;
    }
    this.initialized = true;
    if (!this.area) {
      this.accessTrusted = false;
      return;
    }
    if (typeof this.area.setAccessLevel === 'function') {
      try {
        await this.area.setAccessLevel({ accessLevel: 'TRUSTED_CONTEXTS' });
        this.accessTrusted = true;
      } catch {
        // 若拒绝设置 TRUSTED_CONTEXTS，降级为仅内存态，严禁向潜在不可信上下文暴露 VaultKey
        this.accessTrusted = false;
      }
    } else {
      const isChromiumSession =
        typeof chrome !== 'undefined' &&
        chrome.storage?.session === this.area &&
        typeof navigator !== 'undefined' &&
        !/Firefox\//i.test(navigator.userAgent);
      this.accessTrusted = !isChromiumSession;
    }
  }

  isAccessTrusted(): boolean {
    return this.accessTrusted;
  }

  async save(state: SessionLockState): Promise<void> {
    await this.init();
    if (!this.area || !this.accessTrusted) return;
    await this.area.set({ [SESSION_STORAGE_KEY]: clone(state) });
  }

  async load(): Promise<SessionLockState | null> {
    await this.init();
    if (!this.area || !this.accessTrusted) return null;
    const data = await this.area.get(SESSION_STORAGE_KEY);
    const val = data[SESSION_STORAGE_KEY];
    if (!val || typeof val !== 'object') {
      return null;
    }
    const candidate = val as Partial<SessionLockState>;
    if (
      typeof candidate.userId !== 'string' ||
      typeof candidate.vaultKeyB64 !== 'string' ||
      typeof candidate.unlockedAt !== 'number' ||
      typeof candidate.lastActivityAt !== 'number'
    ) {
      return null;
    }
    return {
      userId: candidate.userId,
      vaultKeyB64: candidate.vaultKeyB64,
      unlockedAt: candidate.unlockedAt,
      lastActivityAt: candidate.lastActivityAt,
      lockAt: typeof candidate.lockAt === 'number' ? candidate.lockAt : null,
    };
  }

  async clear(): Promise<void> {
    await this.init();
    if (!this.area) return;
    await this.area.remove(SESSION_STORAGE_KEY);
  }

  async saveClipboardState(state: SessionClipboardState): Promise<void> {
    await this.init();
    if (!this.area || !this.accessTrusted) return;
    if (!isValidSha256Hex(state.digestHex)) {
      throw new Error('无效的剪贴板 SHA-256 摘要');
    }
    await this.area.set({
      [SESSION_CLIPBOARD_KEY]: {
        digestHex: state.digestHex,
        clearAt: state.clearAt,
        totalSeconds: state.totalSeconds,
        label: state.label,
      },
    });
  }

  async loadClipboardState(): Promise<SessionClipboardState | null> {
    await this.init();
    if (!this.area || !this.accessTrusted) return null;
    const data = await this.area.get(SESSION_CLIPBOARD_KEY);
    const raw = data[SESSION_CLIPBOARD_KEY] as Partial<SessionClipboardState> | undefined;
    if (
      !raw ||
      typeof raw !== 'object' ||
      !isValidSha256Hex(raw.digestHex) ||
      typeof raw.clearAt !== 'number'
    ) {
      return null;
    }
    return {
      digestHex: raw.digestHex,
      clearAt: raw.clearAt,
      totalSeconds:
        typeof raw.totalSeconds === 'number' && raw.totalSeconds > 0
          ? raw.totalSeconds
          : 30,
      label: typeof raw.label === 'string' && raw.label ? raw.label : '敏感内容',
    };
  }

  async clearClipboardState(): Promise<void> {
    await this.init();
    if (!this.area) return;
    await this.area.remove(SESSION_CLIPBOARD_KEY);
  }
}
