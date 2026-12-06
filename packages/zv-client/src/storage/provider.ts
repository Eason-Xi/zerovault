import type {
  AccountMeta,
  ClientPreferences,
  PendingOp,
  StoredConflict,
  StoredEncryptedRecord,
} from '../types/storage.js';

/**
 * 跨端本地加密存储抽象接口
 *
 * 严格约束：禁止存储明文主密码或 VaultKey！
 * - Web / PWA：IndexedDbStorage
 * - Chrome MV3 Extension：ChromeStorageProvider (chrome.storage.local)
 * - Tauri v2 Desktop：SQLite / Tauri Store
 */
export interface StorageProvider {
  getServerUrl(): Promise<string | null>;
  setServerUrl(url: string): Promise<void>;

  getAccount(): Promise<AccountMeta | null>;
  setAccount(account: AccountMeta | null): Promise<void>;

  getPreferences(): Promise<ClientPreferences>;
  setPreferences(prefs: ClientPreferences): Promise<void>;

  listRecords(): Promise<StoredEncryptedRecord[]>;
  getRecord(id: string): Promise<StoredEncryptedRecord | null>;
  upsertRecords(records: StoredEncryptedRecord[]): Promise<void>;
  deleteRecord(id: string): Promise<void>;

  listPendingOps(): Promise<PendingOp[]>;
  upsertPendingOp(op: PendingOp): Promise<void>;
  removePendingOps(ids: string[]): Promise<void>;

  listConflicts(): Promise<StoredConflict[]>;
  upsertConflicts(conflicts: StoredConflict[]): Promise<void>;
  removeConflict(id: string): Promise<void>;

  /** 清空当前账户全部密文记录、同步队列与冲突缓存（保留 serverUrl 与偏好） */
  clearVaultData(): Promise<void>;
}
