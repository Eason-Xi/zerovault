import {
  type AccountMeta,
  type ClientPreferences,
  DEFAULT_CLIENT_PREFERENCES,
  type PendingOp,
  type StoredConflict,
  type StoredEncryptedRecord,
} from '../types/storage.js';
import type { StorageProvider } from './provider.js';

const STORE_KV = 'kv';
const STORE_RECORDS = 'records';
const STORE_PENDING = 'pending_ops';
const STORE_CONFLICTS = 'conflicts';

const KV_SERVER_URL = 'server_url';
const KV_ACCOUNT = 'account_meta';
const KV_PREFERENCES = 'preferences';

function reqToPromise<T>(req: IDBRequest<T>): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error ?? new Error('IndexedDB 请求失败'));
  });
}

function txDone(tx: IDBTransaction): Promise<void> {
  return new Promise<void>((resolve, reject) => {
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error ?? new Error('IndexedDB 事务失败'));
    tx.onabort = () => reject(tx.error ?? new Error('IndexedDB 事务被中止'));
  });
}

/**
 * Web / PWA IndexedDB 持久化存储实现（仅存密文信封与非敏感元数据）
 */
export class IndexedDbStorage implements StorageProvider {
  private readonly dbName: string;
  private readonly version = 1;
  private dbPromise: Promise<IDBDatabase> | null = null;

  constructor(dbName = 'zerovault-client-v1') {
    this.dbName = dbName;
  }

  private openDb(): Promise<IDBDatabase> {
    if (this.dbPromise) {
      return this.dbPromise;
    }
    if (typeof indexedDB === 'undefined') {
      return Promise.reject(new Error('当前环境不支持 IndexedDB'));
    }

    this.dbPromise = new Promise<IDBDatabase>((resolve, reject) => {
      const req = indexedDB.open(this.dbName, this.version);
      req.onupgradeneeded = () => {
        const db = req.result;
        if (!db.objectStoreNames.contains(STORE_KV)) {
          db.createObjectStore(STORE_KV);
        }
        if (!db.objectStoreNames.contains(STORE_RECORDS)) {
          db.createObjectStore(STORE_RECORDS, { keyPath: 'id' });
        }
        if (!db.objectStoreNames.contains(STORE_PENDING)) {
          db.createObjectStore(STORE_PENDING, { keyPath: 'id' });
        }
        if (!db.objectStoreNames.contains(STORE_CONFLICTS)) {
          db.createObjectStore(STORE_CONFLICTS, { keyPath: 'id' });
        }
      };
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => {
        this.dbPromise = null;
        reject(req.error ?? new Error('打开 IndexedDB 失败'));
      };
    });
    return this.dbPromise;
  }

  private async getKv<T>(key: string): Promise<T | null> {
    const db = await this.openDb();
    const tx = db.transaction(STORE_KV, 'readonly');
    const val = await reqToPromise<T | undefined>(
      tx.objectStore(STORE_KV).get(key),
    );
    await txDone(tx);
    return val ?? null;
  }

  private async setKv(key: string, value: unknown): Promise<void> {
    const db = await this.openDb();
    const tx = db.transaction(STORE_KV, 'readwrite');
    const store = tx.objectStore(STORE_KV);
    if (value === null || value === undefined) {
      store.delete(key);
    } else {
      store.put(value, key);
    }
    await txDone(tx);
  }

  getServerUrl(): Promise<string | null> {
    return this.getKv<string>(KV_SERVER_URL);
  }

  setServerUrl(url: string): Promise<void> {
    return this.setKv(KV_SERVER_URL, url);
  }

  getAccount(): Promise<AccountMeta | null> {
    return this.getKv<AccountMeta>(KV_ACCOUNT);
  }

  setAccount(account: AccountMeta | null): Promise<void> {
    return this.setKv(KV_ACCOUNT, account);
  }

  async getPreferences(): Promise<ClientPreferences> {
    const stored = await this.getKv<Partial<ClientPreferences>>(KV_PREFERENCES);
    return {
      ...DEFAULT_CLIENT_PREFERENCES,
      ...(stored ?? {}),
    };
  }

  setPreferences(prefs: ClientPreferences): Promise<void> {
    return this.setKv(KV_PREFERENCES, prefs);
  }

  async listRecords(): Promise<StoredEncryptedRecord[]> {
    const db = await this.openDb();
    const tx = db.transaction(STORE_RECORDS, 'readonly');
    const rows = await reqToPromise<StoredEncryptedRecord[]>(
      tx.objectStore(STORE_RECORDS).getAll(),
    );
    await txDone(tx);
    return rows;
  }

  async getRecord(id: string): Promise<StoredEncryptedRecord | null> {
    const db = await this.openDb();
    const tx = db.transaction(STORE_RECORDS, 'readonly');
    const row = await reqToPromise<StoredEncryptedRecord | undefined>(
      tx.objectStore(STORE_RECORDS).get(id),
    );
    await txDone(tx);
    return row ?? null;
  }

  async upsertRecords(records: StoredEncryptedRecord[]): Promise<void> {
    if (records.length === 0) return;
    const db = await this.openDb();
    const tx = db.transaction(STORE_RECORDS, 'readwrite');
    const store = tx.objectStore(STORE_RECORDS);
    for (const r of records) {
      store.put(r);
    }
    await txDone(tx);
  }

  async deleteRecord(id: string): Promise<void> {
    const db = await this.openDb();
    const tx = db.transaction(STORE_RECORDS, 'readwrite');
    tx.objectStore(STORE_RECORDS).delete(id);
    await txDone(tx);
  }

  async listPendingOps(): Promise<PendingOp[]> {
    const db = await this.openDb();
    const tx = db.transaction(STORE_PENDING, 'readonly');
    const ops = await reqToPromise<PendingOp[]>(
      tx.objectStore(STORE_PENDING).getAll(),
    );
    await txDone(tx);
    return ops.sort((a, b) => a.queuedAt.localeCompare(b.queuedAt));
  }

  async upsertPendingOp(op: PendingOp): Promise<void> {
    const db = await this.openDb();
    const tx = db.transaction(STORE_PENDING, 'readwrite');
    tx.objectStore(STORE_PENDING).put(op);
    await txDone(tx);
  }

  async removePendingOps(ids: string[]): Promise<void> {
    if (ids.length === 0) return;
    const db = await this.openDb();
    const tx = db.transaction(STORE_PENDING, 'readwrite');
    const store = tx.objectStore(STORE_PENDING);
    for (const id of ids) {
      store.delete(id);
    }
    await txDone(tx);
  }

  async listConflicts(): Promise<StoredConflict[]> {
    const db = await this.openDb();
    const tx = db.transaction(STORE_CONFLICTS, 'readonly');
    const conflicts = await reqToPromise<StoredConflict[]>(
      tx.objectStore(STORE_CONFLICTS).getAll(),
    );
    await txDone(tx);
    return conflicts;
  }

  async upsertConflicts(conflicts: StoredConflict[]): Promise<void> {
    if (conflicts.length === 0) return;
    const db = await this.openDb();
    const tx = db.transaction(STORE_CONFLICTS, 'readwrite');
    const store = tx.objectStore(STORE_CONFLICTS);
    for (const c of conflicts) {
      store.put(c);
    }
    await txDone(tx);
  }

  async removeConflict(id: string): Promise<void> {
    const db = await this.openDb();
    const tx = db.transaction(STORE_CONFLICTS, 'readwrite');
    tx.objectStore(STORE_CONFLICTS).delete(id);
    await txDone(tx);
  }

  async clearVaultData(): Promise<void> {
    const db = await this.openDb();
    const tx = db.transaction(
      [STORE_KV, STORE_RECORDS, STORE_PENDING, STORE_CONFLICTS],
      'readwrite',
    );
    tx.objectStore(STORE_KV).delete(KV_ACCOUNT);
    tx.objectStore(STORE_RECORDS).clear();
    tx.objectStore(STORE_PENDING).clear();
    tx.objectStore(STORE_CONFLICTS).clear();
    await txDone(tx);
  }
}
