import {
  type AccountMeta,
  type ClientPreferences,
  DEFAULT_CLIENT_PREFERENCES,
  type PendingOp,
  type StoredConflict,
  type StoredEncryptedRecord,
} from '../types/storage.js';
import type { StorageProvider } from './provider.js';

function clone<T>(value: T): T {
  return structuredClone(value);
}

/** 内存存储实现（供单元测试、E2E 测试或无持久化场景使用） */
export class MemoryStorage implements StorageProvider {
  private serverUrl: string | null = null;
  private account: AccountMeta | null = null;
  private preferences: ClientPreferences = { ...DEFAULT_CLIENT_PREFERENCES };
  private records = new Map<string, StoredEncryptedRecord>();
  private pendingOps = new Map<string, PendingOp>();
  private conflicts = new Map<string, StoredConflict>();

  async getServerUrl(): Promise<string | null> {
    return this.serverUrl;
  }

  async setServerUrl(url: string): Promise<void> {
    this.serverUrl = url;
  }

  async getAccount(): Promise<AccountMeta | null> {
    return this.account ? clone(this.account) : null;
  }

  async setAccount(account: AccountMeta | null): Promise<void> {
    this.account = account ? clone(account) : null;
  }

  async getPreferences(): Promise<ClientPreferences> {
    return clone(this.preferences);
  }

  async setPreferences(prefs: ClientPreferences): Promise<void> {
    this.preferences = clone(prefs);
  }

  async listRecords(): Promise<StoredEncryptedRecord[]> {
    return Array.from(this.records.values(), (r) => clone(r));
  }

  async getRecord(id: string): Promise<StoredEncryptedRecord | null> {
    const found = this.records.get(id);
    return found ? clone(found) : null;
  }

  async upsertRecords(records: StoredEncryptedRecord[]): Promise<void> {
    for (const r of records) {
      this.records.set(r.id, clone(r));
    }
  }

  async deleteRecord(id: string): Promise<void> {
    this.records.delete(id);
  }

  async listPendingOps(): Promise<PendingOp[]> {
    return Array.from(this.pendingOps.values(), (op) => clone(op)).sort((a, b) =>
      a.queuedAt.localeCompare(b.queuedAt),
    );
  }

  async upsertPendingOp(op: PendingOp): Promise<void> {
    this.pendingOps.set(op.id, clone(op));
  }

  async removePendingOps(ids: string[]): Promise<void> {
    for (const id of ids) {
      this.pendingOps.delete(id);
    }
  }

  async listConflicts(): Promise<StoredConflict[]> {
    return Array.from(this.conflicts.values(), (c) => clone(c));
  }

  async upsertConflicts(conflicts: StoredConflict[]): Promise<void> {
    for (const c of conflicts) {
      this.conflicts.set(c.id, clone(c));
    }
  }

  async removeConflict(id: string): Promise<void> {
    this.conflicts.delete(id);
  }

  async clearVaultData(): Promise<void> {
    this.account = null;
    this.records.clear();
    this.pendingOps.clear();
    this.conflicts.clear();
  }
}
