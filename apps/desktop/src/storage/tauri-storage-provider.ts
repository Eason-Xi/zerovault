import type {
  AccountMeta,
  ClientPreferences,
  PendingOp,
  StorageProvider,
  StoredConflict,
  StoredEncryptedRecord,
} from '@zerovault/client';
import { extractDesktopError, invokeDesktop } from '../desktop/native-bridge.js';

function wrapStorageError(err: unknown): Error {
  if (err instanceof Error) return err;
  const { code, message } = extractDesktopError(err);
  return new Error(`[${code}] ${message}`);
}

/**
 * Tauri v2 原生 SQLite WAL 离线存储提供器
 *
 * 仅保存密文信封与非敏感会话元数据；Unix 下目录 0700、数据库文件原子 0600。
 */
export class TauriStorageProvider implements StorageProvider {
  private async call<T>(command: string, args?: Record<string, unknown>): Promise<T> {
    try {
      return await invokeDesktop<T>(command, args);
    } catch (err) {
      throw wrapStorageError(err);
    }
  }

  getServerUrl(): Promise<string | null> {
    return this.call<string | null>('storage_get_server_url');
  }

  setServerUrl(url: string): Promise<void> {
    return this.call<void>('storage_set_server_url', { url });
  }

  getAccount(): Promise<AccountMeta | null> {
    return this.call<AccountMeta | null>('storage_get_account');
  }

  setAccount(account: AccountMeta | null): Promise<void> {
    return this.call<void>('storage_set_account', { account });
  }

  getPreferences(): Promise<ClientPreferences> {
    return this.call<ClientPreferences>('storage_get_preferences');
  }

  setPreferences(prefs: ClientPreferences): Promise<void> {
    return this.call<void>('storage_set_preferences', { prefs });
  }

  listRecords(): Promise<StoredEncryptedRecord[]> {
    return this.call<StoredEncryptedRecord[]>('storage_list_records');
  }

  getRecord(id: string): Promise<StoredEncryptedRecord | null> {
    return this.call<StoredEncryptedRecord | null>('storage_get_record', { id });
  }

  upsertRecords(records: StoredEncryptedRecord[]): Promise<void> {
    if (records.length === 0) return Promise.resolve();
    return this.call<void>('storage_upsert_records', { records });
  }

  deleteRecord(id: string): Promise<void> {
    return this.call<void>('storage_delete_record', { id });
  }

  listPendingOps(): Promise<PendingOp[]> {
    return this.call<PendingOp[]>('storage_list_pending_ops');
  }

  upsertPendingOp(op: PendingOp): Promise<void> {
    return this.call<void>('storage_upsert_pending_op', { op });
  }

  removePendingOps(ids: string[]): Promise<void> {
    if (ids.length === 0) return Promise.resolve();
    return this.call<void>('storage_remove_pending_ops', { ids });
  }

  listConflicts(): Promise<StoredConflict[]> {
    return this.call<StoredConflict[]>('storage_list_conflicts');
  }

  upsertConflicts(conflicts: StoredConflict[]): Promise<void> {
    if (conflicts.length === 0) return Promise.resolve();
    return this.call<void>('storage_upsert_conflicts', { conflicts });
  }

  removeConflict(id: string): Promise<void> {
    return this.call<void>('storage_remove_conflict', { id });
  }

  clearVaultData(): Promise<void> {
    return this.call<void>('storage_clear_vault_data');
  }
}
