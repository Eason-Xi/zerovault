import type { CipherEnvelope, KdfParams } from './crypto.js';
import type {
  EncryptedRecord,
  Folder,
  RecordScope,
  VaultItem,
} from './models.js';

/** 持久化账户元信息（严禁存储明文主密码或 VaultKey！） */
export interface AccountMeta {
  serverUrl: string;
  userId: string;
  email: string;
  deviceId: string;
  accessToken: string;
  accessExpiresAt: string;
  refreshToken: string;
  refreshExpiresAt: string;
  kdf: KdfParams;
  kdfSalt: string;
  masterWrappedVaultKey: CipherEnvelope;
  lastSyncedRevision: number;
}

/** 本地缓存的加密记录 */
export interface StoredEncryptedRecord extends EncryptedRecord {
  dirty: boolean;
}

/** 离线待推送变更队列项 */
export interface PendingOp {
  id: string;
  recordScope: RecordScope;
  expectedRevision: number;
  deleted: boolean;
  envelope: CipherEnvelope;
  queuedAt: string;
}

/** 持久化保存的同步冲突（包含本地未提交草案与服务端最新记录） */
export interface StoredConflict {
  id: string;
  recordScope: RecordScope;
  expectedRevision: number;
  localDeleted: boolean;
  localEnvelope: CipherEnvelope;
  serverRecord: EncryptedRecord;
  detectedAt: string;
}

/** 解密后的冲突对比视图（仅驻留内存） */
export interface DecryptedConflict {
  id: string;
  recordScope: RecordScope;
  expectedRevision: number;
  detectedAt: string;
  localDeleted: boolean;
  localItem?: VaultItem;
  localFolder?: Folder;
  serverDeleted: boolean;
  serverRevision: number;
  serverUpdatedAt: string;
  serverItem?: VaultItem;
  serverFolder?: Folder;
}

/** 显式冲突解决策略 */
export type ConflictResolutionStrategy =
  | 'keep_local'
  | 'keep_remote'
  | 'keep_both';

export type ThemePreference = 'system' | 'light' | 'dark';

/** 客户端偏好设置 */
export interface ClientPreferences {
  theme: ThemePreference;
  /** 空闲自动锁定时长（分钟），0 表示从不自动锁定 */
  autoLockMinutes: number;
  /** 复制敏感字段后自动清理剪贴板时长（秒），0 表示关闭自动清理 */
  clipboardClearSeconds: number;
}

export const DEFAULT_CLIENT_PREFERENCES: ClientPreferences = {
  theme: 'system',
  autoLockMinutes: 15,
  clipboardClearSeconds: 30,
};
