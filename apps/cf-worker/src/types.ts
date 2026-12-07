/**
 * ZeroVault HTTP 数据及内部 Durable Object RPC 类型。
 */
import type { ApiError, ApiErrorEnvelope } from './errors.js';

export interface KdfParams {
  algorithm: string;
  version: number;
  m_cost_kib: number;
  t_cost: number;
  p_cost: number;
}

export interface CipherEnvelope {
  v: number;
  alg: string;
  nonce: string;
  ct: string;
}

export type RecordScope = 'item' | 'folder';

export interface EncryptedRecord {
  id: string;
  record_scope: RecordScope;
  revision: number;
  deleted: boolean;
  updated_at: string;
  envelope: CipherEnvelope;
}

export interface SyncPushChange {
  id: string;
  record_scope: RecordScope;
  expected_revision: number;
  deleted: boolean;
  envelope: CipherEnvelope;
}

export interface SyncAccepted {
  id: string;
  record_scope: RecordScope;
  revision: number;
  updated_at: string;
}

export interface SyncConflict {
  id: string;
  record_scope: RecordScope;
  expected_revision: number;
  server_record: EncryptedRecord;
}

export interface SyncPullOutcome {
  latest_revision: number;
  has_more: boolean;
  records: EncryptedRecord[];
}

export interface SyncPushOutcome {
  new_revision: number;
  accepted: SyncAccepted[];
  conflicts: SyncConflict[];
}

export interface UserRecord {
  id: string;
  email: string;
  kdf: KdfParams;
  kdf_salt: string;
  auth_verifier_hash: string;
  recovery_auth_verifier_hash: string;
  master_wrapped_vault_key: CipherEnvelope;
  recovery_wrapped_vault_key: CipherEnvelope;
  current_revision: number;
  created_at: string;
  updated_at: string;
}

export interface DeviceRecord {
  id: string;
  user_id: string;
  device_name: string;
  platform: string;
  refresh_token_hash: string;
  refresh_expires_at: string;
  revoked: boolean;
  created_at: string;
  last_seen_at: string;
}

export interface AuthUser {
  userId: string;
  deviceId: string;
  exp: number;
}

export type RefreshOutcome =
  | {
      kind: 'rotated';
      userId: string;
      deviceId: string;
      newRefreshExpiresAt: string;
    }
  | {
      kind: 'reused';
      userId: string;
      deviceId: string;
    }
  | {
      kind: 'invalid';
    };

/**
 * 单用户最多允许并发 WebSocket 连接数（对齐 docs/API_SPEC.md §5）
 */
export const MAX_WS_PER_USER = 16;

/**
 * WebSocket 服务端主动关闭码约定（对齐 docs/API_SPEC.md §5）
 */
export const WS_CLOSE_CODE = {
  AUTH_ERROR_OR_EXPIRED: 4001,
  SESSION_REVOKED: 4003,
  AUTH_TIMEOUT: 4008,
  RATE_LIMITED: 4029,
} as const;

export interface VaultUpdatedEvent {
  type: 'vault_updated';
  revision: number;
  source_device_id?: string;
}

/**
 * VaultHub Durable Object 内部 RPC 接口（支持生产 DO Stub 与本地测试 Mock 无缝互换）
 */
export interface VaultHubRpc {
  notifyVaultUpdated(revision: number, sourceDeviceId?: string): Promise<void>;
  disconnectDevice(deviceId: string, code?: number, reason?: string): Promise<void>;
  disconnectOtherDevices(keepDeviceId: string, code?: number, reason?: string): Promise<void>;
  disconnectAll(code?: number, reason?: string): Promise<void>;
  executeSerializedSync(
    auth: AuthUser,
    changes: SyncPushChange[],
  ): Promise<SyncPushOutcome | (ApiErrorEnvelope & { status: ApiError['status'] })>;
  fetch(request: Request): Promise<Response>;
}

/**
 * 抽象 VaultHub 命名空间解析器，便于生产 env.VAULT_HUB 与测试 Mock 统一注入
 */
export interface VaultHubNamespaceLike {
  getByName(name: string): VaultHubRpc;
}
