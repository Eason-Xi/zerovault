import type { CipherEnvelope, KdfParams } from './crypto.js';
import type {
  EncryptedRecord,
  SyncAccepted,
  SyncConflict,
  SyncPushChange,
} from './models.js';

export interface HealthResponse {
  status: string;
  version: string;
}

export interface PreloginRequest {
  email: string;
}

export interface PreloginResponse {
  kdf: KdfParams;
  kdf_salt: string;
}

export interface RegisterRequest {
  registration_code?: string;
  user_id: string;
  email: string;
  kdf: KdfParams;
  kdf_salt: string;
  auth_verifier: string;
  recovery_auth_verifier: string;
  master_wrapped_vault_key: CipherEnvelope;
  recovery_wrapped_vault_key: CipherEnvelope;
  device_name?: string;
  platform?: string;
}

export interface AuthSessionResponse {
  user_id: string;
  device_id: string;
  access_token: string;
  expires_in: number;
  refresh_token: string;
  refresh_expires_at: string;
}

export interface LoginRequest {
  email: string;
  auth_verifier: string;
  device_name?: string;
  platform?: string;
}

export interface LoginResponse extends AuthSessionResponse {
  kdf: KdfParams;
  kdf_salt: string;
  master_wrapped_vault_key: CipherEnvelope;
}

export interface RefreshRequest {
  refresh_token: string;
}

export interface LogoutResponse {
  revoked: boolean;
}

export interface RotatePasswordRequest {
  old_auth_verifier: string;
  new_kdf: KdfParams;
  new_kdf_salt: string;
  new_auth_verifier: string;
  new_master_wrapped_vault_key: CipherEnvelope;
}

export interface RotatePasswordResponse {
  rotated: boolean;
}

export interface RecoverChallengeRequest {
  email: string;
  recovery_auth_verifier: string;
}

export interface RecoverChallengeResponse {
  user_id: string;
  recovery_wrapped_vault_key: CipherEnvelope;
}

export interface RecoverCompleteRequest {
  email: string;
  recovery_auth_verifier: string;
  new_kdf: KdfParams;
  new_kdf_salt: string;
  new_auth_verifier: string;
  new_master_wrapped_vault_key: CipherEnvelope;
  new_recovery_auth_verifier?: string | null;
  new_recovery_wrapped_vault_key?: CipherEnvelope | null;
}

export interface RecoverCompleteResponse {
  recovered: boolean;
}

export interface RotateRecoveryRequest {
  auth_verifier: string;
  new_recovery_auth_verifier: string;
  new_recovery_wrapped_vault_key: CipherEnvelope;
}

export interface RotateRecoveryResponse {
  rotated: boolean;
}

export interface PullSyncResponse {
  latest_revision: number;
  has_more?: boolean;
  records: EncryptedRecord[];
}

export interface PushSyncRequest {
  changes: SyncPushChange[];
}

export interface PushSyncResponse {
  new_revision: number;
  accepted: SyncAccepted[];
  conflicts: SyncConflict[];
}

export interface DeviceSummary {
  id: string;
  device_name: string;
  platform: string;
  revoked: boolean;
  created_at: string;
  last_seen_at: string;
  is_current: boolean;
}

export interface DeviceListResponse {
  devices: DeviceSummary[];
}

export interface RevokeDeviceResponse {
  revoked: boolean;
  device_id: string;
}

export interface VaultUpdatedEvent {
  type: 'vault_updated';
  revision: number;
  source_device_id?: string;
}

export interface WsAuthRequest {
  type: 'auth';
  access_token: string;
}

export interface WsAuthOkEvent {
  type: 'auth_ok';
}

export interface WsAuthErrorEvent {
  type: 'auth_error';
  code: string;
  message: string;
}

export type WsServerEvent =
  | VaultUpdatedEvent
  | WsAuthOkEvent
  | WsAuthErrorEvent;

export interface ApiErrorBody {
  error: {
    code: string;
    message: string;
  };
}
