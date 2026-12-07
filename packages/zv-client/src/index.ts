export * from './errors.js';
export * from './types/api.js';
export * from './types/crypto.js';
export * from './types/models.js';
export * from './types/storage.js';
export * from './utils/encoding.js';

export type { CryptoProvider } from './crypto/provider.js';
export {
  WasmCryptoProvider,
  type WasmCryptoProviderOptions,
  type WasmInitInput,
  type WasmModuleBindings,
} from './crypto/wasm-provider.js';

export type { StorageProvider } from './storage/provider.js';
export { MemoryStorage } from './storage/memory.js';
export { IndexedDbStorage } from './storage/indexeddb.js';

export {
  ApiClient,
  isLoopbackHostname,
  validateServerUrl,
  type ApiClientOptions,
  type AuthTokenState,
  type FetchLike,
} from './api/client.js';
export {
  SyncEngine,
  type SyncEngineOptions,
  type SyncRunResult,
  type SyncStatus,
  type WebSocketCloseEventLike,
  type WebSocketFactory,
  type WebSocketLike,
  type WsConnectionStatus,
} from './sync/engine.js';

export {
  SecureClipboard,
  type ClipboardCountdownState,
  type ClipboardWriter,
} from './session/clipboard.js';
export {
  VaultSession,
  type CreateItemInput,
  type ImportSummary,
  type LoginInput,
  type RecoverAccountInput,
  type RegisterInput,
  type UpdateItemPatch,
  type VaultSessionOptions,
  type VaultSessionSnapshot,
  type VaultSessionStatus,
} from './session/vault-session.js';
