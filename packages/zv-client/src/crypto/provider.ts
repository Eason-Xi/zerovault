import type {
  AuditReport,
  CipherEnvelope,
  DecryptRecordRequest,
  EncryptRecordRequest,
  KdfParams,
  LoginKeyMaterial,
  PassphraseOptions,
  PassphraseResult,
  PasswordOptions,
  PasswordRotationPayload,
  PrepareRecoveryCompleteResult,
  PrepareRegisterResult,
  PrepareRotateRecoveryResult,
  RecoveryKeyMaterial,
  TotpCode,
  TotpConfig,
  VaultExportData,
} from '../types/crypto.js';
import type { Folder, UriMatchMode, VaultItem } from '../types/models.js';

/**
 * 零知识密码学与本地核心业务抽象接口
 *
 * - Web PWA / MV3 Extension：由 WasmCryptoProvider 实现
 * - Tauri v2 Desktop：可替换为原生 Rust IPC（直接调用 zv-core）
 */
export interface CryptoProvider {
  init?(): Promise<void>;

  prepareRegister(params: {
    email: string;
    masterPassword: string;
    kdf?: KdfParams;
  }): Promise<PrepareRegisterResult>;

  deriveLoginKeys(params: {
    masterPassword: string;
    kdfSalt: string;
    kdf: KdfParams;
  }): Promise<LoginKeyMaterial>;

  unwrapVaultKey(params: {
    userId: string;
    wrapKeyB64: string;
    envelope: CipherEnvelope;
    isRecovery?: boolean;
  }): Promise<{ vault_key_b64: string }>;

  prepareRotatePassword(params: {
    userId: string;
    vaultKeyB64: string;
    oldAuthVerifier: string;
    newMasterPassword: string;
    newKdf?: KdfParams;
  }): Promise<PasswordRotationPayload>;

  deriveRecoveryKeys(params: {
    recoveryKey: string;
  }): Promise<RecoveryKeyMaterial>;

  prepareRecoveryComplete(params: {
    userId: string;
    recoveryKey: string;
    recoveryWrappedVaultKey: CipherEnvelope;
    newMasterPassword: string;
    newKdf?: KdfParams;
    rotateRecoveryKey?: boolean;
  }): Promise<PrepareRecoveryCompleteResult>;

  prepareRotateRecovery?(params: {
    userId: string;
    vaultKeyB64: string;
    authVerifier: string;
  }): Promise<PrepareRotateRecoveryResult>;

  encryptRecord(req: EncryptRecordRequest): Promise<CipherEnvelope>;

  decryptRecord<T extends VaultItem | Folder>(
    req: DecryptRecordRequest,
  ): Promise<T>;

  totpGenerate(params: {
    input: string;
    unixSecs?: number;
  }): Promise<TotpCode>;

  totpParseUri(uri: string): Promise<TotpConfig>;

  totpBuildUri(config: TotpConfig): Promise<string>;

  generatePassword(options?: Partial<PasswordOptions>): Promise<string>;

  generatePassphrase(
    options?: Partial<PassphraseOptions>,
  ): Promise<PassphraseResult>;

  auditVault(params: {
    items: VaultItem[];
    currentYear: number;
    currentMonth: number;
  }): Promise<AuditReport>;

  matchUri(params: {
    storedUri: string;
    targetUrl: string;
    matchMode?: UriMatchMode;
  }): Promise<boolean>;

  findMatchingItems(params: {
    items: VaultItem[];
    targetUrl: string;
  }): Promise<VaultItem[]>;

  exportZvbak(params: {
    data: VaultExportData;
    backupPassword: string;
    kdf?: KdfParams;
  }): Promise<string>;

  importZvbak(params: {
    zvbakJson: string;
    backupPassword: string;
  }): Promise<VaultExportData>;

  exportBitwardenJson(data: VaultExportData): Promise<string>;

  importBitwardenJson(jsonStr: string): Promise<VaultExportData>;

  importCsv(csvStr: string): Promise<VaultExportData>;
}
