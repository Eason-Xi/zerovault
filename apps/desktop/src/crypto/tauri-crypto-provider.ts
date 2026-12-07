import {
  type AuditReport,
  type CipherEnvelope,
  type CryptoProvider,
  type DecryptRecordRequest,
  type EncryptRecordRequest,
  type Folder,
  type KdfParams,
  type LoginKeyMaterial,
  type PassphraseOptions,
  type PassphraseResult,
  type PasswordOptions,
  type PasswordRotationPayload,
  type PrepareRecoveryCompleteResult,
  type PrepareRegisterResult,
  type PrepareRotateRecoveryResult,
  type RecoveryKeyMaterial,
  type TotpCode,
  type TotpConfig,
  type UriMatchMode,
  type VaultExportData,
  type VaultItem,
  ZvCryptoError,
} from '@zerovault/client';
import { extractDesktopError, invokeDesktop } from '../desktop/native-bridge.js';

function toCryptoError(err: unknown): ZvCryptoError {
  if (err instanceof ZvCryptoError) {
    return err;
  }
  const { code, message } = extractDesktopError(err);
  return new ZvCryptoError(code, message);
}

/**
 * Tauri v2 原生密码学提供器
 *
 * 通过 Tauri IPC 直接调用 Rust 侧 `zv-core`，确保与 `WasmCryptoProvider` 100% 字节级一致，
 * 并利用 `ZeroizeOnDrop` 保护核心密钥材料。
 */
export class TauriCryptoProvider implements CryptoProvider {
  async init(): Promise<void> {
    // 原生 Rust 后端在进程启动时即就绪，无需额外加载步骤
  }

  private async call<T>(command: string, args: Record<string, unknown>): Promise<T> {
    try {
      return await invokeDesktop<T>(command, args);
    } catch (err) {
      throw toCryptoError(err);
    }
  }

  prepareRegister(params: {
    email: string;
    masterPassword: string;
    kdf?: KdfParams;
  }): Promise<PrepareRegisterResult> {
    return this.call<PrepareRegisterResult>('crypto_prepare_register', {
      req: {
        email: params.email,
        master_password: params.masterPassword,
        ...(params.kdf ? { kdf: params.kdf } : {}),
      },
    });
  }

  deriveLoginKeys(params: {
    masterPassword: string;
    kdfSalt: string;
    kdf: KdfParams;
  }): Promise<LoginKeyMaterial> {
    return this.call<LoginKeyMaterial>('crypto_derive_login_keys', {
      req: {
        master_password: params.masterPassword,
        kdf_salt: params.kdfSalt,
        kdf: params.kdf,
      },
    });
  }

  unwrapVaultKey(params: {
    userId: string;
    wrapKeyB64: string;
    envelope: CipherEnvelope;
    isRecovery?: boolean;
  }): Promise<{ vault_key_b64: string }> {
    return this.call<{ vault_key_b64: string }>('crypto_unwrap_vault_key', {
      req: {
        user_id: params.userId,
        wrap_key_b64: params.wrapKeyB64,
        envelope: params.envelope,
        is_recovery: Boolean(params.isRecovery),
      },
    });
  }

  prepareRotatePassword(params: {
    userId: string;
    vaultKeyB64: string;
    oldAuthVerifier: string;
    newMasterPassword: string;
    newKdf?: KdfParams;
  }): Promise<PasswordRotationPayload> {
    return this.call<PasswordRotationPayload>('crypto_prepare_rotate_password', {
      req: {
        user_id: params.userId,
        vault_key_b64: params.vaultKeyB64,
        old_auth_verifier: params.oldAuthVerifier,
        new_master_password: params.newMasterPassword,
        ...(params.newKdf ? { new_kdf: params.newKdf } : {}),
      },
    });
  }

  deriveRecoveryKeys(params: {
    recoveryKey: string;
  }): Promise<RecoveryKeyMaterial> {
    return this.call<RecoveryKeyMaterial>('crypto_derive_recovery_keys', {
      req: {
        recovery_key: params.recoveryKey,
      },
    });
  }

  prepareRecoveryComplete(params: {
    userId: string;
    recoveryKey: string;
    recoveryWrappedVaultKey: CipherEnvelope;
    newMasterPassword: string;
    newKdf?: KdfParams;
    rotateRecoveryKey?: boolean;
  }): Promise<PrepareRecoveryCompleteResult> {
    return this.call<PrepareRecoveryCompleteResult>(
      'crypto_prepare_recovery_complete',
      {
        req: {
          user_id: params.userId,
          recovery_key: params.recoveryKey,
          recovery_wrapped_vault_key: params.recoveryWrappedVaultKey,
          new_master_password: params.newMasterPassword,
          ...(params.newKdf ? { new_kdf: params.newKdf } : {}),
          ...(params.rotateRecoveryKey !== undefined
            ? { rotate_recovery_key: Boolean(params.rotateRecoveryKey) }
            : {}),
        },
      },
    );
  }

  prepareRotateRecovery(params: {
    userId: string;
    vaultKeyB64: string;
    authVerifier: string;
  }): Promise<PrepareRotateRecoveryResult> {
    return this.call<PrepareRotateRecoveryResult>('crypto_prepare_rotate_recovery', {
      req: {
        user_id: params.userId,
        vault_key_b64: params.vaultKeyB64,
        auth_verifier: params.authVerifier,
      },
    });
  }

  encryptRecord(req: EncryptRecordRequest): Promise<CipherEnvelope> {
    return this.call<CipherEnvelope>('crypto_encrypt_record', { req });
  }

  decryptRecord<T extends VaultItem | Folder>(
    req: DecryptRecordRequest,
  ): Promise<T> {
    return this.call<T>('crypto_decrypt_record', { req });
  }

  totpGenerate(params: {
    input: string;
    unixSecs?: number;
  }): Promise<TotpCode> {
    return this.call<TotpCode>('crypto_totp_generate', {
      req: {
        input: params.input,
        ...(params.unixSecs !== undefined ? { unix_secs: params.unixSecs } : {}),
      },
    });
  }

  totpParseUri(uri: string): Promise<TotpConfig> {
    return this.call<TotpConfig>('crypto_totp_parse_uri', { uri });
  }

  totpBuildUri(config: TotpConfig): Promise<string> {
    return this.call<string>('crypto_totp_build_uri', { config });
  }

  generatePassword(options?: Partial<PasswordOptions>): Promise<string> {
    return this.call<string>('crypto_generate_password', {
      options: options ?? null,
    });
  }

  generatePassphrase(
    options?: Partial<PassphraseOptions>,
  ): Promise<PassphraseResult> {
    return this.call<PassphraseResult>('crypto_generate_passphrase', {
      options: options ?? null,
    });
  }

  auditVault(params: {
    items: VaultItem[];
    currentYear: number;
    currentMonth: number;
  }): Promise<AuditReport> {
    return this.call<AuditReport>('crypto_audit_vault', {
      req: {
        items: params.items,
        current_year: params.currentYear,
        current_month: params.currentMonth,
      },
    });
  }

  matchUri(params: {
    storedUri: string;
    targetUrl: string;
    matchMode?: UriMatchMode;
  }): Promise<boolean> {
    return this.call<boolean>('crypto_match_uri', {
      req: {
        stored_uri: params.storedUri,
        target_url: params.targetUrl,
        ...(params.matchMode !== undefined ? { match_mode: params.matchMode } : {}),
      },
    });
  }

  findMatchingItems(params: {
    items: VaultItem[];
    targetUrl: string;
  }): Promise<VaultItem[]> {
    return this.call<VaultItem[]>('crypto_find_matching_items', {
      req: {
        items: params.items,
        target_url: params.targetUrl,
      },
    });
  }

  exportZvbak(params: {
    data: VaultExportData;
    backupPassword: string;
    kdf?: KdfParams;
  }): Promise<string> {
    return this.call<string>('crypto_export_zvbak', {
      req: {
        data: params.data,
        backup_password: params.backupPassword,
        ...(params.kdf ? { kdf: params.kdf } : {}),
      },
    });
  }

  importZvbak(params: {
    zvbakJson: string;
    backupPassword: string;
  }): Promise<VaultExportData> {
    return this.call<VaultExportData>('crypto_import_zvbak', {
      req: {
        zvbak_json: params.zvbakJson,
        backup_password: params.backupPassword,
      },
    });
  }

  exportBitwardenJson(data: VaultExportData): Promise<string> {
    return this.call<string>('crypto_export_bitwarden_json', { data });
  }

  importBitwardenJson(jsonStr: string): Promise<VaultExportData> {
    return this.call<VaultExportData>('crypto_import_bitwarden_json', {
      json: jsonStr,
    });
  }

  importCsv(csvStr: string): Promise<VaultExportData> {
    return this.call<VaultExportData>('crypto_import_csv', { csv: csvStr });
  }
}
