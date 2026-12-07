import * as wasmDefaultModule from '../../../zv-wasm-pkg/zv_wasm.js';
import { ZvCryptoError } from '../errors.js';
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
import type { CryptoProvider } from './provider.js';

export type WasmInitInput =
  | RequestInfo
  | URL
  | Response
  | BufferSource
  | WebAssembly.Module;

/** zv-wasm 导出函数与初始化绑定契约 */
export interface WasmModuleBindings {
  default: (
    moduleOrPath?:
      | { module_or_path: WasmInitInput | Promise<WasmInitInput> }
      | WasmInitInput
      | Promise<WasmInitInput>,
  ) => Promise<unknown>;
  prepare_register: (reqJson: string) => string;
  derive_login_keys: (reqJson: string) => string;
  unwrap_vault_key: (reqJson: string) => string;
  prepare_rotate_password: (reqJson: string) => string;
  derive_recovery_keys: (reqJson: string) => string;
  prepare_recovery_complete: (reqJson: string) => string;
  prepare_rotate_recovery?: (reqJson: string) => string;
  encrypt_record: (reqJson: string) => string;
  decrypt_record: (reqJson: string) => string;
  totp_generate: (reqJson: string) => string;
  totp_parse_uri: (uri: string) => string;
  totp_build_uri: (cfgJson: string) => string;
  generate_password: (optsJson: string) => string;
  generate_passphrase: (optsJson: string) => string;
  audit_vault: (reqJson: string) => string;
  match_uri: (reqJson: string) => string;
  find_matching_items: (reqJson: string) => string;
  export_zvbak: (reqJson: string) => string;
  import_zvbak: (reqJson: string) => string;
  export_bitwarden_json: (dataJson: string) => string;
  import_bitwarden_json: (jsonStr: string) => string;
  import_csv: (csvStr: string) => string;
}

export interface WasmCryptoProviderOptions {
  /** 指定 WASM 二进制 URL / Buffer / Module（浏览器环境推荐由打包器提供 ?url） */
  wasmSource?: WasmInitInput | Promise<WasmInitInput>;
  /** 可选覆盖 WASM 绑定模块（用于隔离测试或特殊加载场景） */
  bindings?: WasmModuleBindings;
}

function parseWasmError(err: unknown): ZvCryptoError {
  if (err instanceof ZvCryptoError) {
    return err;
  }
  const raw = typeof err === 'string' ? err : err instanceof Error ? err.message : String(err);
  try {
    const parsed = JSON.parse(raw) as { code?: string; message?: string };
    if (parsed && typeof parsed.code === 'string' && typeof parsed.message === 'string') {
      return new ZvCryptoError(parsed.code, parsed.message);
    }
  } catch {
    // 非 JSON 错误原文保留
  }
  return new ZvCryptoError('WASM_ERROR', raw);
}

/**
 * 基于 zv-wasm 的跨平台 CryptoProvider 默认实现
 */
export class WasmCryptoProvider implements CryptoProvider {
  private readonly bindings: WasmModuleBindings;
  private readonly wasmSource?: WasmInitInput | Promise<WasmInitInput>;
  private initPromise: Promise<void> | null = null;
  private initialized = false;

  constructor(options: WasmCryptoProviderOptions = {}) {
    this.bindings =
      options.bindings ?? (wasmDefaultModule as unknown as WasmModuleBindings);
    this.wasmSource = options.wasmSource;
  }

  static async create(
    options: WasmCryptoProviderOptions = {},
  ): Promise<WasmCryptoProvider> {
    const provider = new WasmCryptoProvider(options);
    await provider.init();
    return provider;
  }

  async init(): Promise<void> {
    if (this.initialized) {
      return;
    }
    if (!this.initPromise) {
      this.initPromise = this.doInit().catch((err) => {
        this.initPromise = null;
        throw parseWasmError(err);
      });
    }
    await this.initPromise;
  }

  private async doInit(): Promise<void> {
    if (this.wasmSource !== undefined) {
      await this.bindings.default({ module_or_path: this.wasmSource });
      this.initialized = true;
      return;
    }

    // Node / Bun 环境无 fetch(file://) 能力，自动读取本地构建产物 bytes 初始化
    const isBrowserLike =
      typeof window !== 'undefined' ||
      (typeof globalThis !== 'undefined' &&
        'self' in globalThis &&
        typeof (globalThis as { importScripts?: unknown }).importScripts === 'function');

    if (!isBrowserLike && typeof process !== 'undefined' && process.versions?.node) {
      const nodeFs = 'node:fs/promises';
      const nodeUrl = 'node:url';
      const [{ readFile }, { fileURLToPath }] = await Promise.all([
        import(/* @vite-ignore */ nodeFs) as Promise<typeof import('node:fs/promises')>,
        import(/* @vite-ignore */ nodeUrl) as Promise<typeof import('node:url')>,
      ]);
      const wasmPath = fileURLToPath(
        new URL('../../../zv-wasm-pkg/zv_wasm_bg.wasm', import.meta.url),
      );
      const bytes = await readFile(wasmPath);
      await this.bindings.default({ module_or_path: bytes });
      this.initialized = true;
      return;
    }

    await this.bindings.default();
    this.initialized = true;
  }

  private async callJson<T>(fn: (arg: string) => string, payload: unknown): Promise<T> {
    await this.init();
    try {
      const rawOut = fn(JSON.stringify(payload));
      return JSON.parse(rawOut) as T;
    } catch (err) {
      throw parseWasmError(err);
    }
  }

  private async callRawParseJson<T>(
    fn: (arg: string) => string,
    rawArg: string,
  ): Promise<T> {
    await this.init();
    try {
      const rawOut = fn(rawArg);
      return JSON.parse(rawOut) as T;
    } catch (err) {
      throw parseWasmError(err);
    }
  }

  private async callJsonReturnRaw(
    fn: (arg: string) => string,
    payload: unknown,
  ): Promise<string> {
    await this.init();
    try {
      return fn(JSON.stringify(payload));
    } catch (err) {
      throw parseWasmError(err);
    }
  }

  prepareRegister(params: {
    email: string;
    masterPassword: string;
    kdf?: KdfParams;
  }): Promise<PrepareRegisterResult> {
    return this.callJson(this.bindings.prepare_register, {
      email: params.email,
      master_password: params.masterPassword,
      ...(params.kdf ? { kdf: params.kdf } : {}),
    });
  }

  deriveLoginKeys(params: {
    masterPassword: string;
    kdfSalt: string;
    kdf: KdfParams;
  }): Promise<LoginKeyMaterial> {
    return this.callJson(this.bindings.derive_login_keys, {
      master_password: params.masterPassword,
      kdf_salt: params.kdfSalt,
      kdf: params.kdf,
    });
  }

  unwrapVaultKey(params: {
    userId: string;
    wrapKeyB64: string;
    envelope: CipherEnvelope;
    isRecovery?: boolean;
  }): Promise<{ vault_key_b64: string }> {
    return this.callJson(this.bindings.unwrap_vault_key, {
      user_id: params.userId,
      wrap_key_b64: params.wrapKeyB64,
      envelope: params.envelope,
      is_recovery: Boolean(params.isRecovery),
    });
  }

  prepareRotatePassword(params: {
    userId: string;
    vaultKeyB64: string;
    oldAuthVerifier: string;
    newMasterPassword: string;
    newKdf?: KdfParams;
  }): Promise<PasswordRotationPayload> {
    return this.callJson(this.bindings.prepare_rotate_password, {
      user_id: params.userId,
      vault_key_b64: params.vaultKeyB64,
      old_auth_verifier: params.oldAuthVerifier,
      new_master_password: params.newMasterPassword,
      ...(params.newKdf ? { new_kdf: params.newKdf } : {}),
    });
  }

  deriveRecoveryKeys(params: {
    recoveryKey: string;
  }): Promise<RecoveryKeyMaterial> {
    return this.callJson(this.bindings.derive_recovery_keys, {
      recovery_key: params.recoveryKey,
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
    return this.callJson(this.bindings.prepare_recovery_complete, {
      user_id: params.userId,
      recovery_key: params.recoveryKey,
      recovery_wrapped_vault_key: params.recoveryWrappedVaultKey,
      new_master_password: params.newMasterPassword,
      ...(params.newKdf ? { new_kdf: params.newKdf } : {}),
      ...(params.rotateRecoveryKey !== undefined
        ? { rotate_recovery_key: Boolean(params.rotateRecoveryKey) }
        : {}),
    });
  }

  prepareRotateRecovery(params: {
    userId: string;
    vaultKeyB64: string;
    authVerifier: string;
  }): Promise<PrepareRotateRecoveryResult> {
    if (typeof this.bindings.prepare_rotate_recovery !== 'function') {
      return Promise.reject(
        new ZvCryptoError('UNSUPPORTED_OPERATION', '当前 WASM 模块未导出 prepare_rotate_recovery'),
      );
    }
    return this.callJson(this.bindings.prepare_rotate_recovery, {
      user_id: params.userId,
      vault_key_b64: params.vaultKeyB64,
      auth_verifier: params.authVerifier,
    });
  }

  encryptRecord(req: EncryptRecordRequest): Promise<CipherEnvelope> {
    return this.callJson(this.bindings.encrypt_record, req);
  }

  decryptRecord<T extends VaultItem | Folder>(
    req: DecryptRecordRequest,
  ): Promise<T> {
    return this.callJson(this.bindings.decrypt_record, req);
  }

  totpGenerate(params: {
    input: string;
    unixSecs?: number;
  }): Promise<TotpCode> {
    return this.callJson(this.bindings.totp_generate, {
      input: params.input,
      ...(params.unixSecs !== undefined ? { unix_secs: params.unixSecs } : {}),
    });
  }

  totpParseUri(uri: string): Promise<TotpConfig> {
    return this.callRawParseJson(this.bindings.totp_parse_uri, uri);
  }

  totpBuildUri(config: TotpConfig): Promise<string> {
    return this.callJsonReturnRaw(this.bindings.totp_build_uri, config);
  }

  async generatePassword(options?: Partial<PasswordOptions>): Promise<string> {
    const res = await this.callJson<{ password: string }>(
      this.bindings.generate_password,
      options ?? {},
    );
    return res.password;
  }

  generatePassphrase(
    options?: Partial<PassphraseOptions>,
  ): Promise<PassphraseResult> {
    return this.callJson(this.bindings.generate_passphrase, options ?? {});
  }

  auditVault(params: {
    items: VaultItem[];
    currentYear: number;
    currentMonth: number;
  }): Promise<AuditReport> {
    return this.callJson(this.bindings.audit_vault, {
      items: params.items,
      current_year: params.currentYear,
      current_month: params.currentMonth,
    });
  }

  async matchUri(params: {
    storedUri: string;
    targetUrl: string;
    matchMode?: UriMatchMode;
  }): Promise<boolean> {
    const res = await this.callJson<{ matched: boolean }>(
      this.bindings.match_uri,
      {
        stored_uri: params.storedUri,
        target_url: params.targetUrl,
        ...(params.matchMode ? { match_mode: params.matchMode } : {}),
      },
    );
    return res.matched;
  }

  findMatchingItems(params: {
    items: VaultItem[];
    targetUrl: string;
  }): Promise<VaultItem[]> {
    return this.callJson(this.bindings.find_matching_items, {
      items: params.items,
      target_url: params.targetUrl,
    });
  }

  exportZvbak(params: {
    data: VaultExportData;
    backupPassword: string;
    kdf?: KdfParams;
  }): Promise<string> {
    return this.callJsonReturnRaw(this.bindings.export_zvbak, {
      data: params.data,
      backup_password: params.backupPassword,
      ...(params.kdf ? { kdf: params.kdf } : {}),
    });
  }

  importZvbak(params: {
    zvbakJson: string;
    backupPassword: string;
  }): Promise<VaultExportData> {
    return this.callJson(this.bindings.import_zvbak, {
      zvbak_json: params.zvbakJson,
      backup_password: params.backupPassword,
    });
  }

  exportBitwardenJson(data: VaultExportData): Promise<string> {
    return this.callJsonReturnRaw(this.bindings.export_bitwarden_json, data);
  }

  importBitwardenJson(jsonStr: string): Promise<VaultExportData> {
    return this.callRawParseJson(this.bindings.import_bitwarden_json, jsonStr);
  }

  importCsv(csvStr: string): Promise<VaultExportData> {
    return this.callRawParseJson(this.bindings.import_csv, csvStr);
  }
}
