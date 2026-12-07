import type { Folder, RecordScope, VaultItem } from './models.js';

/** Argon2id KDF 参数配置（与服务端 zv-core 共享） */
export interface KdfParams {
  algorithm: 'argon2id';
  version: number;
  m_cost_kib: number;
  t_cost: number;
  p_cost: number;
}

/** 生产环境默认 Argon2id KDF 参数 */
export const DEFAULT_PRODUCTION_KDF: KdfParams = {
  algorithm: 'argon2id',
  version: 19,
  m_cost_kib: 65_536,
  t_cost: 3,
  p_cost: 1,
};

/** 版本化 XChaCha20-Poly1305 AEAD 密文信封（Base64url 无填充） */
export interface CipherEnvelope {
  v: number;
  alg: string;
  nonce: string;
  ct: string;
}

/** 提交至服务端的零知识注册资料 */
export interface RegistrationBundle {
  user_id: string;
  email: string;
  kdf: KdfParams;
  kdf_salt: string;
  auth_verifier: string;
  recovery_auth_verifier: string;
  master_wrapped_vault_key: CipherEnvelope;
  recovery_wrapped_vault_key: CipherEnvelope;
}

/** prepareRegister 返回结果 */
export interface PrepareRegisterResult {
  bundle: RegistrationBundle;
  vault_key_b64: string;
  recovery_key_formatted: string;
}

/** deriveLoginKeys 返回结果 */
export interface LoginKeyMaterial {
  auth_verifier: string;
  master_wrap_key_b64: string;
}

/** 改密重封装载荷 */
export interface PasswordRotationPayload {
  old_auth_verifier: string;
  new_kdf: KdfParams;
  new_kdf_salt: string;
  new_auth_verifier: string;
  new_master_wrapped_vault_key: CipherEnvelope;
}

/** deriveRecoveryKeys 返回结果 */
export interface RecoveryKeyMaterial {
  recovery_auth_verifier: string;
  recovery_wrap_key_b64: string;
}

/** 恢复码重置主密码载荷 */
export interface RecoveryResetPayload {
  recovery_auth_verifier: string;
  new_kdf: KdfParams;
  new_kdf_salt: string;
  new_auth_verifier: string;
  new_master_wrapped_vault_key: CipherEnvelope;
  new_recovery_auth_verifier?: string | null;
  new_recovery_wrapped_vault_key?: CipherEnvelope | null;
}

/** prepareRecoveryComplete 返回结果 */
export interface PrepareRecoveryCompleteResult {
  payload: RecoveryResetPayload;
  vault_key_b64: string;
  new_recovery_key_formatted?: string;
}

/** 独立轮换恢复码载荷 */
export interface RecoveryRotationPayload {
  auth_verifier: string;
  new_recovery_auth_verifier: string;
  new_recovery_wrapped_vault_key: CipherEnvelope;
}

/** prepareRotateRecovery 返回结果 */
export interface PrepareRotateRecoveryResult {
  payload: RecoveryRotationPayload;
  recovery_key_formatted: string;
}

/** 加密单条密码库记录参数 */
export interface EncryptRecordRequest {
  vault_key_b64: string;
  user_id: string;
  record_id: string;
  record_scope: RecordScope;
  data: VaultItem | Folder;
}

/** 解密单条密码库记录参数 */
export interface DecryptRecordRequest {
  vault_key_b64: string;
  user_id: string;
  record_id: string;
  record_scope: RecordScope;
  envelope: CipherEnvelope;
}

/** TOTP 摘要算法 */
export type TotpAlgorithm = 'sha1' | 'sha256' | 'sha512';

/** TOTP 配置参数 */
export interface TotpConfig {
  secret_b32: string;
  algorithm: TotpAlgorithm;
  digits: number;
  period: number;
  issuer?: string | null;
  account_name?: string | null;
}

/** TOTP 实时动态码生成结果 */
export interface TotpCode {
  code: string;
  period: number;
  remaining_seconds: number;
  counter: number;
}

/** 随机强密码生成选项 */
export interface PasswordOptions {
  length: number;
  uppercase: boolean;
  lowercase: boolean;
  digits: boolean;
  symbols: boolean;
  exclude_ambiguous: boolean;
  require_each_selected: boolean;
}

export const DEFAULT_PASSWORD_OPTIONS: PasswordOptions = {
  length: 20,
  uppercase: true,
  lowercase: true,
  digits: true,
  symbols: true,
  exclude_ambiguous: false,
  require_each_selected: true,
};

/** 助记词生成选项 */
export interface PassphraseOptions {
  words: number;
  separator: string;
  capitalize: boolean;
  include_number: boolean;
}

export const DEFAULT_PASSPHRASE_OPTIONS: PassphraseOptions = {
  words: 6,
  separator: '-',
  capitalize: false,
  include_number: false,
};

/** 助记词生成结果 */
export interface PassphraseResult {
  passphrase: string;
  entropy_bits: number;
}

/** 弱密码审计命中项 */
export interface WeakPasswordFinding {
  item_id: string;
  item_name: string;
  entropy_bits: number;
  reason: string;
}

/** 重复密码审计分组 */
export interface ReusedPasswordGroup {
  count: number;
  item_ids: string[];
  item_names: string[];
}

/** 银行卡过期或临期告警 */
export interface CardExpiryFinding {
  item_id: string;
  item_name: string;
  exp_month: number;
  exp_year: number;
}

/** 本地安全审计完整报告 */
export interface AuditReport {
  total_active_items: number;
  login_count: number;
  weak_passwords: WeakPasswordFinding[];
  reused_groups: ReusedPasswordGroup[];
  expired_cards: CardExpiryFinding[];
  expiring_soon_cards: CardExpiryFinding[];
  score: number;
}

/** 跨格式导入/导出的统一密码库明文容器 */
export interface VaultExportData {
  exported_at: string;
  folders: Folder[];
  items: VaultItem[];
}
