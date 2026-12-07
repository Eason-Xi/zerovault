import { ApiError } from '../errors.js';
import type { CipherEnvelope, KdfParams, RecordScope } from '../types.js';
import { decodeBase64Url } from './encoding.js';

/** 密钥/Verifier 统一长度（256-bit = 32 字节） */
export const KEY_LEN = 32;
/** XChaCha20-Poly1305 Nonce 固定长度（192-bit = 24 字节） */
export const NONCE_LEN = 24;
/** Poly1305 认证标签长度（128-bit = 16 字节） */
export const TAG_LEN = 16;
/** 封装 VaultKey 密文固定长度（32B key + 16B tag = 48 字节） */
export const WRAPPED_KEY_CT_LEN = KEY_LEN + TAG_LEN;
/** 单条同步记录最大密文字节数（256 KiB） */
export const MAX_RECORD_CT_LEN = 256 * 1024;
/** 单次同步批量最大记录数 */
export const MAX_SYNC_BATCH = 1000;

/** 生产环境 Argon2id 强制安全边界（对齐 CRYPTO_SPEC §2.1） */
export const PROD_MIN_M_COST_KIB = 65_536;
export const PROD_MAX_M_COST_KIB = 262_144;
export const PROD_MIN_T_COST = 3;
export const PROD_MAX_T_COST = 10;
export const PROD_MIN_P_COST = 1;
export const PROD_MAX_P_COST = 4;
export const PROD_MAX_WORK_PRODUCT = 1_048_576;

export const ENVELOPE_VERSION = 1;
export const AEAD_ALGORITHM = 'xchacha20poly1305';

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const utf8 = new TextEncoder();

/**
 * 校验并规范化 UUID（统一转小写）
 */
export function validateUuid(raw: unknown, errorCode: string, message: string): string {
  if (typeof raw !== 'string') {
    throw ApiError.badRequest(errorCode, message);
  }
  const trimmed = raw.trim();
  if (!UUID_RE.test(trimmed)) {
    throw ApiError.badRequest(errorCode, message);
  }
  return trimmed.toLowerCase();
}

/**
 * 严格规范化并校验邮箱地址（与 crates/zv-core/src/crypto/keys.rs `canonicalize_email` 逐条一致）
 */
export function canonicalizeEmail(raw: unknown): string {
  if (typeof raw !== 'string') {
    throw ApiError.badRequest('INVALID_EMAIL', '邮箱格式非法');
  }
  const normalized = raw.replace(/^\p{White_Space}+|\p{White_Space}+$/gu, '').toLowerCase();
  if (normalized.length === 0 || utf8.encode(normalized).byteLength > 254 ||
      /[\p{Control}\p{White_Space}\p{Surrogate}]/u.test(normalized)) {
    throw ApiError.badRequest('INVALID_EMAIL', '邮箱格式非法或包含无效字符/超长内容');
  }

  const atIdx = normalized.indexOf('@');
  if (atIdx < 0) {
    throw ApiError.badRequest('INVALID_EMAIL', '邮箱格式非法，必须包含有效的用户名与域名');
  }

  const local = normalized.slice(0, atIdx);
  const domain = normalized.slice(atIdx + 1);

  if (
    local.length === 0 ||
    utf8.encode(local).byteLength > 64 ||
    domain.length === 0 ||
    domain.includes('@') ||
    !domain.includes('.') ||
    domain.startsWith('.') ||
    domain.endsWith('.') ||
    domain.includes('..')
  ) {
    throw ApiError.badRequest('INVALID_EMAIL', '邮箱格式非法，必须包含有效的域名与用户名');
  }

  return normalized;
}

/**
 * 默认生产 KDF 参数（Argon2id v19, 64 MiB, t=3, p=1）
 */
export function defaultProductionKdf(): KdfParams {
  return {
    algorithm: 'argon2id',
    version: 19,
    m_cost_kib: PROD_MIN_M_COST_KIB,
    t_cost: PROD_MIN_T_COST,
    p_cost: PROD_MIN_P_COST,
  };
}

/**
 * 强校验 KdfPolicy::Production（对齐 CRYPTO_SPEC §2.1）
 */
export function validateKdfParams(raw: unknown): KdfParams {
  if (!raw || typeof raw !== 'object') {
    throw ApiError.badRequest('INVALID_KDF_PARAMS', 'KDF 参数格式无效');
  }
  const obj = raw as Record<string, unknown>;
  const algorithm = obj.algorithm;
  const version = obj.version;
  const mCost = obj.m_cost_kib;
  const tCost = obj.t_cost;
  const pCost = obj.p_cost;

  if (algorithm !== 'argon2id') {
    throw ApiError.badRequest(
      'INVALID_KDF_PARAMS',
      '仅支持 argon2id 算法',
    );
  }
  if (version !== 19) {
    throw ApiError.badRequest(
      'INVALID_KDF_PARAMS',
      '仅支持 Argon2 v19 (0x13)',
    );
  }
  if (
    typeof mCost !== 'number' ||
    !Number.isInteger(mCost) ||
    mCost < PROD_MIN_M_COST_KIB ||
    mCost > PROD_MAX_M_COST_KIB
  ) {
    throw ApiError.badRequest(
      'INVALID_KDF_PARAMS',
      `生产环境 m_cost_kib 必须在 ${PROD_MIN_M_COST_KIB}..=${PROD_MAX_M_COST_KIB} KiB 之间`,
    );
  }
  if (
    typeof tCost !== 'number' ||
    !Number.isInteger(tCost) ||
    tCost < PROD_MIN_T_COST ||
    tCost > PROD_MAX_T_COST
  ) {
    throw ApiError.badRequest(
      'INVALID_KDF_PARAMS',
      `生产环境 t_cost 必须在 ${PROD_MIN_T_COST}..=${PROD_MAX_T_COST} 之间`,
    );
  }
  if (
    typeof pCost !== 'number' ||
    !Number.isInteger(pCost) ||
    pCost < PROD_MIN_P_COST ||
    pCost > PROD_MAX_P_COST
  ) {
    throw ApiError.badRequest(
      'INVALID_KDF_PARAMS',
      `生产环境 p_cost 必须在 ${PROD_MIN_P_COST}..=${PROD_MAX_P_COST} 之间`,
    );
  }
  if (mCost * tCost > PROD_MAX_WORK_PRODUCT) {
    throw ApiError.badRequest(
      'INVALID_KDF_PARAMS',
      `生产环境 m_cost_kib * t_cost 工作量乘积 (${mCost * tCost}) 超过安全上限 ${PROD_MAX_WORK_PRODUCT}`,
    );
  }

  return {
    algorithm: 'argon2id',
    version: 19,
    m_cost_kib: mCost,
    t_cost: tCost,
    p_cost: pCost,
  };
}

/**
 * 校验 Base64url 编码的 kdf_salt（解码长度必须在 16..=64 字节）
 */
export function validateKdfSalt(raw: unknown): string {
  if (typeof raw !== 'string') {
    throw ApiError.badRequest('INVALID_KDF_SALT', 'kdf_salt 必须为字符串');
  }
  const bytes = decodeBase64Url(raw);
  if (!bytes) {
    throw ApiError.badRequest('INVALID_KDF_SALT', 'kdf_salt Base64url 解码失败');
  }
  if (bytes.byteLength < 16 || bytes.byteLength > 64) {
    throw ApiError.badRequest(
      'INVALID_KDF_SALT',
      `kdf_salt 长度必须在 16..=64 字节之间，当前为 ${bytes.byteLength} 字节`,
    );
  }
  return raw.trim();
}

/**
 * 校验并解码 Base64url 认证凭证（必须恰好 32 字节）
 * 注意：在 login / recover 等端点必须在查库前调用，消除 400 vs 401 账号枚举 Oracle
 */
export function decodeVerifierBytes(raw: unknown): Uint8Array {
  if (typeof raw !== 'string') {
    throw ApiError.badRequest('INVALID_VERIFIER', '认证凭证编码无效');
  }
  const bytes = decodeBase64Url(raw);
  if (!bytes) {
    throw ApiError.badRequest('INVALID_VERIFIER', '认证凭证编码无效');
  }
  if (bytes.byteLength !== KEY_LEN) {
    throw ApiError.badRequest('INVALID_VERIFIER', '认证凭证长度必须为 32 字节');
  }
  return bytes;
}

function decodeEnvelopeCt(raw: unknown): { envelope: CipherEnvelope; ctBytes: Uint8Array } {
  if (!raw || typeof raw !== 'object') {
    throw ApiError.badRequest('INVALID_ENVELOPE', '信封格式无效');
  }
  const obj = raw as Record<string, unknown>;
  if (obj.v !== ENVELOPE_VERSION) {
    throw ApiError.badRequest('INVALID_ENVELOPE', '信封版本不受支持');
  }
  if (obj.alg !== AEAD_ALGORITHM) {
    throw ApiError.badRequest('INVALID_ENVELOPE', '信封算法不受支持');
  }
  if (typeof obj.nonce !== 'string' || typeof obj.ct !== 'string') {
    throw ApiError.badRequest('INVALID_ENVELOPE', '信封 nonce 或 ct 必须为字符串');
  }
  const nonceBytes = decodeBase64Url(obj.nonce);
  if (!nonceBytes || nonceBytes.byteLength !== NONCE_LEN) {
    throw ApiError.badRequest('INVALID_ENVELOPE', '信封 nonce 长度必须为 24 字节');
  }
  const ctBytes = decodeBase64Url(obj.ct);
  if (!ctBytes) {
    throw ApiError.badRequest('INVALID_ENVELOPE', '信封 ct 非法');
  }
  if (ctBytes.byteLength < TAG_LEN) {
    throw ApiError.badRequest('INVALID_ENVELOPE', '信封 ct 长度不足认证标签长度');
  }
  return {
    envelope: {
      v: ENVELOPE_VERSION,
      alg: AEAD_ALGORITHM,
      nonce: obj.nonce.trim(),
      ct: obj.ct.trim(),
    },
    ctBytes,
  };
}

/**
 * 校验封装 32B VaultKey 的密文信封（固定 48 字节）
 */
export function validateWrappedKeyEnvelope(raw: unknown): CipherEnvelope {
  const { envelope, ctBytes } = decodeEnvelopeCt(raw);
  if (ctBytes.byteLength !== WRAPPED_KEY_CT_LEN) {
    throw ApiError.badRequest(
      'INVALID_ENVELOPE',
      `封装密钥信封密文长度必须为 ${WRAPPED_KEY_CT_LEN} 字节，当前为 ${ctBytes.byteLength} 字节`,
    );
  }
  return envelope;
}

/**
 * 校验同步业务记录密文信封（不超过 256 KiB）
 */
export function validateRecordEnvelope(raw: unknown): CipherEnvelope {
  const { envelope, ctBytes } = decodeEnvelopeCt(raw);
  if (ctBytes.byteLength > MAX_RECORD_CT_LEN) {
    throw ApiError.badRequest(
      'ENVELOPE_TOO_LARGE',
      `单条密文信封超过 ${MAX_RECORD_CT_LEN} 字节安全上限`,
    );
  }
  return envelope;
}

export function validateRecordScope(raw: unknown): RecordScope {
  if (raw === 'item' || raw === 'folder') {
    return raw;
  }
  throw ApiError.badRequest('INVALID_JSON', 'record_scope 必须为 item 或 folder');
}

/**
 * 清洗设备名称与平台字段（截断超长字符，避免存储滥用）
 */
export function sanitizeDeviceMeta(
  deviceName: unknown,
  platform: unknown,
): { deviceName: string; platform: string } {
  const cleanName =
    typeof deviceName === 'string' ? [...deviceName.trim()].slice(0, 64).join('') : '';
  const cleanPlatform =
    typeof platform === 'string' ? [...platform.trim()].slice(0, 32).join('') : '';
  return {
    deviceName: cleanName || 'Unknown Device',
    platform: cleanPlatform || 'unknown',
  };
}
