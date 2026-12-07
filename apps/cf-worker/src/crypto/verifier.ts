import { ApiError } from '../errors.js';
import {
  decodeBase64Url,
  encodeBase64Url,
  randomBytes,
  sha256Hex,
  timingSafeEqualBytes,
} from './encoding.js';
import { decodeVerifierBytes } from './validation.js';

const PBKDF2_SCHEME = 'pbkdf2-sha256';
const PBKDF2_SALT_LEN = 32;
const PBKDF2_DK_LEN = 32;
const MAX_ALLOWED_ITERATIONS = 100_000;

/** 固定 32 字节假盐（仅用于未知邮箱时序均衡，绝不匹配任何真实用户） */
const DUMMY_SALT = new Uint8Array(PBKDF2_SALT_LEN).fill(0x5a);
const DUMMY_DK = new Uint8Array(PBKDF2_DK_LEN).fill(0xa5);

async function derivePbkdf2Sha256(
  rawVerifier: Uint8Array,
  salt: Uint8Array,
  iterations: number,
): Promise<Uint8Array> {
  const keyCopy = new Uint8Array(rawVerifier.byteLength);
  keyCopy.set(rawVerifier);
  const saltCopy = new Uint8Array(salt.byteLength);
  saltCopy.set(salt);

  const keyMaterial = await crypto.subtle.importKey(
    'raw',
    keyCopy.buffer,
    { name: 'PBKDF2' },
    false,
    ['deriveBits'],
  );

  const derived = await crypto.subtle.deriveBits(
    {
      name: 'PBKDF2',
      hash: 'SHA-256',
      salt: saltCopy.buffer,
      iterations,
    },
    keyMaterial,
    PBKDF2_DK_LEN * 8,
  );

  return new Uint8Array(derived);
}

/**
 * 服务端使用 WebCrypto 原生 PBKDF2-SHA256 二次加盐哈希：
 * - 客户端通过本地 KDF 和 HKDF-SHA256 派生 256 位认证凭证
 * - 输出版本化存储格式：`pbkdf2-sha256$<iterations>$<salt_b64u>$<dk_b64u>`
 */
export async function hashServerVerifier(
  verifierB64: string,
  iterations = MAX_ALLOWED_ITERATIONS,
): Promise<string> {
  const raw = decodeVerifierBytes(verifierB64);
  const salt = randomBytes(PBKDF2_SALT_LEN);
  const dk = await derivePbkdf2Sha256(raw, salt, iterations);
  return `${PBKDF2_SCHEME}$${iterations}$${encodeBase64Url(salt)}$${encodeBase64Url(dk)}`;
}

/**
 * 常量时间校验客户端提交的 verifier 与服务端版本化 PBKDF2-SHA256 存储哈希
 */
export async function verifyServerVerifier(
  verifierB64: string,
  storedHash: string,
): Promise<boolean> {
  const raw = decodeVerifierBytes(verifierB64);
  const parts = storedHash.split('$');
  if (parts.length !== 4 || parts[0] !== PBKDF2_SCHEME) {
    throw ApiError.internal('stored verifier hash format invalid');
  }
  const iterations = Number.parseInt(parts[1]!, 10);
  if (!Number.isInteger(iterations) || iterations < 1 || iterations > MAX_ALLOWED_ITERATIONS) {
    throw ApiError.internal('stored verifier hash iterations invalid');
  }
  const salt = decodeBase64Url(parts[2]!);
  const expectedDk = decodeBase64Url(parts[3]!);
  if (salt?.byteLength !== PBKDF2_SALT_LEN || expectedDk?.byteLength !== PBKDF2_DK_LEN) {
    throw ApiError.internal('stored verifier hash encoding invalid');
  }

  const actualDk = await derivePbkdf2Sha256(raw, salt, iterations);
  return timingSafeEqualBytes(actualDk, expectedDk);
}

/**
 * 未知邮箱防枚举恒时假校验：执行完整一次 PBKDF2-SHA256 派生与常量时间比较，消除时序侧信道
 */
export async function verifyDummyVerifier(
  verifierB64: string,
  iterations = MAX_ALLOWED_ITERATIONS,
): Promise<void> {
  const raw = decodeVerifierBytes(verifierB64);
  const actualDk = await derivePbkdf2Sha256(raw, DUMMY_SALT, iterations);
  timingSafeEqualBytes(actualDk, DUMMY_DK);
}

/**
 * 生成 256-bit 随机 Refresh Token 及对应的 SHA-256 hex 存储摘要（数据库中绝不存明文）
 */
export async function generateRefreshToken(): Promise<{ raw: string; hash: string }> {
  const raw = encodeBase64Url(randomBytes(32));
  const hash = await hashRefreshToken(raw);
  return { raw, hash };
}

/**
 * 计算 Refresh Token 的 SHA-256 小写 hex 摘要
 */
export async function hashRefreshToken(rawToken: string): Promise<string> {
  return sha256Hex(rawToken.trim());
}
