import { ApiError } from '../errors.js';
import { decodeBase64Url, encodeBase64Url } from './encoding.js';
import { validateUuid } from './validation.js';

const encoder = new TextEncoder();
const decoder = new TextDecoder();

/** 时钟偏移容忍窗口（15 秒，对齐 crates/zv-server/src/auth/jwt.rs） */
const JWT_LEEWAY_SECS = 15;

interface JwtHeader {
  alg?: unknown;
  typ?: unknown;
}

interface AccessClaims {
  sub: string;
  dev: string;
  iat: number;
  exp: number;
  jti: string;
}

async function importHmacKey(
  secret: Uint8Array,
  usages: ('sign' | 'verify')[],
): Promise<CryptoKey> {
  const copy = new Uint8Array(secret.byteLength);
  copy.set(secret);
  return crypto.subtle.importKey(
    'raw',
    copy.buffer,
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    usages,
  );
}

/**
 * 签发短效 HS256 Access JWT（包含 sub=user_id, dev=device_id, iat, exp, jti）
 */
export async function issueAccessJwt(
  secret: Uint8Array,
  userId: string,
  deviceId: string,
  ttlSecs: number,
  nowSecs = Math.floor(Date.now() / 1000),
): Promise<{ token: string; expiresIn: number; exp: number }> {
  const effectiveTtl = Math.max(60, Math.trunc(ttlSecs));
  const iat = Math.max(0, Math.floor(nowSecs));
  const exp = iat + effectiveTtl;

  const headerPart = encodeBase64Url(encoder.encode(JSON.stringify({ alg: 'HS256', typ: 'JWT' })));
  const claims: AccessClaims = {
    sub: userId,
    dev: deviceId,
    iat,
    exp,
    jti: crypto.randomUUID(),
  };
  const payloadPart = encodeBase64Url(encoder.encode(JSON.stringify(claims)));
  const signingInput = `${headerPart}.${payloadPart}`;

  const key = await importHmacKey(secret, ['sign']);
  const sig = await crypto.subtle.sign('HMAC', key, encoder.encode(signingInput));
  const sigPart = encodeBase64Url(new Uint8Array(sig));

  return {
    token: `${signingInput}.${sigPart}`,
    expiresIn: effectiveTtl,
    exp,
  };
}

/**
 * 严格验签并解析 Access JWT：
 * - 强制要求 header.alg === 'HS256'（拒绝 alg: none 或算法混淆）
 * - 使用 WebCrypto HMAC-SHA256 常量时间 verify
 * - 校验 exp / iat / sub(UUID) / dev(UUID)
 */
export async function verifyAccessJwt(
  secret: Uint8Array,
  token: string,
  nowSecs = Math.floor(Date.now() / 1000),
): Promise<{ userId: string; deviceId: string; exp: number }> {
  const trimmed = token.trim();
  const segments = trimmed.split('.');
  if (segments.length !== 3) {
    throw ApiError.unauthorized('INVALID_TOKEN', '访问令牌无效或已过期');
  }

  const [headerB64, payloadB64, sigB64] = segments as [string, string, string];
  const headerBytes = decodeBase64Url(headerB64);
  const payloadBytes = decodeBase64Url(payloadB64);
  const sigBytes = decodeBase64Url(sigB64);
  if (!headerBytes || !payloadBytes || !sigBytes || sigBytes.byteLength !== 32) {
    throw ApiError.unauthorized('INVALID_TOKEN', '访问令牌无效或已过期');
  }

  let header: JwtHeader;
  try {
    header = JSON.parse(decoder.decode(headerBytes)) as JwtHeader;
  } catch {
    throw ApiError.unauthorized('INVALID_TOKEN', '访问令牌无效或已过期');
  }

  if (!header || header.alg !== 'HS256' || (header.typ !== undefined && header.typ !== 'JWT')) {
    throw ApiError.unauthorized('INVALID_TOKEN', '访问令牌算法不被支持');
  }

  const key = await importHmacKey(secret, ['verify']);
  const sigCopy = new Uint8Array(sigBytes.byteLength);
  sigCopy.set(sigBytes);
  const validSig = await crypto.subtle.verify(
    'HMAC',
    key,
    sigCopy.buffer,
    encoder.encode(`${headerB64}.${payloadB64}`),
  );
  if (!validSig) {
    throw ApiError.unauthorized('INVALID_TOKEN', '访问令牌无效或已过期');
  }

  let claims: Record<string, unknown>;
  try {
    claims = JSON.parse(decoder.decode(payloadBytes)) as Record<string, unknown>;
  } catch {
    throw ApiError.unauthorized('INVALID_TOKEN', '访问令牌无效或已过期');
  }

  if (
    !claims ||
    typeof claims.exp !== 'number' ||
    !Number.isSafeInteger(claims.exp) ||
    typeof claims.iat !== 'number' ||
    !Number.isSafeInteger(claims.iat) ||
    claims.iat < 0 ||
    claims.iat > nowSecs + JWT_LEEWAY_SECS ||
    claims.exp <= claims.iat
  ) {
    throw ApiError.unauthorized('INVALID_TOKEN', '访问令牌时间声明无效');
  }

  if (nowSecs > claims.exp + JWT_LEEWAY_SECS) {
    throw ApiError.unauthorized('INVALID_TOKEN', '访问令牌无效或已过期');
  }
  if (typeof claims.nbf === 'number' && nowSecs + JWT_LEEWAY_SECS < claims.nbf) {
    throw ApiError.unauthorized('INVALID_TOKEN', '访问令牌尚未生效');
  }

  let userId: string;
  let deviceId: string;
  try {
    userId = validateUuid(claims.sub, 'INVALID_TOKEN', '访问令牌主体格式非法');
    deviceId = validateUuid(claims.dev, 'INVALID_TOKEN', '访问令牌设备标识非法');
    validateUuid(claims.jti, 'INVALID_TOKEN', '访问令牌标识非法');
  } catch {
    throw ApiError.unauthorized('INVALID_TOKEN', '访问令牌声明格式非法');
  }

  return {
    userId,
    deviceId,
    exp: Math.trunc(claims.exp),
  };
}
