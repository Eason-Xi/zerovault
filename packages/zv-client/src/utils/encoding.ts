const B64_URL_CHARS =
  'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';

const B64_LOOKUP = new Int16Array(128).fill(-1);
for (let i = 0; i < B64_URL_CHARS.length; i++) {
  B64_LOOKUP[B64_URL_CHARS.charCodeAt(i)] = i;
}

/** 将字节数组编码为 RFC 4648 §5 Base64url（无填充） */
export function bytesToBase64Url(bytes: Uint8Array): string {
  let out = '';
  let i = 0;
  for (; i + 2 < bytes.length; i += 3) {
    const n = (bytes[i]! << 16) | (bytes[i + 1]! << 8) | bytes[i + 2]!;
    out +=
      B64_URL_CHARS[(n >>> 18) & 63]! +
      B64_URL_CHARS[(n >>> 12) & 63]! +
      B64_URL_CHARS[(n >>> 6) & 63]! +
      B64_URL_CHARS[n & 63]!;
  }
  const rem = bytes.length - i;
  if (rem === 1) {
    const n = bytes[i]!;
    out += B64_URL_CHARS[(n >>> 2) & 63]! + B64_URL_CHARS[(n << 4) & 63]!;
  } else if (rem === 2) {
    const n = (bytes[i]! << 8) | bytes[i + 1]!;
    out +=
      B64_URL_CHARS[(n >>> 10) & 63]! +
      B64_URL_CHARS[(n >>> 4) & 63]! +
      B64_URL_CHARS[(n << 2) & 63]!;
  }
  return out;
}

/** 解码 Base64url（无填充）字符串为字节数组 */
export function base64UrlToBytes(input: string): Uint8Array {
  const clean = input.trim().replace(/=+$/, '');
  if (clean.length === 0) {
    return new Uint8Array(0);
  }
  if (clean.length % 4 === 1) {
    throw new Error('Base64url 字符串长度非法');
  }
  const outLen = Math.floor((clean.length * 3) / 4);
  const out = new Uint8Array(outLen);
  let outIdx = 0;

  for (let i = 0; i < clean.length; i += 4) {
    const c0 = clean.charCodeAt(i);
    const c1 = clean.charCodeAt(i + 1);
    const c2 = i + 2 < clean.length ? clean.charCodeAt(i + 2) : -1;
    const c3 = i + 3 < clean.length ? clean.charCodeAt(i + 3) : -1;

    const v0 = c0 < 128 ? B64_LOOKUP[c0]! : -1;
    const v1 = c1 < 128 ? B64_LOOKUP[c1]! : -1;
    const v2 = c2 === -1 ? 0 : c2 < 128 ? B64_LOOKUP[c2]! : -1;
    const v3 = c3 === -1 ? 0 : c3 < 128 ? B64_LOOKUP[c3]! : -1;

    if (v0 < 0 || v1 < 0 || v2 < 0 || v3 < 0) {
      throw new Error('Base64url 包含非法字符');
    }

    const n = (v0 << 18) | (v1 << 12) | (v2 << 6) | v3;
    out[outIdx++] = (n >>> 16) & 0xff;
    if (c2 !== -1 && outIdx < outLen) {
      out[outIdx++] = (n >>> 8) & 0xff;
    }
    if (c3 !== -1 && outIdx < outLen) {
      out[outIdx++] = n & 0xff;
    }
  }
  return out;
}

export function hexToBytes(hex: string): Uint8Array {
  const clean = hex.trim();
  if (clean.length % 2 !== 0) {
    throw new Error('Hex 字符串长度必须为偶数');
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    const byte = Number.parseInt(clean.slice(i * 2, i * 2 + 2), 16);
    if (Number.isNaN(byte)) {
      throw new Error('Hex 字符串包含非法字符');
    }
    out[i] = byte;
  }
  return out;
}

export function bytesToHex(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i]!.toString(16).padStart(2, '0');
  }
  return out;
}

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

/** 将字节数组编码为标准 Base32（无填充，仅用于测试向量校验等工具） */
export function bytesToBase32(bytes: Uint8Array): string {
  let out = '';
  let buffer = 0;
  let bits = 0;
  for (let i = 0; i < bytes.length; i++) {
    buffer = (buffer << 8) | bytes[i]!;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      out += BASE32_ALPHABET[(buffer >>> bits) & 0x1f]!;
    }
  }
  if (bits > 0) {
    out += BASE32_ALPHABET[(buffer << (5 - bits)) & 0x1f]!;
  }
  return out;
}

/** 覆写清零敏感字节数组 */
export function zeroizeBytes(bytes: Uint8Array | null | undefined): void {
  if (bytes) {
    bytes.fill(0);
  }
}

/** 生成标准 UUID v4 */
export function generateUuid(): string {
  if (typeof globalThis.crypto?.randomUUID === 'function') {
    return globalThis.crypto.randomUUID();
  }
  const bytes = new Uint8Array(16);
  globalThis.crypto.getRandomValues(bytes);
  bytes[6] = (bytes[6]! & 0x0f) | 0x40;
  bytes[8] = (bytes[8]! & 0x3f) | 0x80;
  const hex = bytesToHex(bytes);
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

/** 规范化邮箱地址（与服务端 canonicalize_email 保持一致） */
export function canonicalizeEmail(email: string): string {
  return email.trim().toLowerCase();
}
