const BASE64URL_NO_PAD_RE = /^[A-Za-z0-9_-]+$/;
const BASE64URL_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';

/**
 * 将字节数组编码为 Base64url（无填充，RFC 4648 §5）
 */
export function encodeBase64Url(bytes: Uint8Array): string {
  let binary = '';
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    const chunk = bytes.subarray(i, i + chunkSize);
    binary += String.fromCharCode(...chunk);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/**
 * 严格解码 Base64url 无填充字符串（拒绝填充 '='、非字母表字符及非规范尾比特）
 */
export function decodeBase64Url(input: string): Uint8Array | null {
  const trimmed = input.trim();
  if (!trimmed || !BASE64URL_NO_PAD_RE.test(trimmed)) {
    return null;
  }
  const mod = trimmed.length % 4;
  if (mod === 1) {
    return null;
  }
  // 校验末尾未使用的比特，避免重新编码整段密文。
  const tail = BASE64URL_ALPHABET.indexOf(trimmed.at(-1)!);
  if ((mod === 2 && (tail & 0b1111) !== 0) || (mod === 3 && (tail & 0b11) !== 0)) {
    return null;
  }
  const padded =
    trimmed.replace(/-/g, '+').replace(/_/g, '/') + (mod === 0 ? '' : '='.repeat(4 - mod));
  try {
    const binary = atob(padded);
    const out = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i += 1) {
      out[i] = binary.charCodeAt(i);
    }
    return out;
  } catch {
    return null;
  }
}

/**
 * 字节数组转小写十六进制字符串
 */
export function bytesToHex(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i += 1) {
    out += bytes[i]!.toString(16).padStart(2, '0');
  }
  return out;
}

/**
 * 计算 SHA-256 摘要（32 字节）
 */
export async function sha256Bytes(data: Uint8Array): Promise<Uint8Array> {
  const copy = new Uint8Array(data.byteLength);
  copy.set(data);
  const digest = await crypto.subtle.digest('SHA-256', copy.buffer);
  return new Uint8Array(digest);
}

/**
 * 计算 UTF-8 字符串的 SHA-256 小写 hex 摘要
 */
export async function sha256Hex(text: string): Promise<string> {
  const digest = await sha256Bytes(new TextEncoder().encode(text));
  return bytesToHex(digest);
}

interface TimingSafeSubtle {
  timingSafeEqual?: (a: ArrayBufferView | ArrayBuffer, b: ArrayBufferView | ArrayBuffer) => boolean;
}

/**
 * 常量时间字节数组比较：
 * - Cloudflare Workers 环境优先使用原生 `crypto.subtle.timingSafeEqual`
 * - 非 Workers 测试环境（如 Bun）退回到无分支恒时 XOR 累加
 */
export function timingSafeEqualBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.byteLength !== b.byteLength) {
    return false;
  }
  const subtle = crypto.subtle as unknown as TimingSafeSubtle;
  if (typeof subtle.timingSafeEqual === 'function') {
    return subtle.timingSafeEqual(a, b);
  }
  let diff = 0;
  for (let i = 0; i < a.byteLength; i += 1) {
    diff |= a[i]! ^ b[i]!;
  }
  return diff === 0;
}

/**
 * 任意长度秘密的长度无关常量时间比较（先做 SHA-256 摘要再恒时比较，消除长度侧信道）
 */
export async function constantTimeSecretEqual(
  expected: Uint8Array,
  provided: Uint8Array,
): Promise<boolean> {
  const [hExp, hPro] = await Promise.all([sha256Bytes(expected), sha256Bytes(provided)]);
  return timingSafeEqualBytes(hExp, hPro);
}

/**
 * 生成指定字节数的密码学安全随机字节
 */
export function randomBytes(length: number): Uint8Array {
  const buf = new Uint8Array(length);
  crypto.getRandomValues(buf);
  return buf;
}
