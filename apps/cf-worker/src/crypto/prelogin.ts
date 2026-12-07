import { encodeBase64Url } from './encoding.js';

const PRELOGIN_DOMAIN = 'zerovault-v1-prelogin-salt|';
const encoder = new TextEncoder();

/**
 * 为未知邮箱生成确定性伪 Salt：
 * HMAC-SHA256(ZV_PRELOGIN_PEPPER, "zerovault-v1-prelogin-salt|" || canonical_email) -> Base64url 无填充
 *
 * 与 crates/zv-server/src/auth/prelogin.rs 字节级完全一致，防止账号枚举。
 */
export async function computePseudoSalt(
  pepper: Uint8Array,
  canonicalEmail: string,
): Promise<string> {
  const keyBytes = new Uint8Array(pepper.byteLength);
  keyBytes.set(pepper);
  const key = await crypto.subtle.importKey(
    'raw',
    keyBytes.buffer,
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const msg = encoder.encode(`${PRELOGIN_DOMAIN}${canonicalEmail}`);
  const sig = await crypto.subtle.sign('HMAC', key, msg);
  return encodeBase64Url(new Uint8Array(sig));
}
