/**
 * 剪贴板敏感内容 SHA-256 摘要与常量时间比对工具
 *
 * 安全原则：后台状态与 chrome.storage.session 仅保存 SHA-256 摘要，
 * 绝不持久保存任何剪贴板明文。
 */

const SHA256_HEX_PATTERN = /^[0-9a-f]{64}$/;

export function isValidSha256Hex(value: unknown): value is string {
  return typeof value === 'string' && SHA256_HEX_PATTERN.test(value);
}

/**
 * 计算 UTF-8 文本的 SHA-256 小写十六进制摘要（64 字符）
 */
export async function sha256Hex(text: string): Promise<string> {
  const bytes = new TextEncoder().encode(text);
  const digest = await globalThis.crypto.subtle.digest('SHA-256', bytes);
  const arr = new Uint8Array(digest);
  let hex = '';
  for (let i = 0; i < arr.length; i += 1) {
    hex += arr[i]!.toString(16).padStart(2, '0');
  }
  return hex;
}

/**
 * 常量时间十六进制字符串比对，避免短路比较泄露时序信息
 */
export function constantTimeEqualHex(a: string, b: string): boolean {
  const normA = a.toLowerCase();
  const normB = b.toLowerCase();
  const maxLen = Math.max(normA.length, normB.length);
  let diff = normA.length ^ normB.length;
  for (let i = 0; i < maxLen; i += 1) {
    const codeA = i < normA.length ? normA.charCodeAt(i) : 0;
    const codeB = i < normB.length ? normB.charCodeAt(i) : 0;
    diff |= codeA ^ codeB;
  }
  return diff === 0 && normA.length > 0;
}
