import { ApiError } from '../errors.js';

export interface RateLimiter {
  checkAuth(bucket: string, clientIp: string, subject?: string, limitPerMin?: number): void;
}

const WINDOW_MS = 60_000;
const MAX_TRACKED_KEYS = 10_000;

/**
 * 轻量级滑动窗口限流器（单 Worker Isolate 内存级防刷；生产建议叠加 Cloudflare WAF Rate Limiting 规则实现全局强限流）
 */
export class InMemorySlidingWindowRateLimiter implements RateLimiter {
  private readonly ipBuckets = new Map<string, number[]>();
  private readonly subjectBuckets = new Map<string, number[]>();
  private readonly defaultLimitPerMin: number;

  constructor(defaultLimitPerMin = 30) {
    this.defaultLimitPerMin = Math.max(1, defaultLimitPerMin);
  }

  checkAuth(bucket: string, clientIp: string, subject?: string, limitPerMin?: number): void {
    const limit = Math.max(1, limitPerMin ?? this.defaultLimitPerMin);
    const now = Date.now();
    this.hit(this.ipBuckets, `${bucket}:${clientIp}`, limit, now);
    if (subject) {
      this.hit(this.subjectBuckets, `${bucket}:${subject}`, limit, now);
    }
  }

  private hit(buckets: Map<string, number[]>, key: string, limit: number, now: number): void {
    const cutoff = now - WINDOW_MS;
    if (buckets.size >= MAX_TRACKED_KEYS && !buckets.has(key)) {
      // Map 按最近访问时间排序，过期键集中在开头。
      for (const [oldKey, attempts] of buckets) {
        if ((attempts.at(-1) ?? 0) > cutoff) break;
        buckets.delete(oldKey);
      }
      if (buckets.size >= MAX_TRACKED_KEYS) {
        throw ApiError.tooManyRequests(60, '请求过于频繁，请稍后重试');
      }
    }
    const entries = (buckets.get(key) ?? []).filter((ts) => ts > cutoff);

    if (entries.length >= limit) {
      const oldest = entries[0] ?? now;
      const retryAfterSecs = Math.max(1, Math.ceil((oldest + WINDOW_MS - now) / 1000));
      throw ApiError.tooManyRequests(retryAfterSecs, '请求过于频繁，请稍后重试');
    }

    entries.push(now);
    buckets.delete(key);
    buckets.set(key, entries);
  }
}

/**
 * 将 IPv6 非回环地址归并至 `/64` 前缀，防止单子网海量地址池绕过按 IP 限流
 */
export function normalizeRateLimitIp(rawIp: string): string {
  const ip = rawIp.trim().toLowerCase();
  if (!ip) {
    return 'unknown';
  }
  // IPv4 直接返回
  if (!ip.includes(':')) {
    return ip;
  }
  if (ip === '::1') {
    return '::1';
  }
  // IPv4-mapped IPv6 (::ffff:1.2.3.4)
  const v4Mapped = ip.match(/^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/);
  if (v4Mapped) {
    return v4Mapped[1]!;
  }

  // 展开 IPv6 并取前 4 组（/64 前缀）
  const expanded = expandIpv6(ip);
  if (!expanded) {
    return ip;
  }
  return `${expanded.slice(0, 4).join(':')}::/64`;
}

function expandIpv6(ip: string): string[] | null {
  const parts = ip.split('::');
  if (parts.length > 2) {
    return null;
  }
  const left = parts[0] ? parts[0].split(':').filter(Boolean) : [];
  const right = parts[1] ? parts[1].split(':').filter(Boolean) : [];
  const missing = 8 - (left.length + right.length);
  if (missing < 0) {
    return null;
  }
  const full = [...left, ...Array<string>(missing).fill('0'), ...right];
  if (full.length !== 8) {
    return null;
  }
  for (const group of full) {
    if (!/^[0-9a-f]{1,4}$/.test(group)) {
      return null;
    }
  }
  return full.map((g) => g.replace(/^0+(?=[0-9a-f])/, ''));
}

/**
 * 仅从 Cloudflare 边缘可信头 `CF-Connecting-IP` 提取客户端 IP（绝不盲信可伪造的 X-Forwarded-For）
 */
export function extractClientIp(request: Request): string {
  const cfIp = request.headers.get('CF-Connecting-IP');
  if (cfIp && cfIp.trim().length > 0) {
    return normalizeRateLimitIp(cfIp);
  }
  return '127.0.0.1';
}
