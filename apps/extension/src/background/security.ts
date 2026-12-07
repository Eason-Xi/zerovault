import {
  type CryptoProvider,
  isLoopbackHostname,
  type LoginUri,
  type VaultItem,
} from '@zerovault/client';

export interface ParsedTargetUrl {
  raw: string;
  href: string;
  scheme: 'https:' | 'http:' | 'file:';
  hostname: string;
  origin: string;
}

export interface SenderVerifyResult {
  ok: boolean;
  isExtensionPage: boolean;
  reason?: string;
}

export type TrustedPageUrlResult =
  | {
      ok: true;
      url: string;
      parsed: ParsedTargetUrl;
      frameId: number;
    }
  | {
      ok: false;
      reason: string;
    };

const BLOCKED_SCHEMES = new Set([
  'javascript:',
  'data:',
  'about:',
  'blob:',
  'chrome:',
  'chrome-extension:',
  'edge:',
  'moz-extension:',
  'view-source:',
  'devtools:',
  'vbscript:',
]);

function normalizeExtensionBaseUrl(rawBaseUrl: string): string {
  const trimmed = rawBaseUrl.trim();
  if (!trimmed) return '';
  if (!trimmed.startsWith('chrome-extension://') && !trimmed.startsWith('moz-extension://')) {
    return '';
  }
  if (trimmed.includes('://null')) {
    return '';
  }
  return trimmed.endsWith('/') ? trimmed : `${trimmed}/`;
}

/**
 * 校验消息发送方身份：
 * 1. 必须满足 sender.id === runtimeId
 * 2. 若 requireExtensionPage 为 true，统一基于精确扩展 baseUrl（chrome.runtime.getURL('')）
 *    前缀比对，禁止泛化 moz-extension:// 前缀放行（FIN-06）。
 */
export function assertTrustedSender(
  sender: chrome.runtime.MessageSender,
  runtimeId: string,
  requireExtensionPage: boolean,
  extensionBaseUrl?: string,
): SenderVerifyResult {
  if (!runtimeId || sender.id !== runtimeId) {
    return {
      ok: false,
      isExtensionPage: false,
      reason: 'FORBIDDEN_SENDER_ID',
    };
  }

  const senderUrl = typeof sender.url === 'string' ? sender.url : '';
  const resolvedBaseUrl = normalizeExtensionBaseUrl(
    extensionBaseUrl ??
      (typeof chrome !== 'undefined' && typeof chrome.runtime?.getURL === 'function'
        ? chrome.runtime.getURL('')
        : ''),
  );
  // 若运行环境提供了精确 baseUrl（Chromium / Firefox 均支持 chrome.runtime.getURL('')），
  // 严格只放行该精确前缀；仅在无 chrome 全局的单测回退为精确的 chrome-extension://<runtimeId>/
  const expectedPrefix = resolvedBaseUrl || `chrome-extension://${runtimeId}/`;
  const isExtensionPage = Boolean(senderUrl) && senderUrl.startsWith(expectedPrefix);

  if (requireExtensionPage && !isExtensionPage) {
    return {
      ok: false,
      isExtensionPage: false,
      reason: 'FORBIDDEN_CONTEXT',
    };
  }

  return {
    ok: true,
    isExtensionPage,
  };
}

/**
 * 判断服务端地址是否属于“非 HTTPS 且非本地回环（localhost / 127.0.0.1 / [::1]）”的明文远程地址（FIN-01）
 */
export function isInsecureRemoteHttpUrl(rawUrl?: string | null): boolean {
  if (!rawUrl || typeof rawUrl !== 'string') {
    return false;
  }
  const trimmed = rawUrl.trim();
  if (!trimmed) {
    return false;
  }
  try {
    const parsed = new URL(trimmed);
    return parsed.protocol.toLowerCase() === 'http:' && !isLoopbackHostname(parsed.hostname);
  } catch {
    return false;
  }
}

/**
 * 提取规范化服务端 Origin（protocol + host），非法地址返回 null
 */
export function extractServerOrigin(rawUrl?: string | null): string | null {
  if (!rawUrl || typeof rawUrl !== 'string') {
    return null;
  }
  try {
    const parsed = new URL(rawUrl.trim());
    const proto = parsed.protocol.toLowerCase();
    if (proto !== 'https:' && proto !== 'http:') {
      return null;
    }
    return parsed.origin;
  } catch {
    return null;
  }
}

/**
 * 解析并验证目标页面 URL 安全性（拒绝 javascript: / data: / about: / 扩展内部页等）
 */
export function classifyTargetUrl(
  rawUrl?: string | null,
): { ok: true; parsed: ParsedTargetUrl } | { ok: false; reason: string } {
  if (!rawUrl || typeof rawUrl !== 'string') {
    return { ok: false, reason: 'MISSING_URL' };
  }
  const trimmed = rawUrl.trim();
  if (!trimmed) {
    return { ok: false, reason: 'EMPTY_URL' };
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { ok: false, reason: 'INVALID_URL' };
  }

  const protocol = parsed.protocol.toLowerCase();
  if (BLOCKED_SCHEMES.has(protocol)) {
    return { ok: false, reason: 'UNSAFE_SCHEME' };
  }

  if (protocol !== 'https:' && protocol !== 'http:' && protocol !== 'file:') {
    return { ok: false, reason: 'UNSUPPORTED_SCHEME' };
  }

  if ((protocol === 'https:' || protocol === 'http:') && !parsed.hostname) {
    return { ok: false, reason: 'MISSING_HOST' };
  }

  return {
    ok: true,
    parsed: {
      raw: trimmed,
      href: parsed.href,
      scheme: protocol,
      hostname: parsed.hostname.toLowerCase(),
      origin: parsed.origin,
    },
  };
}

/**
 * 从 Chrome MessageSender 中提取可信页面 URL（绝不读取任何消息体中自报的 URL/hostname！）
 * 同时执行跨源 iframe 防护：非顶层 frame 必须严格同源，或按配置直接拒绝子帧。
 */
export function resolveTrustedPageUrl(
  sender: chrome.runtime.MessageSender,
  options: { requireTopFrame?: boolean } = {},
): TrustedPageUrlResult {
  const tabUrl = sender.tab?.url;
  const classified = classifyTargetUrl(tabUrl);
  if (!classified.ok) {
    return { ok: false, reason: classified.reason };
  }

  const frameId = sender.frameId ?? 0;
  if (frameId !== 0) {
    if (options.requireTopFrame) {
      return { ok: false, reason: 'CROSS_ORIGIN_IFRAME_BLOCKED' };
    }
    if (!sender.url) {
      return { ok: false, reason: 'CROSS_ORIGIN_IFRAME_BLOCKED' };
    }
    let frameUrl: URL;
    try {
      frameUrl = new URL(sender.url);
    } catch {
      return { ok: false, reason: 'CROSS_ORIGIN_IFRAME_BLOCKED' };
    }
    if (frameUrl.origin === 'null' || frameUrl.origin !== classified.parsed.origin) {
      return { ok: false, reason: 'CROSS_ORIGIN_IFRAME_BLOCKED' };
    }
  }

  return {
    ok: true,
    url: classified.parsed.href,
    parsed: classified.parsed,
    frameId,
  };
}

/**
 * HTTPS 降级二次守门与协议安全过滤：
 * - 显式 https:// 凭据或未指定协议的裸域名凭据：严禁匹配 http:// 页面！
 * - file:// 页面：仅允许显式 exact 模式且以 file:// 开头的规则。
 * - 拒绝任何 javascript: / data: / about: / vbscript: 规则。
 */
export function isStoredUriAllowedForTarget(
  loginUri: LoginUri,
  parsedTarget: ParsedTargetUrl,
): boolean {
  const mode = loginUri.match_mode ?? 'domain';
  if (mode === 'never') {
    return false;
  }

  const stored = loginUri.uri.trim();
  if (!stored) {
    return false;
  }

  const lower = stored.toLowerCase();
  if (
    lower.startsWith('javascript:') ||
    lower.startsWith('data:') ||
    lower.startsWith('about:') ||
    lower.startsWith('blob:') ||
    lower.startsWith('vbscript:')
  ) {
    return false;
  }

  // file:// 页面仅在显式 exact 模式且存储 URI 同样为 file:// 时允许
  if (parsedTarget.scheme === 'file:') {
    return mode === 'exact' && lower.startsWith('file://');
  }

  // 存储为 file:// 的凭据不得匹配 http/https 网页
  if (lower.startsWith('file://')) {
    return false;
  }

  // HTTP 页面严格禁止 HTTPS 降级匹配
  if (parsedTarget.scheme === 'http:') {
    if (lower.startsWith('https://')) {
      return false;
    }
    if (mode === 'regex') {
      // 正则模式中若包含 https 要求，阻止匹配 http 页面
      if (/https:/i.test(stored)) {
        return false;
      }
      return true;
    }
    // 非 regex 模式下，仅显式以 http:// 开头的条目才允许匹配 http 页面；裸域名默认受 HTTPS 保护
    return lower.startsWith('http://');
  }

  // 目标为 https://：允许 https://、http://（安全升级）、裸域名及 regex
  return true;
}

/**
 * 复用 zv-wasm (CryptoProvider.findMatchingItems) 执行权威 URI 匹配，并叠加扩展安全守门
 */
export async function findSafeMatchingLogins(
  crypto: CryptoProvider,
  items: VaultItem[],
  targetUrl: string,
): Promise<VaultItem[]> {
  const classified = classifyTargetUrl(targetUrl);
  if (!classified.ok) {
    return [];
  }

  const originalById = new Map<string, VaultItem>();
  const filteredItems: VaultItem[] = [];

  for (const item of items) {
    if (item.deleted_at || item.data.type !== 'login') {
      continue;
    }
    const safeUris = item.data.uris.filter((u) =>
      isStoredUriAllowedForTarget(u, classified.parsed),
    );
    if (safeUris.length === 0) {
      continue;
    }
    originalById.set(item.id, item);
    filteredItems.push({
      ...item,
      data: {
        ...item.data,
        uris: safeUris,
      },
    });
  }

  if (filteredItems.length === 0) {
    return [];
  }

  const matched = await crypto.findMatchingItems({
    items: filteredItems,
    targetUrl: classified.parsed.href,
  });

  const targetHost = classified.parsed.hostname;
  const resolved = matched
    .map((m) => originalById.get(m.id))
    .filter((it): it is VaultItem => Boolean(it));

  // 排序：收藏置顶 -> 精确匹配当前主机优先 -> 名称升序
  return resolved.sort((a, b) => {
    if (a.favorite !== b.favorite) {
      return a.favorite ? -1 : 1;
    }
    const aExact = hasExactHostMatch(a, targetHost);
    const bExact = hasExactHostMatch(b, targetHost);
    if (aExact !== bExact) {
      return aExact ? -1 : 1;
    }
    return a.name.localeCompare(b.name, 'zh-CN');
  });
}

function hasExactHostMatch(item: VaultItem, targetHost: string): boolean {
  if (item.data.type !== 'login') return false;
  return item.data.uris.some((u) => {
    const raw = u.uri.trim();
    if (!raw) return false;
    try {
      const parsed = raw.includes('://') ? new URL(raw) : new URL(`https://${raw}`);
      return parsed.hostname.toLowerCase() === targetHost;
    } catch {
      return false;
    }
  });
}

/**
 * 规范化黑名单域名输入（支持 URL、*.example.com、大写、末尾点号）
 */
export function normalizeExcludedDomain(rawInput: string): string | null {
  let value = rawInput.trim().toLowerCase();
  if (!value) return null;

  if (value.includes('://')) {
    try {
      const u = new URL(value);
      value = u.hostname.toLowerCase();
    } catch {
      return null;
    }
  } else {
    // 剥离路径/查询/端口号
    value = value.split('/')[0]?.split('?')[0]?.split('#')[0] ?? '';
    const colonIdx = value.indexOf(':');
    if (colonIdx > 0) {
      value = value.slice(0, colonIdx);
    }
  }

  if (value.startsWith('*.')) {
    value = value.slice(2);
  }
  value = value.replace(/^\.+|\.+$/g, '');

  if (!value || /\s/.test(value) || value.includes('*')) {
    return null;
  }

  // 基础域名/主机名合法性校验
  if (!/^[a-z0-9.-]+$/.test(value) && !/^\[[0-9a-f:]+\]$/.test(value)) {
    return null;
  }

  return value;
}

/**
 * 判断目标 URL 是否命中排除自动填充黑名单（按点边界精确匹配自身及子域名）
 */
export function isDomainExcluded(
  targetUrl: string,
  excludedDomains: readonly string[],
): boolean {
  if (excludedDomains.length === 0) return false;
  const classified = classifyTargetUrl(targetUrl);
  if (!classified.ok) return false;
  const host = classified.parsed.hostname;
  if (!host) return false;

  for (const rawRule of excludedDomains) {
    const rule = normalizeExcludedDomain(rawRule);
    if (!rule) continue;
    if (host === rule || host.endsWith(`.${rule}`)) {
      return true;
    }
  }
  return false;
}
