import { ApiError } from './errors.js';
import type { VaultHub } from './durable/vault-hub.js';
import type { VaultHubNamespaceLike } from './types.js';

/**
 * Cloudflare Workers 运行时 Env 绑定定义
 */
export interface WorkerEnv {
  DB: D1Database;
  VAULT_HUB: DurableObjectNamespace<VaultHub> | VaultHubNamespaceLike;
  /** 可选：Workers Static Assets 静态资源绑定（同域托管 Web PWA 时启用） */
  ASSETS?: Fetcher;

  // 密钥（生产环境必须经由 `wrangler secret put` 注入，严禁硬编码）
  ZV_JWT_SECRET: string;
  ZV_PRELOGIN_PEPPER: string;
  ZV_REGISTRATION_CODE?: string;

  // 非敏感配置变量
  ZV_ALLOW_REGISTRATION?: string;
  ZV_CORS_ORIGINS?: string;
  ZV_RATE_LIMIT_PER_MIN?: string;
  ZV_ACCESS_TOKEN_TTL_SECS?: string;
  ZV_REFRESH_TOKEN_TTL_DAYS?: string;
}

export interface RuntimeConfig {
  jwtSecret: Uint8Array;
  preloginPepper: Uint8Array;
  registrationCode: Uint8Array | null;
  allowRegistration: boolean;
  corsOrigins: string[];
  rateLimitPerMin: number;
  accessTokenTtlSecs: number;
  refreshTokenTtlDays: number;
}

const MIN_SECRET_BYTES = 32;
const DEFAULT_RATE_LIMIT_PER_MIN = 30;
const DEFAULT_ACCESS_TOKEN_TTL_SECS = 900;
const DEFAULT_REFRESH_TOKEN_TTL_DAYS = 30;

const encoder = new TextEncoder();

function requireStrongSecret(raw: string | undefined, varName: string): Uint8Array {
  const trimmed = (raw ?? '').trim();
  const bytes = encoder.encode(trimmed);
  if (bytes.length < MIN_SECRET_BYTES) {
    throw ApiError.internal(
      `配置错误：环境变量 ${varName} 未设置或长度不足 ${MIN_SECRET_BYTES} 字节`,
    );
  }
  return bytes;
}

function parseOptionalSecret(raw: string | undefined): Uint8Array | null {
  const trimmed = (raw ?? '').trim();
  if (!trimmed) {
    return null;
  }
  return encoder.encode(trimmed);
}

function parseBool(raw: string | undefined, defaultValue: boolean): boolean {
  if (raw === undefined || raw.trim() === '') {
    return defaultValue;
  }
  const normalized = raw.trim().toLowerCase();
  return !['0', 'false', 'no', 'off'].includes(normalized);
}

function parsePositiveInt(raw: string | undefined, fallback: number, min = 1): number {
  if (raw === undefined || raw.trim() === '') {
    return fallback;
  }
  const parsed = Number.parseInt(raw.trim(), 10);
  if (!Number.isFinite(parsed) || parsed < min) {
    return fallback;
  }
  return parsed;
}

function parseCorsOrigins(raw: string | undefined): string[] {
  if (!raw) {
    return [];
  }
  return raw
    .split(',')
    .map((s) => s.trim())
    .filter((s) => s.length > 0 && s !== '*' && s !== 'null');
}

/**
 * 校验并解析 Worker 运行时配置（无任何默认密钥兜底）
 */
export function loadRuntimeConfig(env: WorkerEnv): RuntimeConfig {
  const jwtSecret = requireStrongSecret(env.ZV_JWT_SECRET, 'ZV_JWT_SECRET');
  const preloginPepper = requireStrongSecret(env.ZV_PRELOGIN_PEPPER, 'ZV_PRELOGIN_PEPPER');
  const registrationCode = parseOptionalSecret(env.ZV_REGISTRATION_CODE);

  return {
    jwtSecret,
    preloginPepper,
    registrationCode,
    allowRegistration: parseBool(env.ZV_ALLOW_REGISTRATION, true),
    corsOrigins: parseCorsOrigins(env.ZV_CORS_ORIGINS),
    rateLimitPerMin: parsePositiveInt(env.ZV_RATE_LIMIT_PER_MIN, DEFAULT_RATE_LIMIT_PER_MIN, 1),
    accessTokenTtlSecs: parsePositiveInt(
      env.ZV_ACCESS_TOKEN_TTL_SECS,
      DEFAULT_ACCESS_TOKEN_TTL_SECS,
      60,
    ),
    refreshTokenTtlDays: parsePositiveInt(
      env.ZV_REFRESH_TOKEN_TTL_DAYS,
      DEFAULT_REFRESH_TOKEN_TTL_DAYS,
      1,
    ),
  };
}
