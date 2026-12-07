import { Hono } from 'hono';
import type { WorkerEnv } from './config.js';
import { ApiError } from './errors.js';
import { corsMiddleware } from './middleware/cors.js';
import { InMemorySlidingWindowRateLimiter } from './middleware/ratelimit.js';
import { bodySizeGuardMiddleware, securityHeadersMiddleware } from './middleware/security.js';
import { createAuthHandlers } from './routes/auth.js';
import { handleListDevices, handleRevokeDevice } from './routes/devices.js';
import { handleHealth } from './routes/health.js';
import { createVaultHandlers } from './routes/vault.js';

/** 已知 API 路由到允许 HTTP 方法的映射（用于准确返回 405 METHOD_NOT_ALLOWED 而非 404） */
const KNOWN_ROUTE_METHODS: Array<{ pattern: RegExp; allow: string }> = [
  { pattern: /^\/health$/, allow: 'GET, OPTIONS' },
  { pattern: /^\/api\/v1\/auth\/prelogin$/, allow: 'POST, OPTIONS' },
  { pattern: /^\/api\/v1\/auth\/register$/, allow: 'POST, OPTIONS' },
  { pattern: /^\/api\/v1\/auth\/login$/, allow: 'POST, OPTIONS' },
  { pattern: /^\/api\/v1\/auth\/refresh$/, allow: 'POST, OPTIONS' },
  { pattern: /^\/api\/v1\/auth\/logout$/, allow: 'POST, OPTIONS' },
  { pattern: /^\/api\/v1\/auth\/rotate-password$/, allow: 'POST, OPTIONS' },
  { pattern: /^\/api\/v1\/auth\/rotate-recovery$/, allow: 'POST, OPTIONS' },
  { pattern: /^\/api\/v1\/auth\/recover\/challenge$/, allow: 'POST, OPTIONS' },
  { pattern: /^\/api\/v1\/auth\/recover\/complete$/, allow: 'POST, OPTIONS' },
  { pattern: /^\/api\/v1\/vault\/sync$/, allow: 'GET, POST, OPTIONS' },
  { pattern: /^\/api\/v1\/vault\/ws$/, allow: 'GET, OPTIONS' },
  { pattern: /^\/api\/v1\/devices$/, allow: 'GET, OPTIONS' },
  { pattern: /^\/api\/v1\/devices\/[^/]+$/, allow: 'DELETE, OPTIONS' },
];

/**
 * 构建 ZeroVault Cloudflare Workers Hono 应用
 */
export function createApp(): Hono<{ Bindings: WorkerEnv }> {
  const app = new Hono<{ Bindings: WorkerEnv }>();
  const defaultRateLimiter = new InMemorySlidingWindowRateLimiter(30);

  const auth = createAuthHandlers(defaultRateLimiter);
  const vault = createVaultHandlers(defaultRateLimiter);

  // 全局中间件栈：安全响应头 -> CORS 白名单 -> 4 MiB 请求体保护
  app.use('*', securityHeadersMiddleware);
  app.use('*', corsMiddleware);
  app.use('*', bodySizeGuardMiddleware);

  // 健康检查
  app.get('/health', handleHealth);

  // 认证与账户接口（/api/v1/auth/*）
  app.post('/api/v1/auth/prelogin', auth.prelogin);
  app.post('/api/v1/auth/register', auth.register);
  app.post('/api/v1/auth/login', auth.login);
  app.post('/api/v1/auth/refresh', auth.refresh);
  app.post('/api/v1/auth/logout', auth.logout);
  app.post('/api/v1/auth/rotate-password', auth.rotatePassword);
  app.post('/api/v1/auth/rotate-recovery', auth.rotateRecovery);
  app.post('/api/v1/auth/recover/challenge', auth.recoverChallenge);
  app.post('/api/v1/auth/recover/complete', auth.recoverComplete);

  // 零知识密文同步与实时通知接口（/api/v1/vault/*）
  app.get('/api/v1/vault/sync', vault.pull);
  app.post('/api/v1/vault/sync', vault.push);
  app.get('/api/v1/vault/ws', vault.ws);

  // 设备会话管理接口（/api/v1/devices/*）
  app.get('/api/v1/devices', handleListDevices);
  app.delete('/api/v1/devices/:id', handleRevokeDevice);

  // 404 / 405 统一 JSON 错误（绝不返回 text/plain）
  app.notFound(async (c) => {
    const pathname = new URL(c.req.url).pathname;

    // 若启用了 Workers Static Assets 且非 API/健康检查路径，交由静态资源 CDN 托管 Web PWA
    if (
      c.env.ASSETS &&
      pathname !== '/health' &&
      !pathname.startsWith('/api/')
    ) {
      const asset = await c.env.ASSETS.fetch(c.req.raw);
      if (asset.status === 404) {
        return ApiError.notFound('NOT_FOUND', '请求的资源不存在').toResponse();
      }
      return new Response(asset.body, asset);
    }

    for (const entry of KNOWN_ROUTE_METHODS) {
      if (entry.pattern.test(pathname)) {
        return ApiError.methodNotAllowed().toResponse({ Allow: entry.allow });
      }
    }

    return ApiError.notFound('NOT_FOUND', '请求的 API 接口不存在').toResponse();
  });

  // 全局异常兜底：所有非 2xx 统一 JSON，绝不泄露内部堆栈或敏感信息
  app.onError((err, c) => {
    const apiErr = err instanceof ApiError ? err : ApiError.internal(err);

    return apiErr.toResponse();
  });

  return app;
}
