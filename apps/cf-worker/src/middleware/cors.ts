import type { MiddlewareHandler } from 'hono';
import type { WorkerEnv } from '../config.js';
import { loadRuntimeConfig } from '../config.js';
import { SECURITY_HEADERS } from '../errors.js';

const ALLOW_METHODS = 'GET, POST, DELETE, OPTIONS';
const ALLOW_HEADERS = 'Authorization, Content-Type, Accept';

/**
 * 严格 CORS 白名单中间件：
 * - 默认 `ZV_CORS_ORIGINS` 为空时不开放任何跨域
 * - 只返回明确授权的来源
 */
export const corsMiddleware: MiddlewareHandler<{ Bindings: WorkerEnv }> = async (c, next) => {
  const config = loadRuntimeConfig(c.env);
  const origin = c.req.header('Origin')?.trim();

  const isAllowedOrigin = origin !== undefined && config.corsOrigins.includes(origin);

  if (c.req.method === 'OPTIONS') {
    const headers = new Headers({
      ...SECURITY_HEADERS,
      Vary: 'Origin',
    });
    if (isAllowedOrigin && origin) {
      headers.set('Access-Control-Allow-Origin', origin);
      headers.set('Access-Control-Allow-Methods', ALLOW_METHODS);
      headers.set('Access-Control-Allow-Headers', ALLOW_HEADERS);
      headers.set('Access-Control-Max-Age', '600');
    }
    return new Response(null, { status: 204, headers });
  }

  await next();

  if (c.res.status !== 101 && isAllowedOrigin && origin) {
    c.res.headers.set('Access-Control-Allow-Origin', origin);
    c.res.headers.set('Access-Control-Allow-Methods', ALLOW_METHODS);
    c.res.headers.set('Access-Control-Allow-Headers', ALLOW_HEADERS);
    c.res.headers.append('Vary', 'Origin');
  }
};
