import type { Context } from 'hono';
import type { WorkerEnv } from '../config.js';

export const APP_VERSION = '0.1.0';

/**
 * 健康检查接口（GET /health）
 */
export function handleHealth(c: Context<{ Bindings: WorkerEnv }>): Response {
  return c.json(
    {
      status: 'ok',
      version: APP_VERSION,
      runtime: 'cloudflare-workers',
    },
    200,
  );
}
