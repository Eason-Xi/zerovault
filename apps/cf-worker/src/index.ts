import { createApp } from './app.js';
import type { WorkerEnv } from './config.js';
import { VaultHub } from './durable/vault-hub.js';

export { VaultHub };

const app = createApp();

/**
 * Cloudflare Workers 生产入口
 */
export default {
  async fetch(request: Request, env: WorkerEnv, ctx: ExecutionContext): Promise<Response> {
    return app.fetch(request, env, ctx);
  },
} satisfies ExportedHandler<WorkerEnv>;
