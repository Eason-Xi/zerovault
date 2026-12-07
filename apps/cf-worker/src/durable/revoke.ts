import type { WorkerEnv } from '../config.js';
import type { VaultHubRpc } from '../types.js';

/** D1 提交后通知当前用户的对象，并为临时 RPC 失败重建 stub 重试。 */
export async function notifyRevocation(
  env: WorkerEnv,
  userId: string,
  send: (hub: VaultHubRpc) => Promise<void>,
): Promise<void> {
  for (let attempt = 0; attempt < 2; attempt += 1) {
    try {
      await send(env.VAULT_HUB.getByName(userId));
      return;
    } catch {
      // 重试使用新的 stub，D1 中已提交的撤销始终生效。
    }
  }
  console.error(JSON.stringify({ level: 'error', event: 'vault_session_disconnect_failed' }));
}
