import type { Context } from 'hono';
import type { WorkerEnv } from '../config.js';
import { loadRuntimeConfig } from '../config.js';
import { validateUuid } from '../crypto/validation.js';
import { notifyRevocation } from '../durable/revoke.js';
import { ApiError } from '../errors.js';
import { requireAuthUser } from '../middleware/auth.js';
import { listDevices, revokeDevice } from '../storage/d1.js';

/**
 * GET /api/v1/devices
 * 列出当前用户的所有设备会话（脱敏，绝不返回 refresh_token_hash）
 */
export async function handleListDevices(c: Context<{ Bindings: WorkerEnv }>): Promise<Response> {
  const config = loadRuntimeConfig(c.env);
  const auth = await requireAuthUser(c, config);
  const rows = await listDevices(c.env.DB, auth.userId);

  const devices = rows.map((d) => ({
    id: d.id,
    device_name: d.device_name,
    platform: d.platform,
    revoked: d.revoked,
    created_at: d.created_at,
    last_seen_at: d.last_seen_at,
    is_current: d.id === auth.deviceId,
  }));

  return c.json({ devices });
}

/**
 * DELETE /api/v1/devices/:id
 * 踢出指定设备并立即通知 VaultHub DO 发送 Close 4003 断开该设备活跃 WebSocket
 */
export async function handleRevokeDevice(c: Context<{ Bindings: WorkerEnv }>): Promise<Response> {
  const config = loadRuntimeConfig(c.env);
  const auth = await requireAuthUser(c, config);
  const rawId = c.req.param('id');
  const deviceId = validateUuid(rawId, 'INVALID_PATH', '路径参数格式无效');

  const ok = await revokeDevice(c.env.DB, auth.userId, deviceId);
  if (!ok) {
    throw ApiError.notFound('DEVICE_NOT_FOUND', '目标设备不存在');
  }

  await notifyRevocation(c.env, auth.userId, (hub) => hub.disconnectDevice(deviceId));

  return c.json({
    revoked: true,
    device_id: deviceId,
  });
}
