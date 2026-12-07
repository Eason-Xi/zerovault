import type { Context } from 'hono';
import type { RuntimeConfig, WorkerEnv } from '../config.js';
import { verifyAccessJwt } from '../crypto/jwt.js';
import { ApiError } from '../errors.js';
import { getDevice } from '../storage/d1.js';
import type { AuthUser } from '../types.js';

/**
 * 校验 Access JWT 签名、有效期，并实时查 D1 确认设备未被撤销（供 HTTP 路由与 WebSocket 认证共用）
 */
export async function authenticateToken(
  env: WorkerEnv,
  config: RuntimeConfig,
  rawToken: string,
): Promise<AuthUser> {
  const { userId, deviceId, exp } = await verifyAccessJwt(config.jwtSecret, rawToken);
  const device = await getDevice(env.DB, deviceId);
  if (!device) {
    throw ApiError.unauthorized('DEVICE_NOT_FOUND', '设备会话不存在');
  }
  if (device.user_id !== userId || device.revoked) {
    throw ApiError.unauthorized('SESSION_REVOKED', '该设备会话已被撤销或已退出登录');
  }
  return { userId, deviceId, exp };
}

/**
 * 从 HTTP 请求头 `Authorization: Bearer <token>` 中提取并校验当前认证设备
 */
export async function requireAuthUser(
  c: Context<{ Bindings: WorkerEnv }>,
  config: RuntimeConfig,
): Promise<AuthUser> {
  const authHeader = c.req.header('Authorization');
  if (!authHeader) {
    throw ApiError.unauthorized('MISSING_TOKEN', '缺少 Authorization Bearer 令牌');
  }

  let token: string | null = null;
  if (authHeader.startsWith('Bearer ')) {
    token = authHeader.slice('Bearer '.length);
  } else if (authHeader.startsWith('bearer ')) {
    token = authHeader.slice('bearer '.length);
  }

  if (token === null || token.trim().length === 0) {
    throw ApiError.unauthorized('INVALID_AUTH_HEADER', '认证头必须使用 Bearer 格式');
  }

  return authenticateToken(c.env, config, token);
}
