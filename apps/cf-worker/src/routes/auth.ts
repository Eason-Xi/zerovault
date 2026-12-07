import type { Context } from 'hono';
import type { RuntimeConfig, WorkerEnv } from '../config.js';
import { loadRuntimeConfig } from '../config.js';
import { constantTimeSecretEqual } from '../crypto/encoding.js';
import { issueAccessJwt } from '../crypto/jwt.js';
import { computePseudoSalt } from '../crypto/prelogin.js';
import {
  canonicalizeEmail,
  decodeVerifierBytes,
  defaultProductionKdf,
  sanitizeDeviceMeta,
  validateKdfParams,
  validateKdfSalt,
  validateUuid,
  validateWrappedKeyEnvelope,
} from '../crypto/validation.js';
import {
  generateRefreshToken,
  hashRefreshToken,
  hashServerVerifier,
  verifyDummyVerifier,
  verifyServerVerifier,
} from '../crypto/verifier.js';
import { ApiError } from '../errors.js';
import { notifyRevocation } from '../durable/revoke.js';
import { requireAuthUser } from '../middleware/auth.js';
import { extractClientIp, type RateLimiter } from '../middleware/ratelimit.js';
import { readJsonBody } from '../middleware/security.js';
import {
  createDevice,
  createUserWithDevice,
  findUserByEmail,
  findUserById,
  recoverPasswordAtomic,
  revokeDevice,
  rotatePasswordAtomic,
  rotateRecoveryAtomic,
  rotateRefreshToken,
} from '../storage/d1.js';
import type { DeviceRecord, UserRecord } from '../types.js';

const textEncoder = new TextEncoder();

function addDaysIso(now: Date, days: number): string {
  return new Date(now.getTime() + days * 86_400_000).toISOString();
}

/**
 * 构建认证路由处理器集合
 */
export function createAuthHandlers(defaultRateLimiter: RateLimiter) {
  const checkAuthRate = (
    c: Context<{ Bindings: WorkerEnv }>,
    config: RuntimeConfig,
    bucket: string,
    subject?: string,
  ): void => {
    const ip = extractClientIp(c.req.raw);
    defaultRateLimiter.checkAuth(bucket, ip, subject, config.rateLimitPerMin);
  };

  /**
   * POST /api/v1/auth/prelogin
   * 未知邮箱返回基于 ZV_PRELOGIN_PEPPER 的确定性伪 Salt + 默认生产 KDF 参数，杜绝账号枚举
   */
  const prelogin = async (c: Context<{ Bindings: WorkerEnv }>): Promise<Response> => {
    const config = loadRuntimeConfig(c.env);
    const body = await readJsonBody<Record<string, unknown>>(c);
    const email = canonicalizeEmail(body.email);
    checkAuthRate(c, config, 'prelogin', email);

    const user = await findUserByEmail(c.env.DB, email);
    if (user) {
      return c.json({
        kdf: user.kdf,
        kdf_salt: user.kdf_salt,
      });
    }

    const pseudoSalt = await computePseudoSalt(config.preloginPepper, email);
    return c.json({
      kdf: defaultProductionKdf(),
      kdf_salt: pseudoSalt,
    });
  };

  /**
   * POST /api/v1/auth/register
   * 注册零知识账户并签发首台设备会话（支持 ZV_ALLOW_REGISTRATION 与受邀注册码 ZV_REGISTRATION_CODE）
   */
  const register = async (c: Context<{ Bindings: WorkerEnv }>): Promise<Response> => {
    const config = loadRuntimeConfig(c.env);
    if (!config.allowRegistration) {
      throw ApiError.forbidden('REGISTRATION_DISABLED', '当前服务端已关闭新用户注册');
    }

    const body = await readJsonBody<Record<string, unknown>>(c);
    const email = canonicalizeEmail(body.email);
    checkAuthRate(c, config, 'register', email);

    if (config.registrationCode !== null) {
      const provided = typeof body.registration_code === 'string' ? body.registration_code : '';
      if (
        provided.length === 0 ||
        !(await constantTimeSecretEqual(config.registrationCode, textEncoder.encode(provided)))
      ) {
        throw ApiError.forbidden('INVALID_REGISTRATION_CODE', '注册邀请码缺失或无效');
      }
    }

    const userId = validateUuid(body.user_id, 'INVALID_JSON', 'user_id 必须为合法 UUID');
    const kdf = validateKdfParams(body.kdf);
    const kdfSalt = validateKdfSalt(body.kdf_salt);
    if (typeof body.auth_verifier !== 'string' || typeof body.recovery_auth_verifier !== 'string') {
      throw ApiError.badRequest('INVALID_VERIFIER', '认证凭证编码无效');
    }
    decodeVerifierBytes(body.auth_verifier);
    decodeVerifierBytes(body.recovery_auth_verifier);

    if (body.auth_verifier.trim() === body.recovery_auth_verifier.trim()) {
      throw ApiError.badRequest('INVALID_VERIFIER', '主密码认证凭证与恢复码认证凭证不能相同');
    }

    const masterWrapped = validateWrappedKeyEnvelope(body.master_wrapped_vault_key);
    const recoveryWrapped = validateWrappedKeyEnvelope(body.recovery_wrapped_vault_key);

    const [authVerifierHash, recoveryAuthVerifierHash] = await Promise.all([
      hashServerVerifier(body.auth_verifier),
      hashServerVerifier(body.recovery_auth_verifier),
    ]);

    const now = new Date();
    const nowIso = now.toISOString();
    const deviceId = crypto.randomUUID();
    const { deviceName, platform } = sanitizeDeviceMeta(body.device_name, body.platform);
    const refresh = await generateRefreshToken();
    const refreshExpiresAt = addDaysIso(now, config.refreshTokenTtlDays);

    const user: UserRecord = {
      id: userId,
      email,
      kdf,
      kdf_salt: kdfSalt,
      auth_verifier_hash: authVerifierHash,
      recovery_auth_verifier_hash: recoveryAuthVerifierHash,
      master_wrapped_vault_key: masterWrapped,
      recovery_wrapped_vault_key: recoveryWrapped,
      current_revision: 0,
      created_at: nowIso,
      updated_at: nowIso,
    };

    const device: DeviceRecord = {
      id: deviceId,
      user_id: userId,
      device_name: deviceName,
      platform,
      refresh_token_hash: refresh.hash,
      refresh_expires_at: refreshExpiresAt,
      revoked: false,
      created_at: nowIso,
      last_seen_at: nowIso,
    };

    await createUserWithDevice(c.env.DB, user, device);
    const jwt = await issueAccessJwt(config.jwtSecret, userId, deviceId, config.accessTokenTtlSecs);

    return c.json(
      {
        user_id: userId,
        device_id: deviceId,
        access_token: jwt.token,
        expires_in: jwt.expiresIn,
        refresh_token: refresh.raw,
        refresh_expires_at: refreshExpiresAt,
      },
      201,
    );
  };

  /**
   * POST /api/v1/auth/login
   * 查库前统一校验 auth_verifier 字节格式消除 400 vs 401 枚举；未知邮箱执行完整 dummy PBKDF2 防计时枚举
   */
  const login = async (c: Context<{ Bindings: WorkerEnv }>): Promise<Response> => {
    const config = loadRuntimeConfig(c.env);
    const body = await readJsonBody<Record<string, unknown>>(c);
    const email = canonicalizeEmail(body.email);
    decodeVerifierBytes(body.auth_verifier);
    const authVerifier = String(body.auth_verifier);
    checkAuthRate(c, config, 'login', email);

    const user = await findUserByEmail(c.env.DB, email);
    if (!user) {
      await verifyDummyVerifier(authVerifier);
      throw ApiError.unauthorized('INVALID_CREDENTIALS', '邮箱或认证凭证无效');
    }

    const ok = await verifyServerVerifier(authVerifier, user.auth_verifier_hash);
    if (!ok) {
      throw ApiError.unauthorized('INVALID_CREDENTIALS', '邮箱或认证凭证无效');
    }

    const now = new Date();
    const nowIso = now.toISOString();
    const deviceId = crypto.randomUUID();
    const { deviceName, platform } = sanitizeDeviceMeta(body.device_name, body.platform);
    const refresh = await generateRefreshToken();
    const refreshExpiresAt = addDaysIso(now, config.refreshTokenTtlDays);

    const revokedDevices = await createDevice(c.env.DB, {
      id: deviceId,
      user_id: user.id,
      device_name: deviceName,
      platform,
      refresh_token_hash: refresh.hash,
      refresh_expires_at: refreshExpiresAt,
      revoked: false,
      created_at: nowIso,
      last_seen_at: nowIso,
    }, user.auth_verifier_hash);
    if (revokedDevices.length > 0) {
      await Promise.all(revokedDevices.map((id) =>
        notifyRevocation(c.env, user.id, (hub) => hub.disconnectDevice(id))));
    }

    const jwt = await issueAccessJwt(
      config.jwtSecret,
      user.id,
      deviceId,
      config.accessTokenTtlSecs,
    );

    return c.json({
      user_id: user.id,
      device_id: deviceId,
      access_token: jwt.token,
      expires_in: jwt.expiresIn,
      refresh_token: refresh.raw,
      refresh_expires_at: refreshExpiresAt,
      kdf: user.kdf,
      kdf_salt: user.kdf_salt,
      master_wrapped_vault_key: user.master_wrapped_vault_key,
    });
  };

  /**
   * POST /api/v1/auth/refresh
   * Refresh Token 轮换；重放立即撤销该设备并通知 VaultHub DO 发送 Close 4003
   */
  const refresh = async (c: Context<{ Bindings: WorkerEnv }>): Promise<Response> => {
    const config = loadRuntimeConfig(c.env);
    const body = await readJsonBody<Record<string, unknown>>(c);
    checkAuthRate(c, config, 'refresh');

    const rawRefresh = typeof body.refresh_token === 'string' ? body.refresh_token.trim() : '';
    if (!rawRefresh) {
      throw ApiError.unauthorized('INVALID_REFRESH_TOKEN', '刷新令牌不能为空');
    }

    const oldHash = await hashRefreshToken(rawRefresh);
    const next = await generateRefreshToken();
    const now = new Date();
    const nowIso = now.toISOString();
    const newExpiresAt = addDaysIso(now, config.refreshTokenTtlDays);

    const outcome = await rotateRefreshToken(c.env.DB, oldHash, next.hash, newExpiresAt, nowIso);

    if (outcome.kind === 'rotated') {
      const jwt = await issueAccessJwt(
        config.jwtSecret,
        outcome.userId,
        outcome.deviceId,
        config.accessTokenTtlSecs,
      );
      return c.json({
        user_id: outcome.userId,
        device_id: outcome.deviceId,
        access_token: jwt.token,
        expires_in: jwt.expiresIn,
        refresh_token: next.raw,
        refresh_expires_at: outcome.newRefreshExpiresAt,
      });
    }

    if (outcome.kind === 'reused') {
      console.warn(
        JSON.stringify({
          level: 'warn',
          event: 'refresh_token_reuse_detected',
        }),
      );
      await notifyRevocation(c.env, outcome.userId, (hub) => hub.disconnectDevice(outcome.deviceId));
      throw ApiError.unauthorized(
        'REFRESH_TOKEN_REUSED',
        '检测到刷新令牌重放，当前设备会话已被立即撤销',
      );
    }

    throw ApiError.unauthorized('INVALID_REFRESH_TOKEN', '刷新令牌无效、已过期或设备已注销');
  };

  /**
   * POST /api/v1/auth/logout
   */
  const logout = async (c: Context<{ Bindings: WorkerEnv }>): Promise<Response> => {
    const config = loadRuntimeConfig(c.env);
    const auth = await requireAuthUser(c, config);
    const revoked = await revokeDevice(c.env.DB, auth.userId, auth.deviceId);
    await notifyRevocation(c.env, auth.userId, (hub) => hub.disconnectDevice(auth.deviceId));
    return c.json({ revoked });
  };

  /**
   * POST /api/v1/auth/rotate-password
   * 修改主密码并原子撤销除当前设备外的所有其他设备会话及活跃 WebSocket（Close 4003）
   */
  const rotatePassword = async (c: Context<{ Bindings: WorkerEnv }>): Promise<Response> => {
    const config = loadRuntimeConfig(c.env);
    const auth = await requireAuthUser(c, config);
    checkAuthRate(c, config, 'rotate_password', auth.userId);

    const body = await readJsonBody<Record<string, unknown>>(c);
    decodeVerifierBytes(body.old_auth_verifier);
    decodeVerifierBytes(body.new_auth_verifier);
    const oldVerifier = String(body.old_auth_verifier);
    const newVerifier = String(body.new_auth_verifier);
    const newKdf = validateKdfParams(body.new_kdf);
    const newKdfSalt = validateKdfSalt(body.new_kdf_salt);
    const newWrappedKey = validateWrappedKeyEnvelope(body.new_master_wrapped_vault_key);

    const user = await findUserById(c.env.DB, auth.userId);
    if (!user) {
      throw ApiError.unauthorized('USER_NOT_FOUND', '用户不存在');
    }

    if (!(await verifyServerVerifier(oldVerifier, user.auth_verifier_hash))) {
      throw ApiError.unauthorized('INVALID_CREDENTIALS', '原主密码认证凭证校验失败');
    }

    if (await verifyServerVerifier(newVerifier, user.recovery_auth_verifier_hash)) {
      throw ApiError.badRequest('INVALID_VERIFIER', '新主密码认证凭证不能与恢复码认证凭证相同');
    }

    const newAuthHash = await hashServerVerifier(newVerifier);
    await rotatePasswordAtomic(c.env.DB, {
      userId: auth.userId,
      currentDeviceId: auth.deviceId,
      oldAuthHash: user.auth_verifier_hash,
      oldRecoveryHash: user.recovery_auth_verifier_hash,
      newKdf,
      newKdfSalt,
      newAuthHash,
      newWrappedVaultKey: newWrappedKey,
      nowIso: new Date().toISOString(),
    });

    await notifyRevocation(c.env, auth.userId, (hub) => hub.disconnectOtherDevices(auth.deviceId));

    return c.json({ rotated: true });
  };

  /**
   * POST /api/v1/auth/rotate-recovery
   * 已登录状态下轮换恢复码
   */
  const rotateRecovery = async (c: Context<{ Bindings: WorkerEnv }>): Promise<Response> => {
    const config = loadRuntimeConfig(c.env);
    const auth = await requireAuthUser(c, config);
    checkAuthRate(c, config, 'rotate_recovery', auth.userId);

    const body = await readJsonBody<Record<string, unknown>>(c);
    decodeVerifierBytes(body.auth_verifier);
    decodeVerifierBytes(body.new_recovery_auth_verifier);
    const authVerifier = String(body.auth_verifier);
    const newRecVerifier = String(body.new_recovery_auth_verifier);

    if (authVerifier.trim() === newRecVerifier.trim()) {
      throw ApiError.badRequest('INVALID_VERIFIER', '新恢复码认证凭证不能与主密码认证凭证相同');
    }
    const newRecWrapped = validateWrappedKeyEnvelope(body.new_recovery_wrapped_vault_key);

    const user = await findUserById(c.env.DB, auth.userId);
    if (!user) {
      throw ApiError.unauthorized('USER_NOT_FOUND', '用户不存在');
    }

    if (!(await verifyServerVerifier(authVerifier, user.auth_verifier_hash))) {
      throw ApiError.unauthorized('INVALID_CREDENTIALS', '主密码认证凭证校验失败');
    }

    if (await verifyServerVerifier(newRecVerifier, user.recovery_auth_verifier_hash)) {
      throw ApiError.badRequest('INVALID_VERIFIER', '新恢复码认证凭证不能与当前恢复码相同');
    }

    const newRecHash = await hashServerVerifier(newRecVerifier);
    await rotateRecoveryAtomic(c.env.DB, {
      userId: auth.userId,
      currentDeviceId: auth.deviceId,
      oldAuthHash: user.auth_verifier_hash,
      oldRecoveryHash: user.recovery_auth_verifier_hash,
      newRecoveryAuthHash: newRecHash,
      newRecoveryWrappedVaultKey: newRecWrapped,
      nowIso: new Date().toISOString(),
    });

    return c.json({ recovery_rotated: true });
  };

  /**
   * POST /api/v1/auth/recover/challenge
   */
  const recoverChallenge = async (c: Context<{ Bindings: WorkerEnv }>): Promise<Response> => {
    const config = loadRuntimeConfig(c.env);
    const body = await readJsonBody<Record<string, unknown>>(c);
    const email = canonicalizeEmail(body.email);
    decodeVerifierBytes(body.recovery_auth_verifier);
    const recoveryVerifier = String(body.recovery_auth_verifier);
    checkAuthRate(c, config, 'recover_challenge', email);

    const user = await findUserByEmail(c.env.DB, email);
    if (!user) {
      await verifyDummyVerifier(recoveryVerifier);
      throw ApiError.unauthorized('INVALID_RECOVERY_CREDENTIALS', '邮箱或恢复码凭证无效');
    }

    if (!(await verifyServerVerifier(recoveryVerifier, user.recovery_auth_verifier_hash))) {
      throw ApiError.unauthorized('INVALID_RECOVERY_CREDENTIALS', '邮箱或恢复码凭证无效');
    }

    return c.json({
      user_id: user.id,
      recovery_wrapped_vault_key: user.recovery_wrapped_vault_key,
    });
  };

  /**
   * POST /api/v1/auth/recover/complete
   * 原子重置主密码（可选同步轮换恢复码）并撤销全部设备会话及活跃 WebSocket（Close 4003）
   */
  const recoverComplete = async (c: Context<{ Bindings: WorkerEnv }>): Promise<Response> => {
    const config = loadRuntimeConfig(c.env);
    const body = await readJsonBody<Record<string, unknown>>(c);
    const email = canonicalizeEmail(body.email);
    decodeVerifierBytes(body.recovery_auth_verifier);
    decodeVerifierBytes(body.new_auth_verifier);
    const recoveryVerifier = String(body.recovery_auth_verifier);
    const newAuthVerifier = String(body.new_auth_verifier);

    if (newAuthVerifier.trim() === recoveryVerifier.trim()) {
      throw ApiError.badRequest('INVALID_VERIFIER', '新主密码认证凭证不能与恢复码认证凭证相同');
    }

    const hasNewRecVer =
      body.new_recovery_auth_verifier !== undefined && body.new_recovery_auth_verifier !== null;
    const hasNewRecWrap =
      body.new_recovery_wrapped_vault_key !== undefined &&
      body.new_recovery_wrapped_vault_key !== null;

    let rotatingRecovery: { verifier: string; wrappedKey: ReturnType<typeof validateWrappedKeyEnvelope> } | null =
      null;
    if (hasNewRecVer && hasNewRecWrap) {
      decodeVerifierBytes(body.new_recovery_auth_verifier);
      const newRecVer = String(body.new_recovery_auth_verifier);
      if (
        newRecVer.trim() === newAuthVerifier.trim() ||
        newRecVer.trim() === recoveryVerifier.trim()
      ) {
        throw ApiError.badRequest(
          'INVALID_VERIFIER',
          '新恢复码认证凭证不能与主密码凭证或旧恢复码凭证相同',
        );
      }
      const newRecWrap = validateWrappedKeyEnvelope(body.new_recovery_wrapped_vault_key);
      rotatingRecovery = { verifier: newRecVer, wrappedKey: newRecWrap };
    } else if (hasNewRecVer || hasNewRecWrap) {
      throw ApiError.badRequest(
        'INVALID_VERIFIER',
        '轮换恢复码时必须同时提供 new_recovery_auth_verifier 与 new_recovery_wrapped_vault_key',
      );
    }

    const newKdf = validateKdfParams(body.new_kdf);
    const newKdfSalt = validateKdfSalt(body.new_kdf_salt);
    const newWrappedKey = validateWrappedKeyEnvelope(body.new_master_wrapped_vault_key);

    checkAuthRate(c, config, 'recover_complete', email);

    const user = await findUserByEmail(c.env.DB, email);
    if (!user) {
      await verifyDummyVerifier(recoveryVerifier);
      throw ApiError.unauthorized('INVALID_RECOVERY_CREDENTIALS', '邮箱或恢复码凭证无效');
    }

    if (!(await verifyServerVerifier(recoveryVerifier, user.recovery_auth_verifier_hash))) {
      throw ApiError.unauthorized('INVALID_RECOVERY_CREDENTIALS', '邮箱或恢复码凭证无效');
    }

    const newAuthHash = await hashServerVerifier(newAuthVerifier);
    const newRecovery = rotatingRecovery
      ? {
          hash: await hashServerVerifier(rotatingRecovery.verifier),
          wrappedVaultKey: rotatingRecovery.wrappedKey,
        }
      : undefined;

    await recoverPasswordAtomic(c.env.DB, {
      userId: user.id,
      oldRecoveryHash: user.recovery_auth_verifier_hash,
      newKdf,
      newKdfSalt,
      newAuthHash,
      newWrappedVaultKey: newWrappedKey,
      newRecovery,
      nowIso: new Date().toISOString(),
    });

    await notifyRevocation(c.env, user.id, (hub) => hub.disconnectAll());

    if (newRecovery) {
      return c.json({ recovered: true, recovery_rotated: true });
    }
    return c.json({ recovered: true });
  };

  return {
    prelogin,
    register,
    login,
    refresh,
    logout,
    rotatePassword,
    rotateRecovery,
    recoverChallenge,
    recoverComplete,
  };
}
