import { DurableObject } from 'cloudflare:workers';
import type { WorkerEnv } from '../config.js';
import { ApiError, SECURITY_HEADERS } from '../errors.js';
import { getDevice, pushSyncInD1 } from '../storage/d1.js';
import {
  MAX_WS_PER_USER,
  WS_CLOSE_CODE,
  type VaultHubRpc,
  type VaultUpdatedEvent,
} from '../types.js';

export { MAX_WS_PER_USER };

interface WsSessionAttachment {
  deviceId: string;
  leaseId: string;
  /** Access JWT 过期 Unix 秒级时间戳 */
  exp: number;
}

function safeCloseWebSocket(ws: WebSocket, code: number, reason: string): void {
  try {
    const safeCode = code >= 1000 && code <= 4999 && ![1004, 1005, 1006, 1015].includes(code) ? code : 1000;
    ws.close(safeCode, reason);
  } catch {
    // 连接可能已断开，忽略关闭异常
  }
}

/**
 * 按 `user_id` 分片的 ZeroVault 实时同步与写入串行化 Durable Object
 *
 * 架构职责：
 * 1. 使用 **WebSocket Hibernation API**（`ctx.acceptWebSocket` + `serializeAttachment`）维护该用户在线设备连接，
 *    空闲期间自动休眠，不产生持续内存 GB-s 计费；
 * 2. 支持毫秒级广播 `vault_updated` 通知，以及在登出、踢出设备、改密、恢复重置、Refresh 重放检测时
 *    向指定设备或全用户立即发送 Close `4003` (`session_revoked`)；
 * 3. 通过 Durable Object `alarm()` 在最早过期的 JWT `exp` 时间点自动唤醒并发送 Close `4001` (`token_expired`)；
 * 4. 串行化该用户的 `POST /api/v1/vault/sync` 写入队列，确保单调递增 `revision` 在并发下绝不乱序或竞态。
 */
export class VaultHub extends DurableObject<WorkerEnv> implements VaultHubRpc {
  /** 单用户 FIFO 写入串行队列尾节点（不阻塞并发读与 WebSocket 帧处理） */
  private writeTail: Promise<void> = Promise.resolve();

  constructor(ctx: DurableObjectState, env: WorkerEnv) {
    super(ctx, env);
    // 启用 WebSocket Hibernation 自动 Ping/Pong 响应（若客户端发 'ping' 文本，休眠状态下无需唤醒 DO）
    this.ctx.setWebSocketAutoResponse(new WebSocketRequestResponsePair('ping', 'pong'));
  }

  /**
   * 串行执行当前用户的同步写入批，彻底消除高并发下 `revision` 竞争
   */
  private async serialize<T>(operation: () => Promise<T>): Promise<T> {
    const prev = this.writeTail;
    let release!: () => void;
    this.writeTail = new Promise<void>((resolve) => {
      release = resolve;
    });

    await prev;
    try {
      return await operation();
    } finally {
      release();
    }
  }

  executeSerializedSync(
    ...[auth, changes]: Parameters<VaultHubRpc['executeSerializedSync']>
  ): ReturnType<VaultHubRpc['executeSerializedSync']> {
    return this.serialize(async () => {
      try {
        const device = await getDevice(this.env.DB, auth.deviceId);
        if (device?.user_id !== auth.userId || device.revoked) {
          throw ApiError.unauthorized('SESSION_REVOKED', '该设备会话已被撤销或已退出登录');
        }
        const outcome = await pushSyncInD1(this.env.DB, auth.userId, changes, new Date().toISOString(), auth.deviceId);
        if (outcome.accepted.length > 0) {
          await this.notifyVaultUpdated(outcome.new_revision, auth.deviceId);
        }
        return outcome;
      } catch (error) {
        if (!(error instanceof ApiError)) throw error;
        return { status: error.status, ...error.toEnvelope() };
      }
    });
  }

  /**
   * 广播 `vault_updated` 通知给该用户全部在线已认证设备
   */
  async notifyVaultUpdated(revision: number, sourceDeviceId?: string): Promise<void> {
    const payload: VaultUpdatedEvent = sourceDeviceId
      ? { type: 'vault_updated', revision, source_device_id: sourceDeviceId }
      : { type: 'vault_updated', revision };
    const text = JSON.stringify(payload);

    for (const ws of this.activeSockets()) {
      try {
        ws.send(text);
      } catch {
        safeCloseWebSocket(ws, 1011, 'send_failed');
      }
    }
  }

  /**
   * 立即断开指定设备的全部活跃 WebSocket 连接（默认 Close 4003）
   */
  async disconnectDevice(
    deviceId: string,
    code: number = WS_CLOSE_CODE.SESSION_REVOKED,
    reason = 'session_revoked',
  ): Promise<void> {
    await this.closeMatching((att) => att.deviceId === deviceId, code, reason);
  }

  /**
   * 立即断开除 `keepDeviceId` 外的所有其他设备连接（改密场景）
   */
  async disconnectOtherDevices(
    keepDeviceId: string,
    code: number = WS_CLOSE_CODE.SESSION_REVOKED,
    reason = 'session_revoked',
  ): Promise<void> {
    await this.closeRevokedSockets(code, reason, keepDeviceId);
  }

  /**
   * 立即断开该用户所有在线设备连接（恢复重置场景）
   */
  async disconnectAll(
    code: number = WS_CLOSE_CODE.SESSION_REVOKED,
    reason = 'session_revoked',
  ): Promise<void> {
    await this.closeRevokedSockets(code, reason);
  }

  /**
   * 处理经 Worker 鉴权转发进来的内部 WebSocket 升级请求
   */
  override async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    if (url.pathname !== '/_internal/ws/connect') {
      return ApiError.notFound('NOT_FOUND', '内部端点不存在').toResponse();
    }

    const upgrade = request.headers.get('Upgrade');
    if (!upgrade || upgrade.toLowerCase() !== 'websocket') {
      return ApiError.badRequest('REQUEST_ERROR', '请求必须携带有效 WebSocket 升级头').toResponse();
    }

    const userId = request.headers.get('x-zv-user-id');
    const deviceId = request.headers.get('x-zv-device-id');
    const expRaw = request.headers.get('x-zv-exp');
    const exp = expRaw ? Number.parseInt(expRaw, 10) : Number.NaN;

    if (!userId || !deviceId || !Number.isFinite(exp)) {
      return ApiError.unauthorized('INVALID_TOKEN', '内部 WebSocket 鉴权上下文缺失').toResponse();
    }

    return this.serialize(async () => {
      const now = Math.floor(Date.now() / 1000);
      if (exp <= now) {
        return ApiError.unauthorized('INVALID_TOKEN', '访问令牌无效或已过期').toResponse();
      }
      await this.closeMatchingSockets((att) => att.exp <= now, WS_CLOSE_CODE.AUTH_ERROR_OR_EXPIRED, 'token_expired');
      if (this.activeSockets().length >= MAX_WS_PER_USER) {
        return ApiError.tooManyRequests(5, '当前账户活跃 WebSocket 连接数已达上限').toResponse();
      }
      const leaseId = crypto.randomUUID();
      const db = this.env.DB;
      const [, reserved] = await db.batch([
        db.prepare('DELETE FROM ws_leases WHERE expires_at <= ?').bind(now),
        db.prepare(
          `INSERT INTO ws_leases (id, expires_at) SELECT ?1, ?2
           WHERE EXISTS (SELECT 1 FROM devices WHERE id = ?3 AND user_id = ?4 AND revoked = 0)
             AND (SELECT count(*) FROM ws_leases) < 10000`,
        ).bind(leaseId, exp, deviceId, userId),
      ]);
      if (!reserved?.meta.changes) {
        const device = await getDevice(db, deviceId);
        if (device?.user_id !== userId || device.revoked) {
          return ApiError.unauthorized('SESSION_REVOKED', '该设备会话已被撤销或已退出登录').toResponse();
        }
        return ApiError.tooManyRequests(5, '服务端活跃 WebSocket 连接数已达上限').toResponse();
      }

      const { 0: client, 1: server } = new WebSocketPair();
      this.ctx.acceptWebSocket(server, ['authed']);
      server.serializeAttachment({ deviceId, exp, leaseId } satisfies WsSessionAttachment);
      try {
        await this.rescheduleExpiryAlarm();
      } catch (error) {
        safeCloseWebSocket(server, 1011, 'alarm_failed');
        await this.releaseLeases([leaseId]);
        throw error;
      }

      return new Response(null, {
        status: 101,
        headers: SECURITY_HEADERS,
        webSocket: client,
      });
    });
  }

  /**
   * Hibernation 回调：客户端发来消息时由运行时按需唤醒
   */
  override async webSocketMessage(ws: WebSocket, message: string | ArrayBuffer): Promise<void> {
    const byteLen =
      typeof message === 'string' ? new TextEncoder().encode(message).byteLength : message.byteLength;
    if (byteLen > 8 * 1024) {
      safeCloseWebSocket(ws, 1009, 'message_too_big');
      return;
    }

    const att = ws.deserializeAttachment() as WsSessionAttachment | null;
    if (!att || Math.floor(Date.now() / 1000) >= att.exp) {
      safeCloseWebSocket(ws, WS_CLOSE_CODE.AUTH_ERROR_OR_EXPIRED, 'token_expired');
    }
  }

  override async webSocketClose(
    ws: WebSocket,
    code: number,
    reason: string,
    _wasClean: boolean,
  ): Promise<void> {
    if (code !== 1006) safeCloseWebSocket(ws, code, reason);
    await this.cleanupClosedSocket(ws);
  }

  override async webSocketError(ws: WebSocket, _error: unknown): Promise<void> {
    safeCloseWebSocket(ws, 1011, 'ws_error');
    await this.cleanupClosedSocket(ws);
  }

  /**
   * 定时闹钟回调：在 Access JWT 到达 `exp` 时主动断开连接（Close 4001 `token_expired`）
   */
  override async alarm(): Promise<void> {
    const now = Math.floor(Date.now() / 1000);
    await this.closeMatching((att) => att.exp <= now, WS_CLOSE_CODE.AUTH_ERROR_OR_EXPIRED, 'token_expired');
  }

  private activeSockets(): WebSocket[] {
    return this.ctx.getWebSockets('authed').filter((ws) => ws.readyState === WebSocket.READY_STATE_OPEN);
  }

  private async closeRevokedSockets(code: number, reason: string, keepDeviceId?: string): Promise<void> {
    await this.serialize(async () => {
      const ids = this.activeSockets().map((ws) => {
        const att = ws.deserializeAttachment() as WsSessionAttachment | null;
        return att?.deviceId;
      }).filter((id): id is string => id !== undefined && id !== keepDeviceId);
      if (ids.length === 0) return;
      const { results } = await this.env.DB.prepare(
        'SELECT id FROM devices WHERE revoked = 0 AND id IN (SELECT value FROM json_each(?))',
      ).bind(JSON.stringify(ids)).all<{ id: string }>();
      const stillActive = new Set(results.map(({ id }) => id));
      // 改密或恢复提交后新登录的设备可以保留连接。
      await this.closeMatchingSockets((att) => att.deviceId !== keepDeviceId && !stillActive.has(att.deviceId), code, reason);
      await this.rescheduleExpiryAlarm();
    });
  }

  private async closeMatching(
    predicate: (att: WsSessionAttachment) => boolean,
    code: number,
    reason: string,
  ): Promise<void> {
    await this.serialize(async () => {
      await this.closeMatchingSockets(predicate, code, reason);
      await this.rescheduleExpiryAlarm();
    });
  }

  private async closeMatchingSockets(
    predicate: (att: WsSessionAttachment) => boolean,
    code: number,
    reason: string,
  ): Promise<void> {
    const leases: string[] = [];
    for (const ws of this.activeSockets()) {
      const att = ws.deserializeAttachment() as WsSessionAttachment | null;
      if (!att || predicate(att)) {
        safeCloseWebSocket(ws, code, reason);
        if (att) leases.push(att.leaseId);
      }
    }
    await this.releaseLeases(leases);
  }

  private async cleanupClosedSocket(ws: WebSocket): Promise<void> {
    const att = ws.deserializeAttachment() as WsSessionAttachment | null;
    await this.serialize(async () => {
      if (att) await this.releaseLeases([att.leaseId]);
      await this.rescheduleExpiryAlarm();
    });
  }

  private async releaseLeases(ids: string[]): Promise<void> {
    if (ids.length === 0) return;
    await this.env.DB.prepare('DELETE FROM ws_leases WHERE id IN (SELECT value FROM json_each(?))')
      .bind(JSON.stringify(ids)).run();
  }

  private async rescheduleExpiryAlarm(): Promise<void> {
    const sockets = this.activeSockets();
    let earliestExpMs: number | null = null;

    for (const ws of sockets) {
      const att = ws.deserializeAttachment() as WsSessionAttachment | null;
      if (!att) continue;
      const expMs = att.exp * 1000;
      if (earliestExpMs === null || expMs < earliestExpMs) {
        earliestExpMs = expMs;
      }
    }

    if (earliestExpMs === null) {
      await this.ctx.storage.deleteAlarm();
      return;
    }

    const target = Math.max(Date.now() + 1000, earliestExpMs);
    await this.ctx.storage.setAlarm(target);
  }
}
