import type { Context } from 'hono';
import type { RuntimeConfig, WorkerEnv } from '../config.js';
import { loadRuntimeConfig } from '../config.js';
import { ApiError, SECURITY_HEADERS } from '../errors.js';
import { authenticateToken, requireAuthUser } from '../middleware/auth.js';
import { extractClientIp, type RateLimiter } from '../middleware/ratelimit.js';
import { readJsonBody } from '../middleware/security.js';
import { pullSync, validatePushChanges } from '../storage/d1.js';
import { WS_CLOSE_CODE } from '../types.js';

/** WebSocket 首帧 JSON 认证超时时间（5 秒，对齐 docs/API_SPEC.md §5） */
export const WS_AUTH_TIMEOUT_MS = 5_000;
/** WebSocket 首帧最大字节数（8 KiB） */
export const WS_MAX_FRAME_BYTES = 8 * 1024;

function parseStrictIntQuery(query: URLSearchParams, key: string): number | null {
  const [raw, duplicate] = query.getAll(key);
  if (raw === undefined) {
    return null;
  }
  if (duplicate !== undefined || !/^[+-]?\d+$/.test(raw)) {
    throw ApiError.badRequest('INVALID_QUERY', 'URL 查询参数格式或类型无效');
  }
  const num = Number.parseInt(raw, 10);
  if (!Number.isSafeInteger(num)) {
    throw ApiError.badRequest('INVALID_QUERY', 'URL 查询参数超出安全整数范围');
  }
  return num;
}

function isSameHttpOrigin(origin: string, request: Request): boolean {
  return origin === new URL(request.url).origin;
}

/**
 * 校验 WebSocket 握手 Origin：
 * - 允许无 Origin 的原生/CLI 客户端
 * - 若携带 Origin，必须命中 `ZV_CORS_ORIGINS` 白名单或满足同源 HTTP/HTTPS 策略
 */
export function verifyWsOrigin(corsOrigins: string[], request: Request): void {
  const originHdr = request.headers.get('Origin');
  if (originHdr === null) {
    return;
  }
  const origin = originHdr.trim();
  if (!origin) {
    throw ApiError.forbidden('ORIGIN_NOT_ALLOWED', 'WebSocket 请求 Origin 无效');
  }

  if (corsOrigins.includes(origin)) {
    return;
  }

  if (isSameHttpOrigin(origin, request)) {
    return;
  }

  throw ApiError.forbidden(
    'ORIGIN_NOT_ALLOWED',
    corsOrigins.length === 0
      ? 'WebSocket 跨源请求被默认同源安全策略拒绝'
      : 'WebSocket 请求 Origin 不在允许列表中',
  );
}

/**
 * 检查 URL 查询参数是否包含 `?token=`（不区分大小写）
 */
export function assertNoQueryToken(rawUrl: string): void {
  for (const key of new URL(rawUrl).searchParams.keys()) {
    if (key.trim().toLowerCase() === 'token') {
      throw ApiError.badRequest(
        'QUERY_TOKEN_FORBIDDEN',
        '禁止通过 URL 查询参数传递认证令牌，请改用 Authorization Bearer 头或首帧 JSON 认证',
      );
    }
  }
}

export interface WsServerSocketLike {
  accept(): void;
  send(data: string): void;
  close(code?: number, reason?: string): void;
  addEventListener(type: 'message', listener: (ev: { data: unknown }) => void): void;
  addEventListener(
    type: 'close',
    listener: (ev: { code?: number; reason?: string }) => void,
  ): void;
  addEventListener(type: 'error', listener: (ev: unknown) => void): void;
}

function safeClose(ws: WsServerSocketLike, code: number, reason: string): void {
  try {
    const safeCode = code >= 1000 && code <= 4999 && ![1004, 1005, 1006, 1015].includes(code) ? code : 1000;
    ws.close(safeCode, reason);
  } catch {
    // 忽略重复关闭异常
  }
}

function sendAuthErrorAndClose(
  ws: WsServerSocketLike,
  closeCode: number,
  code: string,
  message: string,
): void {
  try {
    ws.send(JSON.stringify({ type: 'auth_error', code, message }));
  } catch {
    // 忽略发送失败
  }
  safeClose(ws, closeCode, code);
}

/**
 * 浏览器端首帧 JSON 认证并在通过后桥接至按 user_id 分片的 `VaultHub` Durable Object：
 * - 未认证连接在 Worker 边缘限时 5 秒完成认证，超时发 `auth_error` + Close `4008`，零 DO 唤醒开销
 * - 认证通过后向上游 `VaultHub(userId)` 建立 Hibernatable WebSocket 并双向透传业务事件与 Close Code（含 `4003`/`4001`）
 */
export function attachFirstFrameAuthSession(params: {
  serverWs: WsServerSocketLike;
  env: WorkerEnv;
  config: RuntimeConfig;
  authTimeoutMs?: number;
  releaseHandshake?: () => void;
}): void {
  const { serverWs, env, config, authTimeoutMs = WS_AUTH_TIMEOUT_MS, releaseHandshake } = params;
  serverWs.accept();

  let settled = false;
  let closed = false;
  let upstreamWs: WsServerSocketLike | null = null;

  const authTimer = setTimeout(() => {
    if (settled || closed) {
      return;
    }
    settled = true;
    closed = true;
    releaseHandshake?.();
    sendAuthErrorAndClose(
      serverWs,
      WS_CLOSE_CODE.AUTH_TIMEOUT,
      'AUTH_TIMEOUT',
      'WebSocket 首帧认证超时',
    );
  }, authTimeoutMs);

  const cleanupTimer = () => {
    clearTimeout(authTimer);
  };

  serverWs.addEventListener('close', () => {
    closed = true;
    cleanupTimer();
    releaseHandshake?.();
    if (upstreamWs) {
      safeClose(upstreamWs, 1000, 'client_closed');
      upstreamWs = null;
    }
  });

  serverWs.addEventListener('error', () => {
    closed = true;
    cleanupTimer();
    releaseHandshake?.();
    if (upstreamWs) {
      safeClose(upstreamWs, 1011, 'client_error');
      upstreamWs = null;
    }
  });

  serverWs.addEventListener('message', (ev) => {
    if (closed) {
      return;
    }

    // 已认证阶段：仅做消息大小检查与透传给 VaultHub DO
    if (settled) {
      const byteLength = typeof ev.data === 'string'
        ? new TextEncoder().encode(ev.data).byteLength
        : ev.data instanceof ArrayBuffer ? ev.data.byteLength : 0;
      if (byteLength > WS_MAX_FRAME_BYTES) {
        safeClose(serverWs, 1009, 'message_too_big');
        return;
      }
      if (upstreamWs && typeof ev.data === 'string') {
        try {
          upstreamWs.send(ev.data);
        } catch {
          safeClose(serverWs, 1011, 'upstream_send_failed');
        }
      }
      return;
    }

    settled = true;
    cleanupTimer();

    void (async () => {
      if (typeof ev.data !== 'string') {
        sendAuthErrorAndClose(
          serverWs,
          WS_CLOSE_CODE.AUTH_ERROR_OR_EXPIRED,
          'INVALID_AUTH_FRAME',
          '首帧认证必须为 JSON 文本消息',
        );
        return;
      }

      if (new TextEncoder().encode(ev.data).byteLength > WS_MAX_FRAME_BYTES) {
        sendAuthErrorAndClose(
          serverWs,
          WS_CLOSE_CODE.AUTH_ERROR_OR_EXPIRED,
          'INVALID_AUTH_FRAME',
          '首帧认证消息大小超限',
        );
        return;
      }

      let frame: { type?: unknown; access_token?: unknown } | null;
      try {
        frame = JSON.parse(ev.data) as { type?: unknown; access_token?: unknown };
      } catch {
        sendAuthErrorAndClose(
          serverWs,
          WS_CLOSE_CODE.AUTH_ERROR_OR_EXPIRED,
          'INVALID_AUTH_FRAME',
          '首帧认证格式错误，期望 {"type":"auth","access_token":"..."}',
        );
        return;
      }

      if (!frame || typeof frame.access_token !== 'string') {
        sendAuthErrorAndClose(
          serverWs,
          WS_CLOSE_CODE.AUTH_ERROR_OR_EXPIRED,
          'INVALID_AUTH_FRAME',
          '首帧认证格式错误，期望 {"type":"auth","access_token":"..."}',
        );
        return;
      }

      if (frame.type !== 'auth') {
        sendAuthErrorAndClose(
          serverWs,
          WS_CLOSE_CODE.AUTH_ERROR_OR_EXPIRED,
          'INVALID_AUTH_FRAME',
          '首帧 type 必须为 auth',
        );
        return;
      }

      let auth;
      try {
        auth = await authenticateToken(env, config, frame.access_token);
      } catch (err) {
        const apiErr = err instanceof ApiError ? err : ApiError.unauthorized('INVALID_TOKEN', '访问令牌无效');
        sendAuthErrorAndClose(
          serverWs,
          WS_CLOSE_CODE.AUTH_ERROR_OR_EXPIRED,
          apiErr.code,
          apiErr.message,
        );
        return;
      }

      if (closed) {
        return;
      }

      // 认证通过：建立到对应 user_id VaultHub Durable Object 的内部 WebSocket 升级
      const hub = env.VAULT_HUB.getByName(auth.userId);
      const internalReq = new Request('https://vault-hub.internal/_internal/ws/connect', {
        headers: {
          Upgrade: 'websocket',
          'x-zv-user-id': auth.userId,
          'x-zv-device-id': auth.deviceId,
          'x-zv-exp': String(auth.exp),
        },
      });

      const upstreamResp = await hub.fetch(internalReq);
      if (upstreamResp.status === 429) {
        sendAuthErrorAndClose(
          serverWs,
          WS_CLOSE_CODE.RATE_LIMITED,
          'RATE_LIMITED',
          '当前账户活跃 WebSocket 连接数已达上限',
        );
        return;
      }

      const ws = (upstreamResp as Response & { webSocket?: WsServerSocketLike | null }).webSocket;
      if (upstreamResp.status !== 101 || !ws) {
        const error = (await upstreamResp.json()) as { error: { code: string; message: string } };
        sendAuthErrorAndClose(
          serverWs,
          WS_CLOSE_CODE.AUTH_ERROR_OR_EXPIRED,
          error.error.code,
          error.error.message,
        );
        return;
      }

      if (closed) {
        ws.accept();
        safeClose(ws, 1000, 'client_closed');
        return;
      }

      upstreamWs = ws;
      ws.accept();

      ws.addEventListener('message', (upEv) => {
        if (!closed && typeof upEv.data === 'string') {
          try {
            serverWs.send(upEv.data);
          } catch {
            safeClose(ws, 1011, 'downstream_send_failed');
          }
        }
      });

      ws.addEventListener('close', (upClose) => {
        if (!closed) {
          closed = true;
          safeClose(serverWs, upClose.code ?? 1000, upClose.reason ?? '');
        }
        upstreamWs = null;
      });

      ws.addEventListener('error', () => {
        if (!closed) {
          closed = true;
          safeClose(serverWs, 1011, 'upstream_error');
        }
        upstreamWs = null;
      });

      // 发送认证成功帧
      serverWs.send(JSON.stringify({ type: 'auth_ok' }));
    })().catch(() => {
      if (!closed) {
        sendAuthErrorAndClose(serverWs, WS_CLOSE_CODE.AUTH_ERROR_OR_EXPIRED, 'INTERNAL_ERROR', '实时同步通道初始化失败');
      }
    }).finally(() => releaseHandshake?.());
  });
}

export function createVaultHandlers(defaultRateLimiter: RateLimiter) {
  const maxPendingHandshakes = 256;
  let pendingHandshakes = 0;
  /**
   * GET /api/v1/vault/sync?since_revision=<n>&limit=<m>
   */
  const pull = async (c: Context<{ Bindings: WorkerEnv }>): Promise<Response> => {
    const config = loadRuntimeConfig(c.env);
    const auth = await requireAuthUser(c, config);

    const query = new URL(c.req.url).searchParams;

    const sinceRevision = parseStrictIntQuery(query, 'since_revision') ?? 0;
    if (sinceRevision < 0) {
      throw ApiError.badRequest('INVALID_REVISION', 'since_revision 不能为负数');
    }

    const limit = parseStrictIntQuery(query, 'limit') ?? undefined;
    if (limit !== undefined && (limit < 1 || limit > 1000)) {
      throw ApiError.badRequest('INVALID_QUERY', 'limit 必须在 1..=1000 之间');
    }

    const outcome = await pullSync(c.env.DB, auth.userId, sinceRevision, limit);
    return c.json(outcome);
  };

  /**
   * POST /api/v1/vault/sync
   * 经由按 user_id 分片的 VaultHub Durable Object 串行化写入，防止并发 revision 乱序，
   * 写入成功后立刻向该用户在线设备广播 `vault_updated`。
   */
  const push = async (c: Context<{ Bindings: WorkerEnv }>): Promise<Response> => {
    const config = loadRuntimeConfig(c.env);
    const auth = await requireAuthUser(c, config);
    const body = await readJsonBody<Record<string, unknown>>(c);
    const changes = validatePushChanges(body.changes);

    const outcome = await c.env.VAULT_HUB.getByName(auth.userId).executeSerializedSync(
      auth,
      changes,
    );
    if ('error' in outcome) {
      throw new ApiError(outcome.status, outcome.error.code, outcome.error.message);
    }
    return c.json(outcome);
  };

  /**
   * GET /api/v1/vault/ws
   */
  const ws = async (c: Context<{ Bindings: WorkerEnv }>): Promise<Response> => {
    const config = loadRuntimeConfig(c.env);
    const ip = extractClientIp(c.req.raw);
    defaultRateLimiter.checkAuth('ws', ip, undefined, config.rateLimitPerMin);

    assertNoQueryToken(c.req.raw.url);
    verifyWsOrigin(config.corsOrigins, c.req.raw);

    const upgrade = c.req.header('Upgrade');
    const authHeader = c.req.header('Authorization');

    // 路径 1：原生客户端携带 Authorization: Bearer <jwt> -> 鉴权后直连 VaultHub DO Hibernation
    if (authHeader !== undefined) {
      let token: string | null = null;
      if (authHeader.startsWith('Bearer ')) {
        token = authHeader.slice('Bearer '.length);
      } else if (authHeader.startsWith('bearer ')) {
        token = authHeader.slice('bearer '.length);
      }
      if (token === null || token.trim().length === 0) {
        throw ApiError.unauthorized('INVALID_AUTH_HEADER', '认证头必须使用 Bearer 格式');
      }

      const auth = await authenticateToken(c.env, config, token);
      if (!upgrade || upgrade.toLowerCase() !== 'websocket') {
        throw ApiError.badRequest('REQUEST_ERROR', '请求必须携带有效 WebSocket 升级头');
      }

      const hub = c.env.VAULT_HUB.getByName(auth.userId);
      const response = await hub.fetch(
        new Request('https://vault-hub.internal/_internal/ws/connect', {
          headers: {
            Upgrade: 'websocket',
            'x-zv-user-id': auth.userId,
            'x-zv-device-id': auth.deviceId,
            'x-zv-exp': String(auth.exp),
          },
        }),
      );
      // DO 返回的 HTTP 响应头不可变，复制后由外层写入安全和 CORS 头。
      return response.status === 101 ? response : new Response(response.body, response);
    }

    // 路径 2：浏览器客户端无 Authorization 头 -> Worker 升级并等待 5 秒首帧 JSON 认证
    if (!upgrade || upgrade.toLowerCase() !== 'websocket') {
      throw ApiError.badRequest('REQUEST_ERROR', '请求必须携带有效 WebSocket 升级头');
    }

    if (typeof WebSocketPair === 'undefined') {
      throw ApiError.internal('WebSocketPair unavailable in current runtime');
    }
    if (pendingHandshakes >= maxPendingHandshakes) {
      throw ApiError.tooManyRequests(3, '未认证 WebSocket 并发握手队列繁忙，请稍后重试');
    }

    const pair = new WebSocketPair();
    const client = pair[0];
    const server = pair[1];

    pendingHandshakes += 1;
    let released = false;
    attachFirstFrameAuthSession({
      serverWs: server,
      env: c.env,
      config,
      releaseHandshake() {
        if (!released) {
          released = true;
          pendingHandshakes -= 1;
        }
      },
    });

    return new Response(null, {
      status: 101,
      headers: SECURITY_HEADERS,
      webSocket: client,
    });
  };

  return { pull, push, ws };
}
