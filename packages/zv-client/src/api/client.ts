import {
  API_ERROR_MESSAGES_ZH,
  FATAL_SESSION_ERROR_CODES,
  TOKEN_EXPIRED_ERROR_CODES,
  ZvApiError,
} from '../errors.js';
import type {
  ApiErrorBody,
  AuthSessionResponse,
  DeviceListResponse,
  HealthResponse,
  LoginRequest,
  LoginResponse,
  LogoutResponse,
  PreloginRequest,
  PreloginResponse,
  PullSyncResponse,
  PushSyncRequest,
  PushSyncResponse,
  RecoverChallengeRequest,
  RecoverChallengeResponse,
  RecoverCompleteRequest,
  RecoverCompleteResponse,
  RegisterRequest,
  RevokeDeviceResponse,
  RotatePasswordRequest,
  RotatePasswordResponse,
  RotateRecoveryRequest,
  RotateRecoveryResponse,
} from '../types/api.js';

export interface AuthTokenState {
  accessToken: string;
  accessExpiresAt: string;
  refreshToken: string;
}

export type FetchLike = (
  input: RequestInfo | URL,
  init?: RequestInit,
) => Promise<Response>;

export interface ApiClientOptions {
  serverUrl?: string;
  fetchFn?: FetchLike;
  /** 是否允许向非本地回环地址发起明文 HTTP 请求（生产默认 false，防止元数据与令牌在公网裸奔） */
  allowInsecureHttp?: boolean;
  getAuthTokens?: () => AuthTokenState | null;
  onTokensRefreshed?: (session: AuthSessionResponse) => Promise<void> | void;
  onSessionRevoked?: (error: ZvApiError) => Promise<void> | void;
}

/**
 * 判断主机名是否属于本地安全回环地址（RFC 8252 / W3C Secure Contexts）
 */
export function isLoopbackHostname(hostname: string): boolean {
  const lower = hostname.trim().toLowerCase();
  if (!lower) return false;
  if (lower === 'localhost' || lower.endsWith('.localhost')) {
    return true;
  }
  if (lower === '[::1]' || lower === '::1') {
    return true;
  }
  if (/^127(?:\.\d{1,3}){3}$/.test(lower)) {
    return lower
      .split('.')
      .every((octet) => Number.parseInt(octet, 10) >= 0 && Number.parseInt(octet, 10) <= 255);
  }
  return false;
}

/**
 * 校验并规范化服务端基础地址：
 * - 仅允许 https: 或本地回环 http:（除非显式开启 allowInsecureHttp）
 * - 拒绝内嵌用户名/密码凭据或非法 URL
 */
export function validateServerUrl(
  url: string,
  options?: { allowInsecureHttp?: boolean },
): string {
  const clean = url.trim().replace(/\/+$/, '');
  if (!clean) {
    return '';
  }

  let parsed: URL;
  try {
    parsed = new URL(clean);
  } catch {
    throw new ZvApiError(0, 'INVALID_SERVER_URL', '无效的 ZeroVault 服务端地址格式');
  }

  const protocol = parsed.protocol.toLowerCase();
  if (protocol !== 'https:' && protocol !== 'http:') {
    throw new ZvApiError(
      0,
      'INVALID_SERVER_URL',
      '服务端地址仅支持 HTTPS（或本地回环 HTTP）协议',
    );
  }

  if (parsed.username || parsed.password) {
    throw new ZvApiError(0, 'INVALID_SERVER_URL', '服务端地址中禁止内嵌用户名或密码');
  }

  if (
    protocol === 'http:' &&
    !options?.allowInsecureHttp &&
    !isLoopbackHostname(parsed.hostname)
  ) {
    throw new ZvApiError(
      0,
      'INSECURE_HTTP_FORBIDDEN',
      API_ERROR_MESSAGES_ZH.INSECURE_HTTP_FORBIDDEN!,
    );
  }

  return clean;
}

/**
 * ZeroVault HTTP REST & WebSocket 客户端
 *
 * 内置 Refresh Token 单飞并发锁，防止多个并行 401 请求重复轮换同一 refresh_token
 * 触发服务端重放检测（REFRESH_TOKEN_REUSED）并吊销设备会话。
 */
export class ApiClient {
  private serverUrl: string;
  private readonly fetchFn: FetchLike;
  private readonly allowInsecureHttp: boolean;
  private getAuthTokens?: () => AuthTokenState | null;
  private onTokensRefreshed?: (session: AuthSessionResponse) => Promise<void> | void;
  private onSessionRevoked?: (error: ZvApiError) => Promise<void> | void;
  private refreshInFlight: Promise<AuthSessionResponse> | null = null;

  constructor(options: ApiClientOptions = {}) {
    this.allowInsecureHttp = options.allowInsecureHttp ?? Boolean(options.fetchFn);
    this.serverUrl = options.serverUrl
      ? validateServerUrl(options.serverUrl, {
          allowInsecureHttp: this.allowInsecureHttp,
        })
      : '';
    this.fetchFn = options.fetchFn ?? ((input, init) => globalThis.fetch(input, init));
    this.getAuthTokens = options.getAuthTokens;
    this.onTokensRefreshed = options.onTokensRefreshed;
    this.onSessionRevoked = options.onSessionRevoked;
  }

  isInsecureHttpAllowed(): boolean {
    return this.allowInsecureHttp;
  }

  setServerUrl(url: string): void {
    this.serverUrl = validateServerUrl(url, {
      allowInsecureHttp: this.allowInsecureHttp,
    });
  }

  getServerUrl(): string {
    return this.serverUrl;
  }

  setAuthHooks(hooks: {
    getAuthTokens: () => AuthTokenState | null;
    onTokensRefreshed: (session: AuthSessionResponse) => Promise<void> | void;
    onSessionRevoked: (error: ZvApiError) => Promise<void> | void;
  }): void {
    this.getAuthTokens = hooks.getAuthTokens;
    this.onTokensRefreshed = hooks.onTokensRefreshed;
    this.onSessionRevoked = hooks.onSessionRevoked;
  }

  /**
   * 构造无查询参数的 WebSocket 订阅地址（AUD-04：严禁拼接 ?token=，改用首帧 JSON 认证）
   */
  buildWebSocketUrl(_deprecatedAccessToken?: string): string {
    const base = this.requireServerUrl();
    const wsBase = base.replace(/^https:\/\//i, 'wss://').replace(/^http:\/\//i, 'ws://');
    return `${wsBase}/api/v1/vault/ws`;
  }

  /**
   * 通知会话已被撤销（供 SyncEngine 收到 WS 4003 / auth_error 时联动本地登出锁定）
   */
  async notifySessionRevoked(error: ZvApiError): Promise<void> {
    await this.onSessionRevoked?.(error);
  }

  private requireServerUrl(): string {
    if (!this.serverUrl) {
      throw new ZvApiError(0, 'NO_SERVER_URL', '尚未配置 ZeroVault 服务端地址');
    }
    return validateServerUrl(this.serverUrl, {
      allowInsecureHttp: this.allowInsecureHttp,
    });
  }

  private async parseErrorResponse(res: Response): Promise<ZvApiError> {
    const retryAfterHeader = res.headers.get('Retry-After');
    const parsedRetry = retryAfterHeader ? Number.parseInt(retryAfterHeader, 10) : Number.NaN;
    const retryAfterSeconds =
      Number.isFinite(parsedRetry) && parsedRetry > 0 ? parsedRetry : undefined;

    try {
      const body = (await res.json()) as Partial<ApiErrorBody>;
      if (typeof body?.error?.code === 'string' && body.error.code.length > 0) {
        const code = body.error.code;
        const rawMessage =
          typeof body.error.message === 'string' ? body.error.message.trim() : '';
        const message =
          rawMessage ||
          API_ERROR_MESSAGES_ZH[code] ||
          `服务端请求失败（HTTP ${res.status}）`;
        return new ZvApiError(res.status, code, message, retryAfterSeconds);
      }
    } catch {
      // 响应体非标准 JSON
    }

    return new ZvApiError(
      res.status,
      `HTTP_${res.status}`,
      `服务端请求失败（HTTP ${res.status}）`,
      retryAfterSeconds,
    );
  }

  private async rawRequest<T>(
    path: string,
    init: RequestInit,
  ): Promise<T> {
    const url = `${this.requireServerUrl()}${path}`;
    let res: Response;
    try {
      res = await this.fetchFn(url, init);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      throw new ZvApiError(0, 'NETWORK_ERROR', `无法连接到服务端：${msg}`);
    }

    if (!res.ok) {
      throw await this.parseErrorResponse(res);
    }
    return (await res.json()) as T;
  }

  /**
   * 发起受保护请求：自动注入 Bearer Token，处理过期 401 并通过单飞锁安全刷新后重试一次
   */
  private async authedRequest<T>(
    path: string,
    options: { method: string; body?: unknown },
  ): Promise<T> {
    let tokens = this.getAuthTokens?.() ?? null;
    if (!tokens?.accessToken) {
      throw new ZvApiError(401, 'MISSING_TOKEN', '当前未登录或缺少访问令牌');
    }

    // 临近或已过期时先经由单飞锁预刷新
    const expiresMs = Date.parse(tokens.accessExpiresAt);
    if (Number.isFinite(expiresMs) && expiresMs - Date.now() <= 5_000 && tokens.refreshToken) {
      const refreshed = await this.refreshWithSingleFlight(tokens.refreshToken);
      tokens = {
        accessToken: refreshed.access_token,
        accessExpiresAt: new Date(Date.now() + refreshed.expires_in * 1000).toISOString(),
        refreshToken: refreshed.refresh_token,
      };
    }

    const usedAccessToken = tokens.accessToken;
    const usedRefreshToken = tokens.refreshToken;
    const headers: Record<string, string> = {
      Authorization: `Bearer ${usedAccessToken}`,
    };
    let bodyStr: string | undefined;
    if (options.body !== undefined) {
      headers['Content-Type'] = 'application/json';
      bodyStr = JSON.stringify(options.body);
    }

    try {
      return await this.rawRequest<T>(path, {
        method: options.method,
        headers,
        body: bodyStr,
      });
    } catch (err) {
      if (!(err instanceof ZvApiError)) {
        throw err;
      }

      if (FATAL_SESSION_ERROR_CODES.has(err.code)) {
        await this.onSessionRevoked?.(err);
        throw err;
      }

      if (err.status === 401 && TOKEN_EXPIRED_ERROR_CODES.has(err.code)) {
        const latestTokens = this.getAuthTokens?.() ?? null;
        // 若并发请求已提前刷新出新 Access Token，直接使用新 Token 重试，不重复消耗 Refresh Token
        let nextAccessToken: string;
        if (latestTokens && latestTokens.accessToken !== usedAccessToken) {
          nextAccessToken = latestTokens.accessToken;
        } else if (latestTokens?.refreshToken) {
          const refreshed = await this.refreshWithSingleFlight(
            usedRefreshToken || latestTokens.refreshToken,
          );
          nextAccessToken = refreshed.access_token;
        } else {
          await this.onSessionRevoked?.(err);
          throw err;
        }

        try {
          return await this.rawRequest<T>(path, {
            method: options.method,
            headers: {
              ...headers,
              Authorization: `Bearer ${nextAccessToken}`,
            },
            body: bodyStr,
          });
        } catch (retryErr) {
          if (retryErr instanceof ZvApiError && retryErr.status === 401) {
            await this.onSessionRevoked?.(retryErr);
          }
          throw retryErr;
        }
      }

      throw err;
    }
  }

  /**
   * 刷新会话令牌（单飞并发锁）
   */
  async refreshWithSingleFlight(expectedRefreshToken?: string): Promise<AuthSessionResponse> {
    if (this.refreshInFlight) {
      return this.refreshInFlight;
    }

    const current = this.getAuthTokens?.() ?? null;
    const tokenToUse = current?.refreshToken || expectedRefreshToken;
    if (!tokenToUse) {
      const err = new ZvApiError(401, 'INVALID_REFRESH_TOKEN', '缺少刷新令牌');
      await this.onSessionRevoked?.(err);
      throw err;
    }

    // 若另一个刚刚结束的刷新已经替换掉了 expectedRefreshToken，无需再发请求
    if (
      expectedRefreshToken &&
      current?.refreshToken &&
      current.refreshToken !== expectedRefreshToken
    ) {
      return {
        user_id: '',
        device_id: '',
        access_token: current.accessToken,
        expires_in: Math.max(
          0,
          Math.floor((Date.parse(current.accessExpiresAt) - Date.now()) / 1000),
        ),
        refresh_token: current.refreshToken,
        refresh_expires_at: '',
      };
    }

    const task = (async () => {
      try {
        const res = await this.refresh(tokenToUse);
        await this.onTokensRefreshed?.(res);
        return res;
      } catch (err) {
        if (err instanceof ZvApiError && FATAL_SESSION_ERROR_CODES.has(err.code)) {
          await this.onSessionRevoked?.(err);
        }
        throw err;
      } finally {
        this.refreshInFlight = null;
      }
    })();

    this.refreshInFlight = task;
    return task;
  }

  health(): Promise<HealthResponse> {
    return this.rawRequest<HealthResponse>('/health', { method: 'GET' });
  }

  prelogin(req: PreloginRequest): Promise<PreloginResponse> {
    return this.rawRequest<PreloginResponse>('/api/v1/auth/prelogin', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(req),
    });
  }

  register(req: RegisterRequest): Promise<AuthSessionResponse> {
    return this.rawRequest<AuthSessionResponse>('/api/v1/auth/register', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(req),
    });
  }

  login(req: LoginRequest): Promise<LoginResponse> {
    return this.rawRequest<LoginResponse>('/api/v1/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(req),
    });
  }

  refresh(refreshToken: string): Promise<AuthSessionResponse> {
    return this.rawRequest<AuthSessionResponse>('/api/v1/auth/refresh', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ refresh_token: refreshToken }),
    });
  }

  logout(): Promise<LogoutResponse> {
    return this.authedRequest<LogoutResponse>('/api/v1/auth/logout', {
      method: 'POST',
    });
  }

  rotatePassword(req: RotatePasswordRequest): Promise<RotatePasswordResponse> {
    return this.authedRequest<RotatePasswordResponse>('/api/v1/auth/rotate-password', {
      method: 'POST',
      body: req,
    });
  }

  rotateRecovery(req: RotateRecoveryRequest): Promise<RotateRecoveryResponse> {
    return this.authedRequest<RotateRecoveryResponse>('/api/v1/auth/rotate-recovery', {
      method: 'POST',
      body: req,
    });
  }

  recoverChallenge(req: RecoverChallengeRequest): Promise<RecoverChallengeResponse> {
    return this.rawRequest<RecoverChallengeResponse>('/api/v1/auth/recover/challenge', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(req),
    });
  }

  recoverComplete(req: RecoverCompleteRequest): Promise<RecoverCompleteResponse> {
    return this.rawRequest<RecoverCompleteResponse>('/api/v1/auth/recover/complete', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(req),
    });
  }

  pullSync(sinceRevision = 0, limit?: number): Promise<PullSyncResponse> {
    const params = new URLSearchParams({
      since_revision: String(sinceRevision),
    });
    if (limit !== undefined) {
      const normalized = Math.min(1000, Math.max(1, Math.trunc(limit)));
      params.set('limit', String(normalized));
    }
    return this.authedRequest<PullSyncResponse>(
      `/api/v1/vault/sync?${params.toString()}`,
      { method: 'GET' },
    );
  }

  pushSync(req: PushSyncRequest): Promise<PushSyncResponse> {
    return this.authedRequest<PushSyncResponse>('/api/v1/vault/sync', {
      method: 'POST',
      body: req,
    });
  }

  listDevices(): Promise<DeviceListResponse> {
    return this.authedRequest<DeviceListResponse>('/api/v1/devices', {
      method: 'GET',
    });
  }

  revokeDevice(deviceId: string): Promise<RevokeDeviceResponse> {
    return this.authedRequest<RevokeDeviceResponse>(
      `/api/v1/devices/${encodeURIComponent(deviceId)}`,
      { method: 'DELETE' },
    );
  }
}
