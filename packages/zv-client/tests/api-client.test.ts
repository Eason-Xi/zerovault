import { describe, expect, test } from 'bun:test';
import {
  ApiClient,
  type AuthTokenState,
  type FetchLike,
  formatErrorMessage,
  validateServerUrl,
  ZvApiError,
} from '../src/index.js';

function jsonRes(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

describe('ApiClient Refresh 单飞并发锁与会话吊销保护', () => {
  test('5 路并发 401 INVALID_TOKEN 仅触发 1 次 /auth/refresh，并全部用新令牌重试成功', async () => {
    let tokens: AuthTokenState = {
      accessToken: 'expired-access-1',
      accessExpiresAt: new Date(Date.now() + 60_000).toISOString(),
      refreshToken: 'refresh-token-1',
    };

    let refreshCount = 0;
    let revokedCalled = 0;

    const mockFetch: FetchLike = async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      if (url.endsWith('/api/v1/auth/refresh')) {
        refreshCount += 1;
        const parsed = JSON.parse(String(init?.body)) as { refresh_token: string };
        expect(parsed.refresh_token).toBe('refresh-token-1');
        // 模拟网络延迟，让后续并发请求命中单飞锁
        await new Promise((r) => setTimeout(r, 30));
        return jsonRes(200, {
          user_id: 'u1',
          device_id: 'd1',
          access_token: 'fresh-access-2',
          expires_in: 900,
          refresh_token: 'refresh-token-2',
          refresh_expires_at: '2027-01-01T00:00:00Z',
        });
      }

      if (url.includes('/api/v1/vault/sync')) {
        const auth = (init?.headers as Record<string, string>)?.Authorization;
        if (auth === 'Bearer fresh-access-2') {
          return jsonRes(200, { latest_revision: 7, records: [] });
        }
        return jsonRes(401, {
          error: { code: 'INVALID_TOKEN', message: '令牌已过期' },
        });
      }

      throw new Error(`unexpected URL: ${url}`);
    };

    const client = new ApiClient({
      serverUrl: 'http://localhost:8080',
      fetchFn: mockFetch,
      getAuthTokens: () => tokens,
      onTokensRefreshed: (session) => {
        tokens = {
          accessToken: session.access_token,
          accessExpiresAt: new Date(Date.now() + session.expires_in * 1000).toISOString(),
          refreshToken: session.refresh_token,
        };
      },
      onSessionRevoked: () => {
        revokedCalled += 1;
      },
    });

    const results = await Promise.all([
      client.pullSync(0),
      client.pullSync(0),
      client.pullSync(0),
      client.pullSync(0),
      client.pullSync(0),
    ]);

    expect(refreshCount).toBe(1);
    expect(revokedCalled).toBe(0);
    expect(tokens.accessToken).toBe('fresh-access-2');
    expect(tokens.refreshToken).toBe('refresh-token-2');
    for (const r of results) {
      expect(r.latest_revision).toBe(7);
    }
  });

  test('收到 SESSION_REVOKED 时不尝试 refresh 并立即触发 onSessionRevoked', async () => {
    let refreshCount = 0;
    let revokedCode = '';

    const client = new ApiClient({
      serverUrl: 'http://localhost:8080',
      fetchFn: async (input) => {
        const url = typeof input === 'string' ? input : input.toString();
        if (url.endsWith('/api/v1/auth/refresh')) {
          refreshCount += 1;
        }
        return jsonRes(401, {
          error: { code: 'SESSION_REVOKED', message: '会话已被撤销' },
        });
      },
      getAuthTokens: () => ({
        accessToken: 'a1',
        accessExpiresAt: new Date(Date.now() + 60_000).toISOString(),
        refreshToken: 'r1',
      }),
      onSessionRevoked: (err) => {
        revokedCode = err.code;
      },
    });

    await expect(client.listDevices()).rejects.toBeInstanceOf(ZvApiError);
    expect(refreshCount).toBe(0);
    expect(revokedCode).toBe('SESSION_REVOKED');
  });

  test('refresh 返回 REFRESH_TOKEN_REUSED 时立即触发 onSessionRevoked', async () => {
    let revokedCode = '';

    const client = new ApiClient({
      serverUrl: 'http://localhost:8080',
      fetchFn: async (input) => {
        const url = typeof input === 'string' ? input : input.toString();
        if (url.endsWith('/api/v1/auth/refresh')) {
          return jsonRes(401, {
            error: {
              code: 'REFRESH_TOKEN_REUSED',
              message: '检测到刷新令牌重放',
            },
          });
        }
        return jsonRes(401, {
          error: { code: 'INVALID_TOKEN', message: '令牌已过期' },
        });
      },
      getAuthTokens: () => ({
        accessToken: 'a1',
        accessExpiresAt: new Date(Date.now() + 60_000).toISOString(),
        refreshToken: 'r1',
      }),
      onSessionRevoked: (err) => {
        revokedCode = err.code;
      },
    });

    await expect(client.pullSync(0)).rejects.toBeInstanceOf(ZvApiError);
    expect(revokedCode).toBe('REFRESH_TOKEN_REUSED');
  });
});

describe('ApiClient WS URL、分页参数与统一 JSON 错误中文格式化', () => {
  test('buildWebSocketUrl 不再拼接 ?token=（兼容带参旧调用与无参新调用）', () => {
    const httpClient = new ApiClient({ serverUrl: 'http://127.0.0.1:8080/' });
    expect(httpClient.buildWebSocketUrl()).toBe('ws://127.0.0.1:8080/api/v1/vault/ws');
    expect(httpClient.buildWebSocketUrl('secret-jwt-token')).toBe(
      'ws://127.0.0.1:8080/api/v1/vault/ws',
    );
    expect(httpClient.buildWebSocketUrl().includes('token=')).toBe(false);

    const httpsClient = new ApiClient({ serverUrl: 'https://vault.example.com' });
    expect(httpsClient.buildWebSocketUrl('secret')).toBe(
      'wss://vault.example.com/api/v1/vault/ws',
    );
  });

  test('pullSync 支持可选 limit 分页参数（钳制 1..=1000）与 has_more 解析', async () => {
    const requestedUrls: string[] = [];
    const client = new ApiClient({
      serverUrl: 'http://localhost:8080',
      getAuthTokens: () => ({
        accessToken: 'acc-1',
        accessExpiresAt: new Date(Date.now() + 60_000).toISOString(),
        refreshToken: 'ref-1',
      }),
      fetchFn: async (input) => {
        const url = typeof input === 'string' ? input : input.toString();
        requestedUrls.push(url);
        return jsonRes(200, {
          latest_revision: 12,
          has_more: true,
          records: [],
        });
      },
    });

    const r1 = await client.pullSync(0);
    expect(r1.latest_revision).toBe(12);
    expect(r1.has_more).toBe(true);
    expect(requestedUrls[0]).toBe('http://localhost:8080/api/v1/vault/sync?since_revision=0');

    await client.pullSync(5, 200);
    expect(requestedUrls[1]).toBe(
      'http://localhost:8080/api/v1/vault/sync?since_revision=5&limit=200',
    );

    await client.pullSync(5, 0);
    expect(requestedUrls[2]).toBe(
      'http://localhost:8080/api/v1/vault/sync?since_revision=5&limit=1',
    );

    await client.pullSync(5, 5000);
    expect(requestedUrls[3]).toBe(
      'http://localhost:8080/api/v1/vault/sync?since_revision=5&limit=1000',
    );
  });

  test('统一 JSON 错误解析并输出清晰中文提示（含无枚举登录/恢复错误与 Retry-After）', async () => {
    const cases: Array<{
      status: number;
      code: string;
      message: string;
      retryAfter?: string;
      expectedContains: string;
    }> = [
      {
        status: 400,
        code: 'INVALID_VERIFIER',
        message: '认证凭证编码或长度无效',
        expectedContains: '认证凭证',
      },
      {
        status: 401,
        code: 'INVALID_CREDENTIALS',
        message: '邮箱或认证凭证无效',
        expectedContains: '邮箱或主密码无效',
      },
      {
        status: 401,
        code: 'INVALID_RECOVERY_CREDENTIALS',
        message: '邮箱或恢复码凭证无效',
        expectedContains: '邮箱或恢复码无效',
      },
      {
        status: 400,
        code: 'INVALID_EMAIL',
        message: 'email contains control characters',
        expectedContains: '邮箱格式不合法',
      },
      {
        status: 400,
        code: 'ENVELOPE_TOO_LARGE',
        message: '单条记录密文超过 256 KiB 上限',
        expectedContains: '256 KiB',
      },
      {
        status: 400,
        code: 'QUERY_TOKEN_FORBIDDEN',
        message: '禁止通过 URL 查询参数传递认证令牌',
        expectedContains: '查询参数',
      },
      {
        status: 403,
        code: 'ORIGIN_NOT_ALLOWED',
        message: 'Origin not allowed',
        expectedContains: '来源（Origin）未被服务端允许',
      },
      {
        status: 413,
        code: 'PAYLOAD_TOO_LARGE',
        message: '请求体大小超过 4 MiB 上限',
        expectedContains: '4 MiB',
      },
      {
        status: 429,
        code: 'RATE_LIMITED',
        message: '请求过于频繁',
        retryAfter: '12',
        expectedContains: '请 12 秒后重试',
      },
      {
        status: 503,
        code: 'SERVER_BUSY',
        message: '认证服务当前并发繁忙，请稍后重试',
        retryAfter: '2',
        expectedContains: '请 2 秒后重试',
      },
    ];

    for (const c of cases) {
      const headers: Record<string, string> = { 'Content-Type': 'application/json' };
      if (c.retryAfter) {
        headers['Retry-After'] = c.retryAfter;
      }
      const client = new ApiClient({
        serverUrl: 'http://localhost:8080',
        fetchFn: async () =>
          new Response(JSON.stringify({ error: { code: c.code, message: c.message } }), {
            status: c.status,
            headers,
          }),
      });

      let caught: unknown;
      try {
        await client.prelogin({ email: 'alice@example.com' });
      } catch (err) {
        caught = err;
      }
      expect(caught).toBeInstanceOf(ZvApiError);
      const apiErr = caught as ZvApiError;
      expect(apiErr.status).toBe(c.status);
      expect(apiErr.code).toBe(c.code);
      const formatted = formatErrorMessage(apiErr);
      expect(formatted).toContain(c.expectedContains);
    }
  });

  test('NEW-03: 默认强制拒绝非回环明文 HTTP 远程地址，放行本地回环与 HTTPS', () => {
    expect(validateServerUrl('https://vault.example.com/')).toBe('https://vault.example.com');
    expect(validateServerUrl('http://127.0.0.1:8080/')).toBe('http://127.0.0.1:8080');
    expect(validateServerUrl('http://localhost:5173/')).toBe('http://localhost:5173');
    expect(validateServerUrl('http://[::1]:8080/')).toBe('http://[::1]:8080');

    expect(() => validateServerUrl('http://vault.example.com:8080')).toThrow(ZvApiError);
    try {
      new ApiClient({ serverUrl: 'http://vault.example.com' });
      throw new Error('should have thrown');
    } catch (err) {
      expect(err).toBeInstanceOf(ZvApiError);
      expect((err as ZvApiError).code).toBe('INSECURE_HTTP_FORBIDDEN');
    }
  });
});
