import { describe, expect, test } from 'bun:test';
import { ApiClient, type AuthTokenState, type FetchLike, ZvApiError } from '../src/index.js';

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
