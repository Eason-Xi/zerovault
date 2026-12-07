import { describe, expect, test } from 'bun:test';
import {
  ApiClient,
  type AuthTokenState,
  type EncryptedRecord,
  MemoryStorage,
  SyncEngine,
  type VaultItem,
  WasmCryptoProvider,
  WS_CLOSE_CODE,
  type WebSocketCloseEventLike,
  type WebSocketLike,
  ZvApiError,
  generateUuid,
} from '../src/index.js';

function jsonRes(status: number, body: unknown, headers?: Record<string, string>): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json', ...headers },
  });
}

class MockWebSocket implements WebSocketLike {
  readyState = 0; // CONNECTING
  onopen: ((ev: unknown) => void) | null = null;
  onmessage: ((ev: { data: unknown }) => void) | null = null;
  onerror: ((ev: unknown) => void) | null = null;
  onclose: ((ev: WebSocketCloseEventLike) => void) | null = null;

  readonly url: string;
  readonly sentFrames: string[] = [];
  readonly closeCalls: Array<{ code?: number; reason?: string }> = [];

  constructor(url: string) {
    this.url = url;
  }

  send(data: string): void {
    this.sentFrames.push(data);
  }

  close(code?: number, reason?: string): void {
    this.closeCalls.push({ code, reason });
    if (this.readyState === 3) {
      return;
    }
    this.readyState = 3;
    this.onclose?.({ code: code ?? 1000, reason: reason ?? '' });
  }

  triggerOpen(): void {
    this.readyState = 1;
    this.onopen?.({});
  }

  triggerMessage(payload: unknown): void {
    this.onmessage?.({
      data: typeof payload === 'string' ? payload : JSON.stringify(payload),
    });
  }

  triggerServerClose(code: number, reason = ''): void {
    this.readyState = 3;
    this.onclose?.({ code, reason });
  }
}

async function createSeededSyncEnv() {
  const crypto = await WasmCryptoProvider.create();
  const storage = new MemoryStorage();
  const reg = await crypto.prepareRegister({
    email: 'ws-sync@example.com',
    masterPassword: 'ws-sync-master-password',
  });
  const userId = reg.bundle.user_id;
  const deviceId = generateUuid();
  const vaultKeyB64 = reg.vault_key_b64;

  await storage.setAccount({
    serverUrl: 'http://mock-server',
    userId,
    email: 'ws-sync@example.com',
    deviceId,
    accessToken: 'access-1',
    accessExpiresAt: new Date(Date.now() + 900_000).toISOString(),
    refreshToken: 'refresh-1',
    refreshExpiresAt: new Date(Date.now() + 86400_000).toISOString(),
    kdf: reg.bundle.kdf,
    kdfSalt: reg.bundle.kdf_salt,
    masterWrappedVaultKey: reg.bundle.master_wrapped_vault_key,
    lastSyncedRevision: 0,
  });

  return { crypto, storage, userId, deviceId, vaultKeyB64 };
}

async function makeEncryptedRecord(params: {
  crypto: WasmCryptoProvider;
  vaultKeyB64: string;
  userId: string;
  id: string;
  name: string;
  revision: number;
}): Promise<EncryptedRecord> {
  const item: VaultItem = {
    id: params.id,
    name: params.name,
    folder_id: null,
    tags: [],
    favorite: false,
    custom_fields: [],
    notes: null,
    data: {
      type: 'login',
      username: 'user',
      password: 'pw',
      uris: [],
      totp: null,
      password_history: [],
    },
    created_at: '2026-12-06T00:00:00Z',
    updated_at: '2026-12-06T00:00:00Z',
    deleted_at: null,
  };
  const envelope = await params.crypto.encryptRecord({
    vault_key_b64: params.vaultKeyB64,
    user_id: params.userId,
    record_id: params.id,
    record_scope: 'item',
    data: item,
  });
  return {
    id: params.id,
    record_scope: 'item',
    revision: params.revision,
    deleted: false,
    updated_at: '2026-12-06T00:00:00Z',
    envelope,
  };
}

describe('SyncEngine WebSocket 首帧认证、防重连风暴与 has_more 分页拉取', () => {
  test('WS 首帧 JSON 认证：URL 无 ?token=，收到 auth_ok 后进入 connected 并响应远端推送', async () => {
    const { crypto, storage, userId, deviceId, vaultKeyB64 } = await createSeededSyncEnv();
    const serverRec = await makeEncryptedRecord({
      crypto,
      vaultKeyB64,
      userId,
      id: generateUuid(),
      name: 'Remote Item',
      revision: 1,
    });

    let pullCalls = 0;
    const api = new ApiClient({
      serverUrl: 'http://mock-server',
      getAuthTokens: () => ({
        accessToken: 'access-1',
        accessExpiresAt: new Date(Date.now() + 900_000).toISOString(),
        refreshToken: 'refresh-1',
      }),
      fetchFn: async (input, init) => {
        const url = typeof input === 'string' ? input : input.toString();
        if (url.includes('/api/v1/vault/sync') && init?.method === 'GET') {
          pullCalls += 1;
          return jsonRes(200, {
            latest_revision: 1,
            has_more: false,
            records: [serverRec],
          });
        }
        throw new Error(`unexpected request: ${url}`);
      },
    });

    const sockets: MockWebSocket[] = [];
    const engine = new SyncEngine({
      api,
      storage,
      crypto,
      getVaultKeyB64: () => vaultKeyB64,
      webSocketFactory: (url) => {
        const ws = new MockWebSocket(url);
        sockets.push(ws);
        return ws;
      },
    });

    engine.startRealtime();
    await new Promise((r) => setTimeout(r, 10));

    expect(sockets.length).toBe(1);
    const sock = sockets[0]!;
    expect(sock.url).toBe('ws://mock-server/api/v1/vault/ws');
    expect(sock.url.includes('token=')).toBe(false);

    sock.triggerOpen();
    expect(sock.sentFrames.length).toBe(1);
    expect(JSON.parse(sock.sentFrames[0]!)).toEqual({
      type: 'auth',
      access_token: 'access-1',
    });
    // 未收到 auth_ok 前不能处于 connected 状态，且忽略未认证的 vault_updated
    expect(engine.getStatus().wsStatus).toBe('connecting');
    sock.triggerMessage({ type: 'vault_updated', revision: 1 });
    await new Promise((r) => setTimeout(r, 15));
    expect(pullCalls).toBe(0);

    // 收到 auth_ok 后进入 connected
    sock.triggerMessage({ type: 'auth_ok' });
    expect(engine.getStatus().wsStatus).toBe('connected');

    // 忽略本设备自身推送
    sock.triggerMessage({
      type: 'vault_updated',
      revision: 1,
      source_device_id: deviceId,
    });
    await new Promise((r) => setTimeout(r, 15));
    expect(pullCalls).toBe(0);

    // 收到其他设备推送后触发增量同步
    sock.triggerMessage({
      type: 'vault_updated',
      revision: 1,
      source_device_id: generateUuid(),
    });
    await new Promise((r) => setTimeout(r, 30));
    expect(pullCalls).toBe(1);
    const cached = await storage.getRecord(serverRec.id);
    expect(cached).not.toBeNull();

    engine.stopRealtime();
  });

  test('收到 Close 4003 与首帧 auth_error SESSION_REVOKED 时触发 onSessionRevoked 且不重连', async () => {
    for (const mode of ['close-4003', 'auth-error-revoked'] as const) {
      const { crypto, storage, vaultKeyB64 } = await createSeededSyncEnv();
      const revokedErrors: ZvApiError[] = [];

      const api = new ApiClient({
        serverUrl: 'http://mock-server',
        allowInsecureHttp: true,
        getAuthTokens: () => ({
          accessToken: 'access-1',
          accessExpiresAt: new Date(Date.now() + 900_000).toISOString(),
          refreshToken: 'refresh-1',
        }),
        onSessionRevoked: (err) => {
          revokedErrors.push(err);
        },
      });

      const sockets: MockWebSocket[] = [];
      const engine = new SyncEngine({
        api,
        storage,
        crypto,
        getVaultKeyB64: () => vaultKeyB64,
        wsBaseRetryMs: 10,
        webSocketFactory: (url) => {
          const ws = new MockWebSocket(url);
          sockets.push(ws);
          return ws;
        },
      });

      engine.startRealtime();
      await new Promise((r) => setTimeout(r, 10));
      const sock = sockets[0]!;
      sock.triggerOpen();

      if (mode === 'close-4003') {
        sock.triggerMessage({ type: 'auth_ok' });
        sock.triggerServerClose(WS_CLOSE_CODE.SESSION_REVOKED, 'session_revoked');
      } else {
        sock.triggerMessage({
          type: 'auth_error',
          code: 'SESSION_REVOKED',
          message: '设备会话已被撤销',
        });
        sock.triggerServerClose(WS_CLOSE_CODE.AUTH_ERROR_OR_EXPIRED, 'SESSION_REVOKED');
      }

      // 等待足够长时间确认无重连风暴
      await new Promise((r) => setTimeout(r, 80));
      expect(sockets.length).toBe(1);
      expect(revokedErrors.length).toBe(1);
      expect(revokedErrors[0]!.code).toBe('SESSION_REVOKED');
      expect(engine.getStatus().wsStatus).toBe('disconnected');
    }
  });

  test('WS 收到 4001 token_expired 后自动刷新 JWT 并使用新 Token 重连成功', async () => {
    const { crypto, storage, vaultKeyB64 } = await createSeededSyncEnv();
    let refreshCount = 0;

    const api = new ApiClient({
      serverUrl: 'http://mock-server',
      getAuthTokens: () => ({
        accessToken: refreshCount === 0 ? 'access-1' : 'access-2',
        accessExpiresAt: new Date(Date.now() + 900_000).toISOString(),
        refreshToken: refreshCount === 0 ? 'refresh-1' : 'refresh-2',
      }),
      onTokensRefreshed: async (session) => {
        const acc = await storage.getAccount();
        if (acc) {
          await storage.setAccount({
            ...acc,
            accessToken: session.access_token,
            accessExpiresAt: new Date(Date.now() + session.expires_in * 1000).toISOString(),
            refreshToken: session.refresh_token,
          });
        }
      },
      fetchFn: async (input) => {
        const url = typeof input === 'string' ? input : input.toString();
        if (url.endsWith('/api/v1/auth/refresh')) {
          refreshCount += 1;
          return jsonRes(200, {
            user_id: 'u1',
            device_id: 'd1',
            access_token: 'access-2',
            expires_in: 900,
            refresh_token: 'refresh-2',
            refresh_expires_at: '2027-01-01T00:00:00Z',
          });
        }
        throw new Error(`unexpected ${url}`);
      },
    });

    const sockets: MockWebSocket[] = [];
    const engine = new SyncEngine({
      api,
      storage,
      crypto,
      getVaultKeyB64: () => vaultKeyB64,
      wsBaseRetryMs: 20,
      webSocketFactory: (url) => {
        const ws = new MockWebSocket(url);
        sockets.push(ws);
        return ws;
      },
    });

    engine.startRealtime();
    await new Promise((r) => setTimeout(r, 10));
    expect(sockets.length).toBe(1);
    sockets[0]!.triggerOpen();
    sockets[0]!.triggerMessage({ type: 'auth_ok' });

    // 服务端因 Access JWT 到期主动发送 4001
    sockets[0]!.triggerServerClose(WS_CLOSE_CODE.AUTH_ERROR_OR_EXPIRED, 'token_expired');

    await new Promise((r) => setTimeout(r, 100));
    expect(refreshCount).toBe(1);
    expect(sockets.length).toBe(2);

    sockets[1]!.triggerOpen();
    expect(JSON.parse(sockets[1]!.sentFrames[0]!)).toEqual({
      type: 'auth',
      access_token: 'access-2',
    });
    sockets[1]!.triggerMessage({ type: 'auth_ok' });
    expect(engine.getStatus().wsStatus).toBe('connected');

    engine.stopRealtime();
  });

  test('防重连风暴：连续 4001 超限、4029 限流长退避、以及普通断连达上限后停止自动重连', async () => {
    // 1. 连续 4001 超过 wsMaxAuthFailures 后中止重连
    {
      const { crypto, storage, vaultKeyB64 } = await createSeededSyncEnv();
      let tokens: AuthTokenState = {
        accessToken: 'a0',
        accessExpiresAt: new Date(Date.now() + 900_000).toISOString(),
        refreshToken: 'r0',
      };
      let n = 0;

      const api = new ApiClient({
        serverUrl: 'http://mock-server',
        getAuthTokens: () => tokens,
        onTokensRefreshed: async (s) => {
          tokens = {
            accessToken: s.access_token,
            accessExpiresAt: new Date(Date.now() + s.expires_in * 1000).toISOString(),
            refreshToken: s.refresh_token,
          };
          const acc = await storage.getAccount();
          if (acc) {
            await storage.setAccount({
              ...acc,
              accessToken: tokens.accessToken,
              refreshToken: tokens.refreshToken,
            });
          }
        },
        fetchFn: async (input) => {
          const url = typeof input === 'string' ? input : input.toString();
          if (url.endsWith('/api/v1/auth/refresh')) {
            n += 1;
            return jsonRes(200, {
              user_id: 'u1',
              device_id: 'd1',
              access_token: `a${n}`,
              expires_in: 900,
              refresh_token: `r${n}`,
              refresh_expires_at: '2027-01-01T00:00:00Z',
            });
          }
          throw new Error(`unexpected ${url}`);
        },
      });

      const sockets: MockWebSocket[] = [];
      const engine = new SyncEngine({
        api,
        storage,
        crypto,
        getVaultKeyB64: () => vaultKeyB64,
        wsBaseRetryMs: 10,
        wsMaxRetryMs: 20,
        wsMaxAuthFailures: 2,
        webSocketFactory: (url) => {
          const ws = new MockWebSocket(url);
          sockets.push(ws);
          queueMicrotask(() => {
            ws.triggerOpen();
            ws.triggerMessage({
              type: 'auth_error',
              code: 'INVALID_TOKEN',
              message: '认证失败',
            });
            ws.triggerServerClose(WS_CLOSE_CODE.AUTH_ERROR_OR_EXPIRED, 'INVALID_TOKEN');
          });
          return ws;
        },
      });

      engine.startRealtime();
      await new Promise((r) => setTimeout(r, 700));
      // 最多建连 1 + 2 = 3 次（第 3 次失败超过 wsMaxAuthFailures=2 即停止）
      expect(sockets.length).toBe(3);
      expect(engine.getStatus().wsStatus).toBe('disconnected');
      expect(engine.getStatus().lastError).toContain('认证连续失败');
    }

    // 2. 4029 RATE_LIMITED 强制遵守 wsRateLimitMinRetryMs 长退避
    {
      const { crypto, storage, vaultKeyB64 } = await createSeededSyncEnv();
      const api = new ApiClient({ serverUrl: 'http://mock-server', allowInsecureHttp: true });
      const sockets: MockWebSocket[] = [];
      const engine = new SyncEngine({
        api,
        storage,
        crypto,
        getVaultKeyB64: () => vaultKeyB64,
        wsBaseRetryMs: 10,
        wsMaxRetryMs: 20,
        wsRateLimitMinRetryMs: 150,
        webSocketFactory: (url) => {
          const ws = new MockWebSocket(url);
          sockets.push(ws);
          return ws;
        },
      });

      engine.startRealtime();
      await new Promise((r) => setTimeout(r, 15));
      expect(sockets.length).toBe(1);
      sockets[0]!.triggerOpen();
      sockets[0]!.triggerServerClose(WS_CLOSE_CODE.RATE_LIMITED, 'RATE_LIMITED');

      await new Promise((r) => setTimeout(r, 80));
      expect(sockets.length).toBe(1); // 仍在长退避中
      await new Promise((r) => setTimeout(r, 120));
      expect(sockets.length).toBe(2);
      engine.stopRealtime();
    }

    // 3. 普通断连超过 wsMaxReconnectAttempts 后停止重连，且首帧认证超时会主动 close(4008)
    {
      const { crypto, storage, vaultKeyB64 } = await createSeededSyncEnv();
      const api = new ApiClient({ serverUrl: 'http://mock-server', allowInsecureHttp: true });
      const sockets: MockWebSocket[] = [];
      const engine = new SyncEngine({
        api,
        storage,
        crypto,
        getVaultKeyB64: () => vaultKeyB64,
        wsAuthTimeoutMs: 15,
        wsBaseRetryMs: 10,
        wsMaxRetryMs: 15,
        wsMaxReconnectAttempts: 2,
        webSocketFactory: (url) => {
          const ws = new MockWebSocket(url);
          sockets.push(ws);
          queueMicrotask(() => {
            ws.triggerOpen();
            // 不回 auth_ok，触发客户端 wsAuthTimeoutMs 超时主动 close(4008)
          });
          return ws;
        },
      });

      engine.startRealtime();
      await new Promise((r) => setTimeout(r, 800));
      // 首次 + 2 次重连 = 3 次，随后停止
      expect(sockets.length).toBe(3);
      expect(sockets[0]!.closeCalls[0]?.code).toBe(WS_CLOSE_CODE.AUTH_TIMEOUT);
      expect(engine.getStatus().wsStatus).toBe('disconnected');
      expect(engine.getStatus().lastError).toContain('重连次数已达上限');
    }
  });

  test('has_more 多页拉取：按 revision 游标循环拉齐全部记录后才推进 lastSyncedRevision', async () => {
    const { crypto, storage, userId, vaultKeyB64 } = await createSeededSyncEnv();

    const serverRecords: EncryptedRecord[] = [];
    for (let rev = 1; rev <= 5; rev += 1) {
      serverRecords.push(
        await makeEncryptedRecord({
          crypto,
          vaultKeyB64,
          userId,
          id: generateUuid(),
          name: `PageItem-${rev}`,
          revision: rev,
        }),
      );
    }

    const pullQueries: Array<{ since: number; limit: number | null }> = [];
    const api = new ApiClient({
      serverUrl: 'http://mock-server',
      getAuthTokens: () => ({
        accessToken: 'access-1',
        accessExpiresAt: new Date(Date.now() + 900_000).toISOString(),
        refreshToken: 'refresh-1',
      }),
      fetchFn: async (input) => {
        const url = new URL(typeof input === 'string' ? input : input.toString());
        const since = Number(url.searchParams.get('since_revision') ?? '0');
        const limitParam = url.searchParams.get('limit');
        const limit = limitParam ? Number(limitParam) : 1000;
        pullQueries.push({ since, limit: limitParam ? Number(limitParam) : null });

        const filtered = serverRecords.filter((r) => r.revision > since);
        const page = filtered.slice(0, limit);
        const hasMore = filtered.length > limit;
        return jsonRes(200, {
          latest_revision: 6, // 模拟末尾存在空洞或更大修订号，验证最后才推进到 latest_revision
          has_more: hasMore,
          records: page,
        });
      },
    });

    const engine = new SyncEngine({
      api,
      storage,
      crypto,
      getVaultKeyB64: () => vaultKeyB64,
      pullPageLimit: 2,
    });

    const res = await engine.syncNow();
    expect(res.pulled).toBe(5);
    expect(res.latestRevision).toBe(6);
    expect(pullQueries).toEqual([
      { since: 0, limit: 2 },
      { since: 2, limit: 2 },
      { since: 4, limit: 2 },
    ]);
    expect((await storage.listRecords()).length).toBe(5);
    expect((await storage.getAccount())?.lastSyncedRevision).toBe(6);
  });

  test('has_more 分页防死循环：超过 maxPullPages 或游标未推进立即报错中止', async () => {
    // 1. 超过 maxPullPages 保护
    {
      const { crypto, storage, userId, vaultKeyB64 } = await createSeededSyncEnv();
      let rev = 0;
      const api = new ApiClient({
        serverUrl: 'http://mock-server',
        allowInsecureHttp: true,
        getAuthTokens: () => ({
          accessToken: 'access-1',
          accessExpiresAt: new Date(Date.now() + 900_000).toISOString(),
          refreshToken: 'refresh-1',
        }),
        fetchFn: async () => {
          rev += 1;
          const rec = await makeEncryptedRecord({
            crypto,
            vaultKeyB64,
            userId,
            id: generateUuid(),
            name: `Loop-${rev}`,
            revision: rev,
          });
          return jsonRes(200, {
            latest_revision: 999,
            has_more: true,
            records: [rec],
          });
        },
      });

      const engine = new SyncEngine({
        api,
        storage,
        crypto,
        getVaultKeyB64: () => vaultKeyB64,
        pullPageLimit: 1,
        maxPullPages: 3,
      });

      await expect(engine.syncNow()).rejects.toMatchObject({
        code: 'SYNC_PAGINATION_LIMIT',
      });
    }

    // 2. has_more: true 但 records 为空或游标未递增保护
    {
      const { crypto, storage, vaultKeyB64 } = await createSeededSyncEnv();
      const api = new ApiClient({
        serverUrl: 'http://mock-server',
        allowInsecureHttp: true,
        getAuthTokens: () => ({
          accessToken: 'access-1',
          accessExpiresAt: new Date(Date.now() + 900_000).toISOString(),
          refreshToken: 'refresh-1',
        }),
        fetchFn: async () =>
          jsonRes(200, {
            latest_revision: 10,
            has_more: true,
            records: [],
          }),
      });

      const engine = new SyncEngine({
        api,
        storage,
        crypto,
        getVaultKeyB64: () => vaultKeyB64,
        pullPageLimit: 2,
      });

      await expect(engine.syncNow()).rejects.toMatchObject({
        code: 'SYNC_PAGINATION_STALLED',
      });
    }
  });
});
