import { describe, expect, test } from 'bun:test';
import { loadRuntimeConfig } from '../src/config.js';
import { MAX_WS_PER_USER } from '../src/types.js';
import { attachFirstFrameAuthSession } from '../src/routes/vault.js';
import { InMemoryWebSocket } from './helpers/mock-vault-hub.js';
import {
  createTestHarness,
  makeRecordEnvelope,
  makeRegisterPayload,
} from './helpers/test-app.js';

function flushMicrotasks(ms = 20): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

describe('WebSocket 实时同步与 VaultHub Durable Object 协议测试', () => {
  test('严格拒绝 ?token= 查询参数（不区分大小写 -> 400 QUERY_TOKEN_FORBIDDEN）', async () => {
    const h = createTestHarness();
    try {
      const r1 = await h.request('/api/v1/vault/ws?token=secret-jwt', {
        headers: { Upgrade: 'websocket' },
      });
      expect(r1.status).toBe(400);
      expect(await r1.json()).toMatchObject({ error: { code: 'QUERY_TOKEN_FORBIDDEN' } });

      const r2 = await h.request('/api/v1/vault/ws?foo=1&TOKEN=secret-jwt', {
        headers: { Upgrade: 'websocket' },
      });
      expect(r2.status).toBe(400);
      expect(await r2.json()).toMatchObject({ error: { code: 'QUERY_TOKEN_FORBIDDEN' } });
    } finally {
      h.cleanup();
    }
  });

  test('Origin 白名单与同源校验（非法跨源 -> 403 ORIGIN_NOT_ALLOWED）', async () => {
    const h = createTestHarness({ ZV_CORS_ORIGINS: 'https://allowed.zerovault.test' });
    try {
      const badOrigin = await h.request('/api/v1/vault/ws', {
        headers: {
          Upgrade: 'websocket',
          Origin: 'https://evil.example.com',
        },
      });
      expect(badOrigin.status).toBe(403);
      expect(await badOrigin.json()).toMatchObject({ error: { code: 'ORIGIN_NOT_ALLOWED' } });

      // 同源允许通过 Origin 校验（缺升级头则继续走到 400 REQUEST_ERROR）
      const sameOrigin = await h.request('https://zerovault.test/api/v1/vault/ws', {
        headers: {
          Origin: 'https://zerovault.test',
        },
      });
      expect(sameOrigin.status).toBe(400);
      expect(await sameOrigin.json()).toMatchObject({ error: { code: 'REQUEST_ERROR' } });

      // 白名单 Origin 允许通过 Origin 校验
      const whitelisted = await h.request('https://zerovault.test/api/v1/vault/ws', {
        headers: {
          Origin: 'https://allowed.zerovault.test',
        },
      });
      expect(whitelisted.status).toBe(400);
      expect(await whitelisted.json()).toMatchObject({ error: { code: 'REQUEST_ERROR' } });
    } finally {
      h.cleanup();
    }
  });

  test('原生客户端 Authorization: Bearer 直连 VaultHub DO 升级、广播与 Close 4003', async () => {
    const h = createTestHarness();
    try {
      const reg = makeRegisterPayload();
      const session = (await (await h.jsonRequest('/api/v1/auth/register', reg)).json()) as {
        user_id: string;
        device_id: string;
        access_token: string;
      };

      // 错误 Auth Header 格式 -> 401 INVALID_AUTH_HEADER
      const badAuth = await h.request('/api/v1/vault/ws', {
        headers: { Upgrade: 'websocket', Authorization: 'Basic abc' },
      });
      expect(badAuth.status).toBe(401);
      expect(await badAuth.json()).toMatchObject({ error: { code: 'INVALID_AUTH_HEADER' } });

      // 合法 Bearer 直连升级
      const wsRes = (await h.request('/api/v1/vault/ws', {
        headers: {
          Upgrade: 'websocket',
          Authorization: `Bearer ${session.access_token}`,
        },
      })) as Response & { webSocket?: InMemoryWebSocket };
      expect(wsRes.status).toBe(101);
      expect(wsRes.webSocket).toBeDefined();

      const clientWs = wsRes.webSocket!;
      clientWs.accept();

      // 推送变更应立刻广播 vault_updated
      const pushRes = await h.jsonRequest(
        '/api/v1/vault/sync',
        {
          changes: [
            {
              id: crypto.randomUUID(),
              record_scope: 'item',
              expected_revision: 0,
              deleted: false,
              envelope: makeRecordEnvelope(),
            },
          ],
        },
        { token: session.access_token },
      );
      expect(pushRes.status).toBe(200);
      await flushMicrotasks();

      expect(clientWs.receivedMessages.length).toBe(1);
      expect(JSON.parse(clientWs.receivedMessages[0]!)).toEqual({
        type: 'vault_updated',
        revision: 1,
        source_device_id: session.device_id,
      });

      // 登出立刻触发主动 Close 4003
      await h.request('/api/v1/auth/logout', {
        method: 'POST',
        headers: { Authorization: `Bearer ${session.access_token}` },
      });
      await flushMicrotasks();
      expect(clientWs.closedWith).toEqual({ code: 4003, reason: 'session_revoked' });
    } finally {
      h.cleanup();
    }
  });

  test('浏览器端首帧 JSON 认证：成功 auth_ok、广播、Close 4003、错 token 4001、超时 4008 与 16 连接上限 4029', async () => {
    const h = createTestHarness();
    try {
      const config = loadRuntimeConfig(h.env);
      const reg = makeRegisterPayload();
      const session = (await (await h.jsonRequest('/api/v1/auth/register', reg)).json()) as {
        user_id: string;
        device_id: string;
        access_token: string;
      };

      // 1. 首帧认证成功 -> auth_ok -> 收到 vault_updated -> 踢出收到 Close 4003
      const [client1, server1] = InMemoryWebSocket.createPair();
      client1.accept();
      attachFirstFrameAuthSession({ serverWs: server1, env: h.env, config });
      client1.send(JSON.stringify({ type: 'auth', access_token: session.access_token }));
      await flushMicrotasks();

      expect(client1.receivedMessages.length).toBe(1);
      expect(JSON.parse(client1.receivedMessages[0]!)).toEqual({ type: 'auth_ok' });

      await h.jsonRequest(
        '/api/v1/vault/sync',
        {
          changes: [
            {
              id: crypto.randomUUID(),
              record_scope: 'folder',
              expected_revision: 0,
              deleted: false,
              envelope: makeRecordEnvelope(),
            },
          ],
        },
        { token: session.access_token },
      );
      await flushMicrotasks();
      expect(JSON.parse(client1.receivedMessages[1]!)).toEqual({
        type: 'vault_updated',
        revision: 1,
        source_device_id: session.device_id,
      });

      // 2. 错 token -> auth_error + Close 4001
      const [clientBad, serverBad] = InMemoryWebSocket.createPair();
      clientBad.accept();
      attachFirstFrameAuthSession({ serverWs: serverBad, env: h.env, config });
      clientBad.send(JSON.stringify({ type: 'auth', access_token: 'invalid.jwt.token' }));
      await flushMicrotasks();
      expect(JSON.parse(clientBad.receivedMessages[0]!)).toMatchObject({
        type: 'auth_error',
        code: 'INVALID_TOKEN',
      });
      expect(clientBad.closedWith?.code).toBe(4001);

      // 3. 首帧超时 -> auth_error(AUTH_TIMEOUT) + Close 4008
      const [clientTimeout, serverTimeout] = InMemoryWebSocket.createPair();
      clientTimeout.accept();
      attachFirstFrameAuthSession({
        serverWs: serverTimeout,
        env: h.env,
        config,
        authTimeoutMs: 40,
      });
      await flushMicrotasks(70);
      expect(JSON.parse(clientTimeout.receivedMessages[0]!)).toMatchObject({
        type: 'auth_error',
        code: 'AUTH_TIMEOUT',
      });
      expect(clientTimeout.closedWith?.code).toBe(4008);

      // 4. 单用户 16 并发连接上限 -> 第 17 条收到 auth_error(RATE_LIMITED) + Close 4029
      const extraClients: InMemoryWebSocket[] = [];
      for (let i = 1; i < MAX_WS_PER_USER; i += 1) {
        const [c, s] = InMemoryWebSocket.createPair();
        c.accept();
        attachFirstFrameAuthSession({ serverWs: s, env: h.env, config });
        c.send(JSON.stringify({ type: 'auth', access_token: session.access_token }));
        extraClients.push(c);
      }
      await flushMicrotasks(40);
      expect(h.hubs.getByName(session.user_id).activeSocketCount).toBe(MAX_WS_PER_USER);

      const [client17, server17] = InMemoryWebSocket.createPair();
      client17.accept();
      attachFirstFrameAuthSession({ serverWs: server17, env: h.env, config });
      client17.send(JSON.stringify({ type: 'auth', access_token: session.access_token }));
      await flushMicrotasks(40);
      expect(JSON.parse(client17.receivedMessages[0]!)).toMatchObject({
        type: 'auth_error',
        code: 'RATE_LIMITED',
      });
      expect(client17.closedWith?.code).toBe(4029);

      // 5. 踢出设备 -> client1 与其余活跃连接均立刻收到 Close 4003
      await h.request(`/api/v1/devices/${session.device_id}`, {
        method: 'DELETE',
        headers: { Authorization: `Bearer ${session.access_token}` },
      });
      await flushMicrotasks(30);
      expect(client1.closedWith).toEqual({ code: 4003, reason: 'session_revoked' });
      expect(extraClients[0]!.closedWith).toEqual({ code: 4003, reason: 'session_revoked' });
    } finally {
      h.cleanup();
    }
  });
});
