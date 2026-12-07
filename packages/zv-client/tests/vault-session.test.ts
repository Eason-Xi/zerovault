import { describe, expect, test } from 'bun:test';
import {
  type EncryptedRecord,
  type FetchLike,
  MemoryStorage,
  type SyncPushChange,
  VaultSession,
  WasmCryptoProvider,
  WS_CLOSE_CODE,
  type WebSocketCloseEventLike,
  type WebSocketLike,
  generateUuid,
} from '../src/index.js';

function jsonRes(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

describe('VaultSession 状态机、内存清理、离线解锁与剪贴板倒计时', () => {
  test('锁定立即覆写清零 VaultKey 字节缓冲并清空内存明文与剪贴板', async () => {
    const crypto = await WasmCryptoProvider.create();
    const storage = new MemoryStorage();
    let clipboardLog: string[] = [];

    let rev = 0;
    const records = new Map<string, EncryptedRecord>();

    const mockFetch: FetchLike = async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      if (url.endsWith('/api/v1/auth/register')) {
        return jsonRes(201, {
          user_id: JSON.parse(String(init?.body)).user_id,
          device_id: generateUuid(),
          access_token: 'acc-1',
          expires_in: 900,
          refresh_token: 'ref-1',
          refresh_expires_at: '2027-01-01T00:00:00Z',
        });
      }
      if (url.includes('/api/v1/vault/sync') && init?.method === 'POST') {
        const body = JSON.parse(String(init.body)) as { changes: SyncPushChange[] };
        const accepted = [];
        for (const ch of body.changes) {
          rev += 1;
          records.set(ch.id, {
            id: ch.id,
            record_scope: ch.record_scope,
            revision: rev,
            deleted: ch.deleted,
            updated_at: '2026-12-06T00:00:00Z',
            envelope: ch.envelope,
          });
          accepted.push({
            id: ch.id,
            record_scope: ch.record_scope,
            revision: rev,
            updated_at: '2026-12-06T00:00:00Z',
          });
        }
        return jsonRes(200, { new_revision: rev, accepted, conflicts: [] });
      }
      if (url.includes('/api/v1/vault/sync') && init?.method === 'GET') {
        return jsonRes(200, {
          latest_revision: rev,
          records: Array.from(records.values()),
        });
      }
      if (url.endsWith('/api/v1/auth/logout')) {
        return jsonRes(200, { revoked: true });
      }
      throw new Error(`unexpected ${url}`);
    };

    const session = new VaultSession({
      crypto,
      storage,
      defaultServerUrl: 'http://mock-server',
      fetchFn: mockFetch,
      clipboardWriter: {
        async writeText(text: string) {
          clipboardLog.push(text);
        },
      },
    });

    await session.initialize();
    expect(session.getSnapshot().status).toBe('unauthenticated');

    const { recoveryKeyFormatted } = await session.register({
      serverUrl: 'http://mock-server',
      email: 'session@example.com',
      masterPassword: 'session-master-password',
    });
    expect(recoveryKeyFormatted.startsWith('ZV1-')).toBe(true);
    expect(session.getSnapshot().status).toBe('unlocked');

    const folder = await session.createFolder('工作');
    const item = await session.createItem({
      name: 'GitHub',
      folder_id: folder.id,
      data: {
        type: 'login',
        username: 'alice',
        password: 'pw-1',
        uris: [{ uri: 'https://github.com', match_mode: 'domain' }],
        totp: null,
        password_history: [],
      },
    });

    // 更新密码应自动记录 password_history
    await session.updateItem(item.id, {
      data: {
        type: 'login',
        username: 'alice',
        password: 'pw-2',
        uris: [{ uri: 'https://github.com', match_mode: 'domain' }],
        totp: null,
        password_history: [],
      },
    });
    expect(session.getSnapshot().items[0]?.data.type).toBe('login');
    const updatedData = session.getSnapshot().items[0]?.data;
    if (updatedData?.type === 'login') {
      expect(updatedData.password_history.length).toBe(1);
      expect(updatedData.password_history[0]?.password).toBe('pw-1');
    }

    // 复制敏感密码启动剪贴板倒计时
    await session.copySecret('pw-2', '密码');
    expect(clipboardLog[clipboardLog.length - 1]).toBe('pw-2');
    expect(session.getSnapshot().clipboard.active).toBe(true);

    // 捕获内部密钥 Uint8Array 引用，验证 lock() 后逐字节清零
    const keyRef = session.inspectVaultKeyBufferForTesting();
    expect(keyRef).not.toBeNull();
    expect(keyRef!.some((b) => b !== 0)).toBe(true);

    await session.lock();

    // 密钥缓冲区全被 0x00 覆写，状态切为 locked，内存明文与剪贴板清空
    expect(keyRef!.every((b) => b === 0)).toBe(true);
    expect(session.inspectVaultKeyBufferForTesting()).toBeNull();
    expect(session.getSnapshot().status).toBe('locked');
    expect(session.getSnapshot().items.length).toBe(0);
    expect(session.getSnapshot().folders.length).toBe(0);
    expect(clipboardLog[clipboardLog.length - 1]).toBe('');
    expect(session.getSnapshot().clipboard.active).toBe(false);

    // 验证完全离线解锁可从加密缓存还原明文
    await expect(session.unlock('wrong-password')).rejects.toThrow();
    await session.unlock('session-master-password');
    expect(session.getSnapshot().status).toBe('unlocked');
    expect(session.getSnapshot().items.length).toBe(1);
    expect(session.getSnapshot().folders.length).toBe(1);

    // 软删除 -> 恢复 -> 彻底擦除（隐藏墓碑）
    await session.softDeleteItem(item.id);
    expect(session.getSnapshot().items[0]?.deleted_at).toBeTruthy();
    await session.restoreItem(item.id);
    expect(session.getSnapshot().items[0]?.deleted_at).toBeNull();
    await session.purgeItem(item.id);
    expect(session.getSnapshot().items.length).toBe(0);

    await session.logout();
    expect(session.getSnapshot().status).toBe('unauthenticated');
    expect(await storage.getAccount()).toBeNull();
  });

  test('WS 收到 4003 主动断连自动清空密钥切回 unauthenticated 并设置中文提示；主动 logout 不误报', async () => {
    const crypto = await WasmCryptoProvider.create();
    let lastWs: {
      closeCalls: number;
      triggerOpen: () => void;
      triggerAuthOk: () => void;
      triggerClose: (code: number, reason: string) => void;
    } | null = null;

    const createSession = () => {
      const storage = new MemoryStorage();
      const mockFetch: FetchLike = async (input, init) => {
        const url = typeof input === 'string' ? input : input.toString();
        if (url.endsWith('/api/v1/auth/register')) {
          return jsonRes(201, {
            user_id: JSON.parse(String(init?.body)).user_id,
            device_id: generateUuid(),
            access_token: 'acc-ws',
            expires_in: 900,
            refresh_token: 'ref-ws',
            refresh_expires_at: '2027-01-01T00:00:00Z',
          });
        }
        if (url.endsWith('/api/v1/auth/logout')) {
          // 模拟服务端先推送 WS 4003 再返回 logout HTTP 200 的竞态场景
          lastWs?.triggerClose(WS_CLOSE_CODE.SESSION_REVOKED, 'session_revoked');
          return jsonRes(200, { revoked: true });
        }
        return jsonRes(200, { latest_revision: 0, has_more: false, records: [] });
      };

      const session = new VaultSession({
        crypto,
        storage,
        defaultServerUrl: 'http://mock-server',
        fetchFn: mockFetch,
        webSocketFactory: (): WebSocketLike => {
          const sock: WebSocketLike = {
            readyState: 0,
            onopen: null,
            onmessage: null,
            onerror: null,
            onclose: null,
            send: () => {},
            close: () => {
              if (lastWs) lastWs.closeCalls += 1;
            },
          };
          lastWs = {
            closeCalls: 0,
            triggerOpen: () => {
              (sock as { readyState: number }).readyState = 1;
              sock.onopen?.({});
            },
            triggerAuthOk: () => {
              sock.onmessage?.({ data: JSON.stringify({ type: 'auth_ok' }) });
            },
            triggerClose: (code, reason) => {
              (sock as { readyState: number }).readyState = 3;
              sock.onclose?.({ code, reason } as WebSocketCloseEventLike);
            },
          };
          return sock;
        },
      });
      return { session, storage };
    };

    // 1. 远端踢出引发 WS 4003 断连 -> 密钥清零 + 登出 + sessionNotice 非空
    const remoteEnv = createSession();
    await remoteEnv.session.initialize();
    await remoteEnv.session.register({
      serverUrl: 'http://mock-server',
      email: 'ws-kick@example.com',
      masterPassword: 'ws-kick-password-123',
    });
    lastWs!.triggerOpen();
    lastWs!.triggerAuthOk();
    expect(remoteEnv.session.getSnapshot().syncStatus.wsStatus).toBe('connected');

    const keyBuf = remoteEnv.session.inspectVaultKeyBufferForTesting();
    expect(keyBuf).not.toBeNull();

    lastWs!.triggerClose(WS_CLOSE_CODE.SESSION_REVOKED, 'session_revoked');
    await new Promise((r) => setTimeout(r, 30));

    expect(keyBuf!.every((b) => b === 0)).toBe(true);
    expect(remoteEnv.session.inspectVaultKeyBufferForTesting()).toBeNull();
    expect(remoteEnv.session.getSnapshot().status).toBe('unauthenticated');
    expect(remoteEnv.session.getSnapshot().sessionNotice).toContain('失效');

    // 2. 主动 logout 先停止 WS，不会误报 sessionNotice
    const selfEnv = createSession();
    await selfEnv.session.initialize();
    await selfEnv.session.register({
      serverUrl: 'http://mock-server',
      email: 'ws-logout@example.com',
      masterPassword: 'ws-logout-password-123',
    });
    lastWs!.triggerOpen();
    lastWs!.triggerAuthOk();

    await selfEnv.session.logout();
    expect(selfEnv.session.getSnapshot().status).toBe('unauthenticated');
    expect(selfEnv.session.getSnapshot().sessionNotice).toBeNull();
  });
});

test('锁定期间拒绝旧原生授权，空闲锁定销毁当前会话句柄', async () => {
  const crypto = await WasmCryptoProvider.create();
  const storage = new MemoryStorage();
  const serverUrl = 'http://mock-server';
  const session = new VaultSession({
    crypto,
    storage,
    defaultServerUrl: serverUrl,
    clearNativeSession: async () => {},
    webSocketFactory: () => {
      throw new Error('此状态机测试不建立 WebSocket');
    },
    fetchFn: async (input, init) => {
      if (String(input).endsWith('/auth/register')) {
        return jsonRes(201, {
          user_id: JSON.parse(String(init?.body)).user_id,
          device_id: generateUuid(),
          access_token: 'test-access',
          expires_in: 900,
          refresh_token: 'test-refresh',
          refresh_expires_at: '2099-01-01T00:00:00Z',
        });
      }
      return jsonRes(200, { latest_revision: 0, records: [] });
    },
  });
  await session.initialize();
  await session.register({ serverUrl, email: 'native@example.com', masterPassword: 'synthetic-master' });
  await session.lock();

  let reply!: (handle: string) => void;
  let started!: () => void;
  const authentication = new Promise<string>((resolve) => { reply = resolve; });
  const didStart = new Promise<void>((resolve) => { started = resolve; });
  const pending = session.unlockWithNative(() => {
    started();
    return authentication;
  });
  await didStart;
  await session.lock();
  reply('native:expired');
  await expect(pending).rejects.toThrow('会话已变化');
  expect(session.getSnapshot().status).toBe('locked');
  expect(session.inspectVaultKeyBufferForTesting()).toBeNull();

  await session.unlockWithNative(async () => 'native:current');
  expect(session.getSnapshot().status).toBe('unlocked');
  expect(session.inspectVaultKeyBufferForTesting()).toBeNull();

  const autoLocked = new Promise<void>((resolve) => {
    const unsubscribe = session.subscribe(() => {
      if (session.getSnapshot().status === 'locked') {
        unsubscribe();
        resolve();
      }
    });
  });
  await session.updatePreferences({ autoLockMinutes: 1 / 600 });
  await autoLocked;
  expect(session.getSnapshot().status).toBe('locked');
  expect(session.inspectVaultKeyBufferForTesting()).toBeNull();
  await session.updatePreferences({ autoLockMinutes: 0 });

  await session.unlock('synthetic-master');
  expect(session.getSnapshot().status).toBe('unlocked');
  await session.lock();
});
