import { expect, test } from 'bun:test';
import { mkdtempSync, rmSync } from 'node:fs';
import { request } from 'node:http';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { convertV4MiniflareOptions, Miniflare } from 'miniflare';
import { encodeBase64Url } from '../src/crypto/encoding.js';
import { makeRecordEnvelope, makeRegisterPayload, TEST_JWT_SECRET, TEST_PRELOGIN_PEPPER } from './helpers/test-app.js';

async function startWorker() {
  const bundle = await Bun.build({
    entrypoints: [new URL('../src/index.ts', import.meta.url).pathname],
    external: ['cloudflare:workers'],
    target: 'browser',
  });
  const mf = new Miniflare(convertV4MiniflareOptions({
    name: 'zerovault-test',
    modules: [{ type: 'ESModule', path: 'worker.js', contents: await bundle.outputs[0]!.text() }],
    compatibilityDate: '2026-12-07',
    d1Databases: ['DB'],
    durableObjects: { VAULT_HUB: { className: 'VaultHub', useSQLite: true } },
    bindings: {
      ZV_JWT_SECRET: TEST_JWT_SECRET,
      ZV_PRELOGIN_PEPPER: TEST_PRELOGIN_PEPPER,
      ZV_CORS_ORIGINS: 'https://client.example.com',
    },
  }));
  try {
    const db = await mf.getD1Database('DB');
    const migration = await Bun.file(new URL('../migrations/0001_init.sql', import.meta.url)).text();
    await db.batch(migration.replace(/^--.*$/gm, '').split(';').map((s) => s.trim()).filter(Boolean).map((s) => db.prepare(s)));
    return { mf, db, root: new URL(await mf.ready) };
  } catch (error) {
    await mf.dispose();
    throw error;
  }
}

test('workerd 使用真实 D1、VaultHub 休眠连接与生产 PBKDF2 完成同步及撤销', async () => {
  const { mf, db, root } = await startWorker();
  try {
    const register = makeRegisterPayload();
    const send = (path: string, body: unknown, token?: string) =>
      fetch(new URL(`/api/v1/${path}`, root), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', ...(token ? { Authorization: `Bearer ${token}` } : {}) },
        ...(body === null ? {} : { body: JSON.stringify(body) }),
      });
    const registered = await send('auth/register', register);
    const credentials = await registered.json();
    expect(registered.status, JSON.stringify(credentials)).toBe(201);
    const stored = await db.prepare('SELECT auth_verifier_hash FROM users WHERE id = ?').bind(register.user_id).first<string>('auth_verifier_hash');
    expect(stored).toStartWith('pbkdf2-sha256$100000$');

    const wsUrl = new URL('/api/v1/vault/ws', root);
    wsUrl.protocol = 'ws:';
    const browserSocket = new WebSocket(wsUrl, { headers: { Origin: 'https://client.example.com' } });
    const authFrame = Promise.withResolvers<string>();
    const updateFrame = Promise.withResolvers<string>();
    const closed = Promise.withResolvers<number>();
    browserSocket.addEventListener('open', () => browserSocket.send(JSON.stringify({
      type: 'auth',
      access_token: credentials.access_token,
    })));
    browserSocket.addEventListener('error', (ev) => authFrame.reject(new Error(String(ev))));
    browserSocket.addEventListener('message', (ev) => {
      if (JSON.parse(ev.data).type === 'vault_updated') updateFrame.resolve(ev.data);
      else authFrame.resolve(ev.data);
    });
    browserSocket.addEventListener('close', (ev) => closed.resolve(ev.code));
    expect(await authFrame.promise).toBe('{"type":"auth_ok"}');
    await mf.unsafeEvictDurableObject('zerovault-test', 'VaultHub', {
      name: register.user_id,
      webSockets: 'hibernate',
    });

    const changes = [{ id: crypto.randomUUID(), record_scope: 'item', expected_revision: 0, deleted: false, envelope: makeRecordEnvelope() }];
    const writes = await Promise.all([
      send('vault/sync', { changes }, credentials.access_token),
      send('vault/sync', { changes }, credentials.access_token),
    ]);
    const outcomes = await Promise.all(writes.map((response) => response.json()));
    expect(writes.map((response) => response.status), JSON.stringify(outcomes)).toEqual([200, 200]);
    expect(outcomes.map((outcome) => outcome.accepted.length).sort()).toEqual([0, 1]);
    expect(outcomes.find((outcome) => outcome.conflicts.length > 0).conflicts[0].server_record.revision).toBe(1);
    expect(JSON.parse(await updateFrame.promise)).toEqual({
      type: 'vault_updated', revision: 1, source_device_id: credentials.device_id,
    });
    const wrongScope = await send('vault/sync', {
      changes: [{ ...changes[0], record_scope: 'folder', expected_revision: 1 }],
    }, credentials.access_token);
    expect(wrongScope.status).toBe(400);
    expect((await wrongScope.json()).error.code).toBe('SCOPE_MISMATCH');

    const logout = await send('auth/logout', null, credentials.access_token);
    expect(logout.status).toBe(200);
    expect(await closed.promise).toBe(4003);

    const login = await send('auth/login', {
      email: register.email, auth_verifier: register.auth_verifier, device_name: 'CLI', platform: 'cli',
    });
    expect(login.status).toBe(200);
    const native = await login.json();
    const nativeSocket = new WebSocket(wsUrl, { headers: { Authorization: `Bearer ${native.access_token}` } });
    const nativeOpened = Promise.withResolvers<void>();
    const nativeClosed = Promise.withResolvers<number>();
    nativeSocket.addEventListener('open', () => nativeOpened.resolve());
    nativeSocket.addEventListener('error', (ev) => nativeOpened.reject(new Error(String(ev))));
    nativeSocket.addEventListener('close', (ev) => nativeClosed.resolve(ev.code));
    await nativeOpened.promise;

    const refresh = () => send('auth/refresh', { refresh_token: native.refresh_token });
    const rotations = await Promise.all([refresh(), refresh()]);
    expect(rotations.map((r) => r.status).sort()).toEqual([200, 401]);
    const replay = await rotations.find((r) => r.status === 401)!.json();
    expect(replay.error.code).toBe('REFRESH_TOKEN_REUSED');
    expect(await nativeClosed.promise).toBe(4003);

    const freshLogin = await send('auth/login', { email: register.email, auth_verifier: register.auth_verifier });
    expect(freshLogin.status).toBe(200);
    const fresh = await freshLogin.json();
    const small = makeRecordEnvelope();
    const batch = Array.from({ length: 1_000 }, () => ({ ...changes[0], id: crypto.randomUUID(), envelope: small }));
    const largePush = await send('vault/sync', { changes: batch }, fresh.access_token);
    expect(largePush.status).toBe(200);
    expect((await largePush.json()).new_revision).toBe(1_001);

    const envelope = { ...small, ct: encodeBase64Url(new Uint8Array(256 * 1024)) };
    for (let index = 0; index < 3; index += 1) {
      const entries = Array.from({ length: 9 }, () => ({ ...changes[0], id: crypto.randomUUID(), envelope }));
      const flushed = await send('vault/sync', { changes: entries }, fresh.access_token);
      expect(flushed.status).toBe(200);
      await flushed.body?.cancel();
    }
    const pull = (cursor: number) => fetch(new URL(`/api/v1/vault/sync?since_revision=${cursor}&limit=1000`, root), {
      headers: { Authorization: `Bearer ${fresh.access_token}` },
    }).then((response) => response.json());
    const initialPage = await pull(1_001);
    expect(initialPage.has_more).toBe(true);
    expect(initialPage.records.length).toBeGreaterThan(0);
    const remainingPage = await pull(initialPage.records.at(-1).revision);
    expect(remainingPage.has_more).toBe(false);
    expect(remainingPage.records.at(-1).revision).toBe(1_028);

    // 构造已占满的全局租约，检查真实 DO 的配额查询和 HTTP 拒绝路径。
    await db.prepare(
      `INSERT INTO ws_leases(id, expires_at)
       WITH RECURSIVE seq(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM seq WHERE i < 10000)
       SELECT 'quota-test-' || i, ?1 FROM seq`,
    ).bind(Math.floor(Date.now() / 1000) + 60).run();
    const overQuota = await new Promise<{ status?: number; body: string }>((resolve, reject) => {
      const req = request(new URL('/api/v1/vault/ws', root), {
        headers: {
          Connection: 'Upgrade',
          Upgrade: 'websocket',
          'Sec-WebSocket-Version': '13',
          'Sec-WebSocket-Key': 'dGhlIHNhbXBsZSBub25jZQ==',
          Authorization: `Bearer ${fresh.access_token}`,
        },
      }, (response) => {
        response.setEncoding('utf8');
        let body = '';
        response.on('data', (chunk) => { body += chunk; });
        response.on('end', () => resolve({ status: response.statusCode, body }));
        response.on('error', reject);
      });
      req.on('upgrade', (_, socket) => {
        socket.destroy();
        reject(new Error('连接配额已满时仍完成升级'));
      });
      req.on('error', reject);
      req.end();
    });
    expect(overQuota.status, overQuota.body).toBe(429);
    expect(JSON.parse(overQuota.body).error.code).toBe('RATE_LIMITED');
    await db.prepare("DELETE FROM ws_leases WHERE id LIKE 'quota-test-%'").run();

    const timeoutSocket = new WebSocket(wsUrl);
    const authTimeout = Promise.withResolvers<number>();
    timeoutSocket.addEventListener('close', (ev) => authTimeout.resolve(ev.code));
    timeoutSocket.addEventListener('error', (ev) => authTimeout.reject(new Error(String(ev))));
    expect(await authTimeout.promise).toBe(4008);
  } finally {
    await mf.dispose();
  }
}, 25_000);

test('真实 zv CLI 在两个独立缓存间完成加密同步', async () => {
  const bin = process.env.ZV_CLI_BIN ?? fileURLToPath(new URL('../.wrangler/cargo/debug/zv', import.meta.url));
  const buildRoot = fileURLToPath(new URL('../.wrangler/', import.meta.url));
  const devices = mkdtempSync(join(buildRoot, 'test-cli-'));
  const { mf, root } = await startWorker();
  const password = '仅供本地测试的主密码-2026';
  async function run(device: string, args: string[], options: { input?: string; session?: string } = {}) {
    const cmd = Bun.spawn([bin, ...args], {
      env: {
        ZV_DATA_DIR: join(devices, device),
        ...(options.session ? { ZV_SESSION: options.session } : {}),
      },
      stdin: options.input ? Buffer.from(options.input) : 'ignore',
      stdout: 'pipe',
      stderr: 'pipe',
    });
    const [exitCode, out, err] = await Promise.all([
      cmd.exited, new Response(cmd.stdout).text(), new Response(cmd.stderr).text(),
    ]);
    expect(exitCode, err).toBe(0);
    return out.trim();
  }
  try {
    const baseArgs = ['--server', root.origin, '--email', 'cli@example.com', '--password-stdin', '--json'];
    const input = password + '\n';
    const account = JSON.parse(await run('a', ['register', ...baseArgs], { input }));
    expect(account.recovery_key).toStartWith('ZV1-');
    const session = await run('a', ['unlock', '--password-stdin', '--raw'], { input });
    await run('a', ['add', '--type', 'login', '--name', '示例账户', '--item-password', '仅用于测试的条目值'], { session });
    const push = JSON.parse(await run('a', ['sync', '--json'], { session }));
    expect(push.pushed).toBe(1);
    await run('b', ['login', ...baseArgs], { input });
    const secondSession = await run('b', ['unlock', '--password-stdin', '--raw'], { input });
    await run('b', ['sync', '--json'], { session: secondSession });
    expect(await run('b', ['get', '示例账户', '--field', 'password'], { session: secondSession }))
      .toBe('仅用于测试的条目值');
  } finally {
    await mf.dispose();
    rmSync(devices, { recursive: true, force: true });
  }
}, 30_000);
