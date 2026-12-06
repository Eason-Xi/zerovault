import assert from 'node:assert/strict';
import { type ChildProcess, spawn } from 'node:child_process';
import { existsSync, mkdtempSync, rmSync } from 'node:fs';
import net from 'node:net';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  ApiClient,
  MemoryStorage,
  SyncEngine,
  VaultSession,
  WasmCryptoProvider,
  ZvApiError,
} from '../src/index.js';

const repoRoot = fileURLToPath(new URL('../../..', import.meta.url));

function getFreePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.unref();
    srv.on('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      if (!addr || typeof addr === 'string') {
        reject(new Error('无法获取空闲端口'));
        return;
      }
      const { port } = addr;
      srv.close((err) => (err ? reject(err) : resolve(port)));
    });
  });
}

async function waitForHealth(url: string, timeoutMs = 15_000): Promise<void> {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    try {
      const res = await fetch(`${url}/health`);
      if (res.ok) return;
    } catch {
      // 等待服务端就绪
    }
    await new Promise((r) => setTimeout(r, 150));
  }
  throw new Error(`zv-server 在 ${timeoutMs}ms 内未就绪: ${url}`);
}

async function waitUntil(
  predicate: () => boolean | Promise<boolean>,
  timeoutMs: number,
  description: string,
): Promise<void> {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    if (await predicate()) {
      return;
    }
    await new Promise((r) => setTimeout(r, 50));
  }
  throw new Error(`等待超时 (${timeoutMs}ms): ${description}`);
}

function resolveServerBinary(): string {
  const candidates = [
    path.join(repoRoot, 'target/debug/zv-server'),
    path.join(repoRoot, 'target/release/zv-server'),
  ];
  for (const c of candidates) {
    if (existsSync(c)) return c;
  }
  throw new Error(
    '未找到 zv-server 二进制，请先执行 `cargo build -p zv-server`',
  );
}

async function main(): Promise<void> {
  let serverProc: ChildProcess | null = null;
  let tempDir: string | null = null;
  let baseUrl = process.env.ZV_E2E_SERVER_URL?.trim() || '';
  const sessionsToCleanup: VaultSession[] = [];

  try {
    if (!baseUrl) {
      const binPath = resolveServerBinary();
      const port = await getFreePort();
      baseUrl = `http://127.0.0.1:${port}`;
      tempDir = mkdtempSync(path.join(tmpdir(), 'zv-e2e-'));
      const dbPath = path.join(tempDir, 'zerovault-e2e.db');

      serverProc = spawn(binPath, [], {
        cwd: repoRoot,
        stdio: ['ignore', 'pipe', 'pipe'],
        env: {
          ...process.env,
          ZV_ENV: 'development',
          ZV_BIND: `127.0.0.1:${port}`,
          ZV_DB_PATH: dbPath,
          ZV_RATE_LIMIT_PER_MIN: '600',
          ZV_CORS_ORIGINS: 'http://127.0.0.1:4173,http://localhost:4173',
          ZV_JWT_SECRET: 'e2e-test-jwt-secret-key-at-least-32-bytes',
          ZV_PRELOGIN_PEPPER: 'e2e-test-prelogin-pepper-at-least-32-bytes',
        },
      });
      await waitForHealth(baseUrl);
      console.log(`[E2E] 临时 zv-server 已启动: ${baseUrl}`);
    }

    const crypto = await WasmCryptoProvider.create();
    const email = `e2e-${Date.now()}@zerovault.local`;
    const pw1 = 'MasterPassword#12345';
    const pw2 = 'RotatedPassword#67890';
    const pw3 = 'RecoveredPassword#24680';

    // 0. 验证安全审计加固契约：WS 禁止 ?token= 且非 2xx 返回标准 JSON
    const forbiddenQueryRes = await fetch(`${baseUrl}/api/v1/vault/ws?token=dummy`);
    assert.equal(forbiddenQueryRes.status, 400);
    const forbiddenQueryJson = (await forbiddenQueryRes.json()) as {
      error: { code: string; message: string };
    };
    assert.equal(forbiddenQueryJson.error.code, 'QUERY_TOKEN_FORBIDDEN');

    const notFoundRes = await fetch(`${baseUrl}/api/v1/does-not-exist`);
    assert.equal(notFoundRes.status, 404);
    const notFoundJson = (await notFoundRes.json()) as {
      error: { code: string; message: string };
    };
    assert.equal(notFoundJson.error.code, 'NOT_FOUND');
    console.log('[E2E] AUD-04 QUERY_TOKEN_FORBIDDEN 与全量 JSON 错误格式校验通过');

    // 1. 客户端 A：health + prelogin + 无枚举错误检查 + register
    const sessionA = new VaultSession({
      crypto,
      storage: new MemoryStorage(),
      defaultServerUrl: baseUrl,
    });
    sessionsToCleanup.push(sessionA);
    await sessionA.initialize();

    const health = await sessionA.checkServerHealth(baseUrl);
    assert.equal(health.status, 'ok');

    const preUnknown = await sessionA.api.prelogin({ email });
    assert.equal(preUnknown.kdf.algorithm, 'argon2id');
    assert.ok(preUnknown.kdf_salt.length >= 20);

    // 未注册邮箱与错误凭证均统一返回 401 INVALID_CREDENTIALS（无枚举）
    await assert.rejects(
      () =>
        sessionA.login({
          serverUrl: baseUrl,
          email: `unknown-${Date.now()}@zerovault.local`,
          masterPassword: pw1,
        }),
      (err: unknown) => err instanceof ZvApiError && err.status === 401 && err.code === 'INVALID_CREDENTIALS',
    );

    const { recoveryKeyFormatted } = await sessionA.register({
      serverUrl: baseUrl,
      email,
      masterPassword: pw1,
      deviceName: 'E2E Client A',
      platform: 'web',
    });
    assert.ok(recoveryKeyFormatted.startsWith('ZV1-'));
    await waitUntil(
      () => sessionA.getSnapshot().syncStatus.wsStatus === 'connected',
      8_000,
      '客户端 A WS 首帧认证建立连接',
    );
    console.log('[E2E] 客户端 A 注册成功，WS 首帧 JSON 认证通过 (connected)');

    // 2. 客户端 B 登录，同时开启 WS 首帧认证监听
    const sessionB = new VaultSession({
      crypto,
      storage: new MemoryStorage(),
      defaultServerUrl: baseUrl,
    });
    sessionsToCleanup.push(sessionB);
    await sessionB.initialize();
    await sessionB.login({
      serverUrl: baseUrl,
      email,
      masterPassword: pw1,
      deviceName: 'E2E Client B',
      platform: 'desktop',
    });
    await waitUntil(
      () => sessionB.getSnapshot().syncStatus.wsStatus === 'connected',
      8_000,
      '客户端 B WS 首帧认证建立连接',
    );
    console.log('[E2E] 客户端 B 登录并通过 WS 首帧 JSON 认证 (connected)');

    // 3. 客户端 A 新增文件夹与 2 类加密条目并同步，验证客户端 B 自动经由 WS 收到 vault_updated 并自动同步解密
    const folder = await sessionA.createFolder('核心基础设施');
    const loginItem = await sessionA.createItem({
      name: 'GitHub',
      folder_id: folder.id,
      tags: ['dev', 'git'],
      favorite: true,
      custom_fields: [{ name: 'org', value: 'zerovault', field_type: 'text' }],
      notes: '主开发账号',
      data: {
        type: 'login',
        username: 'alice-dev',
        password: 'InitialGitHubPassword!1',
        uris: [{ uri: 'https://github.com/login', match_mode: 'domain' }],
        totp: 'JBSWY3DPEHPK3PXP',
        password_history: [],
      },
    });
    await sessionA.createItem({
      name: 'Cloudflare Token',
      data: {
        type: 'api_key',
        service: 'Cloudflare',
        env: [{ key: 'CF_API_TOKEN', value: 'cf-secret-token-value', description: 'DNS' }],
      },
    });

    const syncA1 = await sessionA.syncNow();
    assert.equal(syncA1.pushed, 3);
    assert.equal(syncA1.conflicts, 0);
    assert.equal(syncA1.latestRevision, 3);

    // 不手动调用 sessionB.syncNow()，等待客户端 B 通过 WS vault_updated 自动拉取并解密
    await waitUntil(
      () =>
        sessionB.getSnapshot().items.length === 2 &&
        sessionB.getSnapshot().folders.length === 1,
      8_000,
      '客户端 B 通过真实 WS vault_updated 实时推送自动拉取解密',
    );
    const snapB = sessionB.getSnapshot();
    assert.equal(snapB.folders[0]?.name, '核心基础设施');
    const ghB = snapB.items.find((i) => i.id === loginItem.id);
    assert.ok(ghB && ghB.data.type === 'login');
    assert.equal(ghB.data.username, 'alice-dev');
    assert.equal(ghB.data.password, 'InitialGitHubPassword!1');
    assert.equal(ghB.custom_fields[0]?.value, 'zerovault');
    const totpB = await sessionB.generateTotp(ghB.data.totp!);
    assert.equal(totpB.code.length, 6);
    console.log('[E2E] 客户端 B 收到真实 WS vault_updated 实时推送并自动解密一致');

    // 4. 增量同步分页（has_more）实测：再写入 3 条使服务端共有 6 条记录，验证 limit=2 分页拉取
    await sessionA.createItem({
      name: 'Pagination Note 1',
      data: { type: 'secure_note', content: 'p1' },
    });
    await sessionA.createItem({
      name: 'Pagination Note 2',
      data: { type: 'secure_note', content: 'p2' },
    });
    await sessionA.createItem({
      name: 'Pagination Note 3',
      data: { type: 'secure_note', content: 'p3' },
    });
    const syncA2 = await sessionA.syncNow();
    assert.equal(syncA2.latestRevision, 6);

    await waitUntil(
      () => sessionB.getSnapshot().items.length === 5,
      8_000,
      '客户端 B 收到第二批记录推送',
    );

    const page1 = await sessionA.api.pullSync(0, 2);
    assert.equal(page1.records.length, 2);
    assert.equal(page1.has_more, true);
    assert.equal(page1.latest_revision, 6);

    const pagedStorage = new MemoryStorage();
    const accA = sessionA.getSnapshot().account!;
    await pagedStorage.setAccount({
      ...accA,
      lastSyncedRevision: 0,
    });
    const pagedApi = new ApiClient({
      serverUrl: baseUrl,
      getAuthTokens: () => ({
        accessToken: accA.accessToken,
        accessExpiresAt: accA.accessExpiresAt,
        refreshToken: accA.refreshToken,
      }),
    });
    const pagedEngine = new SyncEngine({
      api: pagedApi,
      storage: pagedStorage,
      crypto,
      getVaultKeyB64: () => null,
      pullPageLimit: 2,
    });
    const pagedResult = await pagedEngine.syncNow();
    assert.equal(pagedResult.pulled, 6);
    assert.equal(pagedResult.latestRevision, 6);
    assert.equal((await pagedStorage.listRecords()).length, 6);
    assert.equal((await pagedStorage.getAccount())?.lastSyncedRevision, 6);
    console.log('[E2E] 服务端 pull_sync has_more=true 多页分页拉取全量一致');

    // 5. 制造真实乐观并发冲突并用 keep_both 解决
    sessionA.syncEngine.stopRealtime();
    sessionB.syncEngine.stopRealtime();

    await sessionA.updateItem(loginItem.id, {
      data: {
        type: 'login',
        username: 'alice-dev',
        password: 'ClientA-NewPassword!2',
        uris: [{ uri: 'https://github.com/login', match_mode: 'domain' }],
        totp: 'JBSWY3DPEHPK3PXP',
        password_history: [],
      },
    });
    const syncAConflictBase = await sessionA.syncNow();
    assert.equal(syncAConflictBase.latestRevision, 7);

    // 客户端 B 在未知晓 rev.7 的情况下修改同一条记录
    await sessionB.updateItem(loginItem.id, {
      name: 'GitHub (Client B Edit)',
      data: {
        type: 'login',
        username: 'alice-dev',
        password: 'ClientB-ConflictingPassword!3',
        uris: [{ uri: 'https://github.com/login', match_mode: 'domain' }],
        totp: 'JBSWY3DPEHPK3PXP',
        password_history: [],
      },
    });
    const syncBConflict = await sessionB.syncNow();
    assert.equal(syncBConflict.conflicts, 1);
    assert.equal(sessionB.getSnapshot().conflicts.length, 1);
    assert.equal(
      sessionB.getSnapshot().conflicts[0]?.localItem?.name,
      'GitHub (Client B Edit)',
    );
    assert.equal(sessionB.getSnapshot().conflicts[0]?.serverItem?.name, 'GitHub');

    await sessionB.resolveConflict(loginItem.id, 'keep_both');
    await sessionB.syncNow();
    assert.equal(sessionB.getSnapshot().conflicts.length, 0);
    assert.equal(sessionB.getSnapshot().items.length, 6);

    await sessionA.syncNow();
    assert.equal(sessionA.getSnapshot().items.length, 6);
    console.log('[E2E] 并发冲突触发与 keep_both 双副本解决双向同步通过');

    // 6. 重新连接客户端 B 的 WS，然后由客户端 A 踢出设备 B，验证 WS 被服务端立即主动 4003 断连（AUD-03）
    sessionB.syncEngine.startRealtime();
    await waitUntil(
      () => sessionB.getSnapshot().syncStatus.wsStatus === 'connected',
      8_000,
      '客户端 B 重新建立 WS 连接',
    );
    const deviceBId = sessionB.getSnapshot().account!.deviceId;
    await sessionA.revokeDevice(deviceBId);

    await waitUntil(
      () =>
        sessionB.getSnapshot().status === 'unauthenticated' &&
        sessionB.getSnapshot().syncStatus.wsStatus === 'disconnected',
      8_000,
      '踢出设备 B 后 WS 自动收到 4003 并触发本地登出',
    );
    assert.ok(sessionB.getSnapshot().sessionNotice);
    console.log('[E2E] 踢出设备触发服务端 WS 主动 4003 断连并自动清理会话通过');

    // 7. 新登录在线设备 E 连接 WS，客户端 A 修改主密码 (rotate-password) 验证设备 E WS 被主动 4003 断开
    const sessionE = new VaultSession({
      crypto,
      storage: new MemoryStorage(),
      defaultServerUrl: baseUrl,
    });
    sessionsToCleanup.push(sessionE);
    await sessionE.initialize();
    await sessionE.login({
      serverUrl: baseUrl,
      email,
      masterPassword: pw1,
      deviceName: 'E2E Client E',
      platform: 'web',
    });
    await waitUntil(
      () => sessionE.getSnapshot().syncStatus.wsStatus === 'connected',
      8_000,
      '设备 E WS 首帧认证建立连接',
    );

    await sessionA.rotateMasterPassword({
      oldMasterPassword: pw1,
      newMasterPassword: pw2,
    });

    await waitUntil(
      () =>
        sessionE.getSnapshot().status === 'unauthenticated' &&
        sessionE.getSnapshot().syncStatus.wsStatus === 'disconnected',
      8_000,
      '改密后其他在线设备 E 自动收到 WS 4003 主动断连并吊销',
    );
    await assert.rejects(
      () => sessionE.api.pullSync(0),
      (err: unknown) => err instanceof ZvApiError && err.status === 401,
    );

    // 旧密码应被拒绝，新密码可正常登录
    const sessionC = new VaultSession({
      crypto,
      storage: new MemoryStorage(),
      defaultServerUrl: baseUrl,
    });
    sessionsToCleanup.push(sessionC);
    await sessionC.initialize();
    await assert.rejects(
      () =>
        sessionC.login({
          serverUrl: baseUrl,
          email,
          masterPassword: pw1,
        }),
      (err: unknown) => err instanceof ZvApiError && err.code === 'INVALID_CREDENTIALS',
    );
    await sessionC.login({
      serverUrl: baseUrl,
      email,
      masterPassword: pw2,
      deviceName: 'E2E Client C',
      platform: 'extension',
    });
    await sessionC.syncNow();
    assert.equal(sessionC.getSnapshot().items.length, 6);
    console.log('[E2E] rotate-password 改密触发其他设备 WS 4003 断连与会话吊销验证通过');

    // 8. 恢复码重置主密码 (recover) 并验证加密数据零丢失
    await sessionA.recoverWithRecoveryKey({
      serverUrl: baseUrl,
      email,
      recoveryKey: recoveryKeyFormatted,
      newMasterPassword: pw3,
    });
    assert.equal(sessionA.getSnapshot().status, 'unauthenticated');

    const sessionD = new VaultSession({
      crypto,
      storage: new MemoryStorage(),
      defaultServerUrl: baseUrl,
    });
    sessionsToCleanup.push(sessionD);
    await sessionD.initialize();
    await sessionD.login({
      serverUrl: baseUrl,
      email,
      masterPassword: pw3,
      deviceName: 'E2E Client D',
      platform: 'web',
    });
    await sessionD.syncNow();
    assert.equal(sessionD.getSnapshot().items.length, 6);
    assert.equal(sessionD.getSnapshot().folders.length, 1);
    console.log('[E2E] 恢复码重置主密码并完整还原密码库验证通过');

    // 9. 设备管理与主动登出验证（登出不误报 sessionNotice）
    const devices = await sessionD.listDevices();
    assert.ok(devices.length >= 5);
    const currentDevice = devices.find((d) => d.is_current);
    assert.ok(currentDevice && !currentDevice.revoked);

    const tokenBeforeLogout = sessionD.getSnapshot().account!.accessToken;
    await sessionD.logout();
    assert.equal(sessionD.getSnapshot().status, 'unauthenticated');
    assert.equal(sessionD.getSnapshot().sessionNotice, null);

    // 验证登出后令牌立即失效
    const checkAfterLogout = await fetch(`${baseUrl}/api/v1/devices`, {
      headers: { Authorization: `Bearer ${tokenBeforeLogout}` },
    });
    assert.equal(checkAfterLogout.status, 401);
    console.log('[E2E] 设备列表与登出吊销验证全部通过！');
  } finally {
    for (const s of sessionsToCleanup) {
      await s.lock().catch(() => {});
    }
    if (serverProc && !serverProc.killed) {
      serverProc.kill('SIGTERM');
      await new Promise((r) => setTimeout(r, 300));
      if (serverProc.exitCode === null) {
        serverProc.kill('SIGKILL');
      }
    }
    if (tempDir) {
      rmSync(tempDir, { recursive: true, force: true });
    }
  }
  process.exit(0);
}

void main().catch((err) => {
  console.error('[E2E] 测试失败:', err);
  process.exit(1);
});
