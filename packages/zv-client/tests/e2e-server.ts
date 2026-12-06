import assert from 'node:assert/strict';
import { type ChildProcess, spawn } from 'node:child_process';
import { existsSync, mkdtempSync, rmSync } from 'node:fs';
import net from 'node:net';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  MemoryStorage,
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
          ZV_RATE_LIMIT_PER_MIN: '300',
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

    // 1. 客户端 A：health + prelogin + register
    const sessionA = new VaultSession({
      crypto,
      storage: new MemoryStorage(),
      defaultServerUrl: baseUrl,
    });
    await sessionA.initialize();

    const health = await sessionA.checkServerHealth(baseUrl);
    assert.equal(health.status, 'ok');

    const preUnknown = await sessionA.api.prelogin({ email });
    assert.equal(preUnknown.kdf.algorithm, 'argon2id');
    assert.ok(preUnknown.kdf_salt.length >= 20);

    const { recoveryKeyFormatted } = await sessionA.register({
      serverUrl: baseUrl,
      email,
      masterPassword: pw1,
      deviceName: 'E2E Client A',
      platform: 'web',
    });
    assert.ok(recoveryKeyFormatted.startsWith('ZV1-'));
    console.log('[E2E] 客户端 A 注册成功，恢复码已签发');

    // 2. 客户端 A 新增文件夹与 2 类加密条目并同步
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
    console.log('[E2E] 客户端 A 推送 3 条加密记录至服务端 rev.3');

    // 3. 客户端 B 登录并拉取解密核对
    const sessionB = new VaultSession({
      crypto,
      storage: new MemoryStorage(),
      defaultServerUrl: baseUrl,
    });
    await sessionB.initialize();
    await sessionB.login({
      serverUrl: baseUrl,
      email,
      masterPassword: pw1,
      deviceName: 'E2E Client B',
      platform: 'desktop',
    });
    await sessionB.syncNow();

    const snapB = sessionB.getSnapshot();
    assert.equal(snapB.folders.length, 1);
    assert.equal(snapB.folders[0]?.name, '核心基础设施');
    assert.equal(snapB.items.length, 2);
    const ghB = snapB.items.find((i) => i.id === loginItem.id);
    assert.ok(ghB && ghB.data.type === 'login');
    assert.equal(ghB.data.username, 'alice-dev');
    assert.equal(ghB.data.password, 'InitialGitHubPassword!1');
    assert.equal(ghB.custom_fields[0]?.value, 'zerovault');
    const totpB = await sessionB.generateTotp(ghB.data.totp!);
    assert.equal(totpB.code.length, 6);
    console.log('[E2E] 客户端 B 登录、拉取并逐字段解密核对一致');

    // 4. 制造真实乐观并发冲突并用 keep_both 解决
    // 停止 WS 以便确定性模拟离线并发修改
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
    const syncA2 = await sessionA.syncNow();
    assert.equal(syncA2.latestRevision, 4);

    // 客户端 B 在未知晓 rev.4 的情况下修改同一条记录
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
    assert.equal(sessionB.getSnapshot().items.length, 3);

    await sessionA.syncNow();
    assert.equal(sessionA.getSnapshot().items.length, 3);
    console.log('[E2E] 并发冲突触发与 keep_both 双副本解决双向同步通过');

    // 5. 修改主密码 (rotate-password) 并验证其他设备被立即吊销
    await sessionA.rotateMasterPassword({
      oldMasterPassword: pw1,
      newMasterPassword: pw2,
    });

    await assert.rejects(
      () => sessionB.api.pullSync(0),
      (err: unknown) => err instanceof ZvApiError && err.status === 401,
    );

    // 旧密码应被拒绝，新密码可正常登录
    const sessionC = new VaultSession({
      crypto,
      storage: new MemoryStorage(),
      defaultServerUrl: baseUrl,
    });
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
    assert.equal(sessionC.getSnapshot().items.length, 3);
    console.log('[E2E] rotate-password 改密与旧设备会话吊销验证通过');

    // 6. 恢复码重置主密码 (recover) 并验证加密数据零丢失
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
    await sessionD.initialize();
    await sessionD.login({
      serverUrl: baseUrl,
      email,
      masterPassword: pw3,
      deviceName: 'E2E Client D',
      platform: 'web',
    });
    await sessionD.syncNow();
    assert.equal(sessionD.getSnapshot().items.length, 3);
    assert.equal(sessionD.getSnapshot().folders.length, 1);
    console.log('[E2E] 恢复码重置主密码并完整还原密码库验证通过');

    // 7. 设备管理与登出验证
    const devices = await sessionD.listDevices();
    assert.ok(devices.length >= 4);
    const currentDevice = devices.find((d) => d.is_current);
    assert.ok(currentDevice && !currentDevice.revoked);

    const tokenBeforeLogout = sessionD.getSnapshot().account!.accessToken;
    await sessionD.logout();
    assert.equal(sessionD.getSnapshot().status, 'unauthenticated');

    // 验证登出后令牌立即失效
    const checkAfterLogout = await fetch(`${baseUrl}/api/v1/devices`, {
      headers: { Authorization: `Bearer ${tokenBeforeLogout}` },
    });
    assert.equal(checkAfterLogout.status, 401);
    console.log('[E2E] 设备列表与登出吊销验证全部通过！');

    await sessionC.lock();
    await sessionB.lock();
    await sessionA.lock();
  } finally {
    if (serverProc && !serverProc.killed) {
      serverProc.kill('SIGTERM');
      await new Promise((r) => setTimeout(r, 250));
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
