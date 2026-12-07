import { describe, expect, test } from 'bun:test';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { ApiClient, type FetchLike } from '../../../packages/zv-client/src/api/client.js';
import type { WasmCryptoProvider } from '../../../packages/zv-client/src/crypto/wasm-provider.js';
import { VaultSession } from '../../../packages/zv-client/src/session/vault-session.js';
import { MemoryStorage } from '../../../packages/zv-client/src/storage/memory.js';
import type { WebSocketFactory, WebSocketLike } from '../../../packages/zv-client/src/sync/engine.js';
import type { CipherEnvelope, KdfParams } from '../../../packages/zv-client/src/types/crypto.js';
import { loadRuntimeConfig } from '../src/config.js';
import { encodeBase64Url } from '../src/crypto/encoding.js';
import { attachFirstFrameAuthSession } from '../src/routes/vault.js';
import { InMemoryWebSocket } from './helpers/mock-vault-hub.js';
import { createTestHarness } from './helpers/test-app.js';

interface RustVectorsFile {
  kdf: {
    password: string;
    salt_hex: string;
    params: KdfParams;
  };
  hkdf: {
    expected_server_auth_key_hex: string;
    expected_recovery_auth_key_hex: string;
  };
  vault_key_wrap: {
    user_id: string;
    expected_envelope: CipherEnvelope;
  };
  vault_record: {
    user_id: string;
    record_id: string;
    scope: 'item' | 'folder';
    expected_envelope: CipherEnvelope;
  };
}

function hexToBytes(hex: string): Uint8Array {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function loadWasmProvider(): Promise<WasmCryptoProvider> {
  const dir = process.env.ZV_WASM_PKG_DIR ??
    fileURLToPath(new URL('../.wrangler/test-wasm', import.meta.url));
  const jsPath = resolve(dir, 'zv_wasm.js');
  const wasmPath = resolve(dir, 'zv_wasm_bg.wasm');
  if (!existsSync(jsPath) || !existsSync(wasmPath)) {
    throw new Error('缺少真实 WASM 产物，请运行 npm test 或设置 ZV_WASM_PKG_DIR');
  }
  // 仅重定位生成的 WASM 胶水，直接运行现有客户端的 WasmCryptoProvider。
  const bundle = await Bun.build({
    entrypoints: [fileURLToPath(new URL('../../../packages/zv-client/src/crypto/wasm-provider.ts', import.meta.url))],
    plugins: [{
      name: 'zero-vault-test-wasm',
      setup(build) {
        build.onResolve({ filter: /zv-wasm-pkg\/zv_wasm\.js$/ }, () => ({ path: jsPath }));
      },
    }],
  });
  const buildRoot = fileURLToPath(new URL('../.wrangler/', import.meta.url));
  mkdirSync(buildRoot, { recursive: true });
  const outputDir = mkdtempSync(join(buildRoot, 'test-client-'));
  try {
    const outputPath = join(outputDir, 'wasm-provider.mjs');
    await Bun.write(outputPath, bundle.outputs[0]!);
    const provider = (await import(pathToFileURL(outputPath).href)) as { WasmCryptoProvider: typeof WasmCryptoProvider };
    return await provider.WasmCryptoProvider.create({ wasmSource: new Uint8Array(readFileSync(wasmPath)) });
  } finally {
    rmSync(outputDir, { recursive: true, force: true });
  }
}

describe('真实 @zerovault/client 零修改端到端协议互操作测试', () => {
  test('Rust zv-core 黄金向量（v1.json）+ 真实 ApiClient 字节级互操作', async () => {
    const vectorsPath = fileURLToPath(
      new URL('../../../crates/zv-core/tests/vectors/v1.json', import.meta.url),
    );
    const vectors = JSON.parse(readFileSync(vectorsPath, 'utf8')) as RustVectorsFile;

    const h = createTestHarness();
    try {
      const fetchFn: FetchLike = (input, init) => {
        const url = typeof input === 'string' ? input : input.toString();
        return Promise.resolve(h.app.fetch(new Request(url, init), h.env));
      };

      let tokens: { accessToken: string; accessExpiresAt: string; refreshToken: string } | null = null;
      const client = new ApiClient({
        serverUrl: 'https://zerovault.test',
        fetchFn,
        getAuthTokens: () => tokens,
        onTokensRefreshed: (s) => {
          tokens = {
            accessToken: s.access_token,
            accessExpiresAt: new Date(Date.now() + s.expires_in * 1000).toISOString(),
            refreshToken: s.refresh_token,
          };
        },
      });

      const health = await client.health();
      expect(health.status).toBe('ok');
      expect(health.version).toBe('0.1.0');

      const saltB64 = encodeBase64Url(hexToBytes(vectors.kdf.salt_hex));
      const authVerifier = encodeBase64Url(hexToBytes(vectors.hkdf.expected_server_auth_key_hex));
      const recoveryAuthVerifier = encodeBase64Url(
        hexToBytes(vectors.hkdf.expected_recovery_auth_key_hex),
      );

      // 1. 注册（直接使用 Rust zv-core 产出的黄金密钥封装信封与 verifier）
      const regRes = await client.register({
        user_id: vectors.vault_key_wrap.user_id,
        email: 'golden@example.com',
        kdf: vectors.kdf.params,
        kdf_salt: saltB64,
        auth_verifier: authVerifier,
        recovery_auth_verifier: recoveryAuthVerifier,
        master_wrapped_vault_key: vectors.vault_key_wrap.expected_envelope,
        recovery_wrapped_vault_key: vectors.vault_key_wrap.expected_envelope,
        device_name: 'Rust Golden Vector Device',
        platform: 'cli',
      });
      expect(regRes.user_id).toBe(vectors.vault_key_wrap.user_id);
      tokens = {
        accessToken: regRes.access_token,
        accessExpiresAt: new Date(Date.now() + regRes.expires_in * 1000).toISOString(),
        refreshToken: regRes.refresh_token,
      };

      // 2. prelogin 返回与 Rust 黄金向量一致的 KDF & Salt
      const pre = await client.prelogin({ email: 'GOLDEN@example.com' });
      expect(pre.kdf).toEqual(vectors.kdf.params);
      expect(pre.kdf_salt).toBe(saltB64);

      // 3. 推送并拉取 Rust 黄金加密记录信封
      const pushRes = await client.pushSync({
        changes: [
          {
            id: vectors.vault_record.record_id,
            record_scope: vectors.vault_record.scope,
            expected_revision: 0,
            deleted: false,
            envelope: vectors.vault_record.expected_envelope,
          },
        ],
      });
      expect(pushRes.new_revision).toBe(1);
      expect(pushRes.accepted).toHaveLength(1);
      expect(pushRes.conflicts).toHaveLength(0);

      const pullRes = await client.pullSync(0, 10);
      expect(pullRes.latest_revision).toBe(1);
      expect(pullRes.has_more).toBe(false);
      expect(pullRes.records[0]!.envelope).toEqual(vectors.vault_record.expected_envelope);

      // 4. Refresh 单飞轮换 + 设备查询 + 登出
      const refreshed = await client.refreshWithSingleFlight();
      expect(refreshed.refresh_token).not.toBe(regRes.refresh_token);

      const devList = await client.listDevices();
      expect(devList.devices).toHaveLength(1);
      expect(devList.devices[0]!.is_current).toBe(true);

      const out = await client.logout();
      expect(out.revoked).toBe(true);
    } finally {
      h.cleanup();
    }
  });

  test('真实 WasmCryptoProvider 与 VaultSession 完成邀请注册、双端密文同步、改密踢出与恢复', async () => {
    const inviteCode = 'interop-invite-code-at-least-32-bytes-long';
    const h = createTestHarness({ ZV_REGISTRATION_CODE: inviteCode });
    try {
      const config = loadRuntimeConfig(h.env);
      const cryptoProvider = await loadWasmProvider();

      const fetchFn: FetchLike = (input, init) => {
        const url = typeof input === 'string' ? input : input.toString();
        return Promise.resolve(h.app.fetch(new Request(url, init), h.env));
      };

      const webSocketFactory: WebSocketFactory = () => {
        const [client, server] = InMemoryWebSocket.createPair();
        attachFirstFrameAuthSession({ serverWs: server, env: h.env, config });
        queueMicrotask(() => {
          client.accept();
          client.onopen?.({});
        });
        return client as unknown as WebSocketLike;
      };

      const session1 = new VaultSession({
        crypto: cryptoProvider,
        storage: new MemoryStorage(),
        defaultServerUrl: 'https://zerovault.test',
        fetchFn,
        webSocketFactory,
      });
      const session2 = new VaultSession({
        crypto: cryptoProvider,
        storage: new MemoryStorage(),
        defaultServerUrl: 'https://zerovault.test',
        fetchFn,
        webSocketFactory,
      });

      await session1.initialize();
      await session2.initialize();

      // 1. 设备 1 带受邀注册码注册并创建文件夹 + 登录条目
      const { recoveryKeyFormatted } = await session1.register({
        serverUrl: 'https://zerovault.test',
        email: 'interop@example.com',
        masterPassword: 'Initial-Master-Password-2026!',
        registrationCode: inviteCode,
        deviceName: 'Web PWA',
        platform: 'web',
      });

      const folder = await session1.createFolder('核心资产');
      const createdItem = await session1.createItem({
        name: 'Cloudflare 控制台',
        folder_id: folder.id,
        data: {
          type: 'login',
          username: 'owner@aiwfg.cc',
          password: 'Cf-Super-Secret-Password!',
          uris: [{ uri: 'https://dash.cloudflare.com' }],
          password_history: [],
        },
      });
      await session1.syncNow();

      // 2. 设备 2 登录并自动拉取解密，验证数据 100% 端到端还原
      await session2.login({
        serverUrl: 'https://zerovault.test',
        email: 'interop@example.com',
        masterPassword: 'Initial-Master-Password-2026!',
        deviceName: 'Desktop Mac',
        platform: 'desktop',
      });
      await sleep(50);

      const snap2 = session2.getSnapshot();
      expect(snap2.status).toBe('unlocked');
      expect(snap2.folders.map((f) => f.name)).toContain('核心资产');
      const restoredOnDev2 = snap2.items.find((i) => i.id === createdItem.id);
      expect(restoredOnDev2?.data.type).toBe('login');
      if (restoredOnDev2?.data.type === 'login') {
        expect(restoredOnDev2.data.password).toBe('Cf-Super-Secret-Password!');
      }

      // 3. 设备 2 新增条目 -> 经由 VaultHub WebSocket 实时广播 vault_updated -> 设备 1 自动拉取
      const itemFromDev2 = await session2.createItem({
        name: 'GitHub SSH',
        data: {
          type: 'login',
          username: 'xishi',
          password: 'Gh-Token-Value!',
          uris: [{ uri: 'https://github.com' }],
          password_history: [],
        },
      });
      await session2.syncNow();
      await sleep(80);
      expect(session1.getSnapshot().items.some((i) => i.id === itemFromDev2.id)).toBe(true);

      // 4. 改密：设备 1 执行 rotateMasterPassword -> 设备 2 活跃 WS 立刻收到 Close 4003 触发会话锁定
      await session1.rotateMasterPassword({
        oldMasterPassword: 'Initial-Master-Password-2026!',
        newMasterPassword: 'Rotated-Master-Password-2026!',
      });
      await sleep(80);
      expect(session2.getSnapshot().status).toBe('unauthenticated');

      // 5. 恢复码重置密码 -> 撤销全部设备 -> 用新主密码登录恢复全部密文条目
      const session3 = new VaultSession({
        crypto: cryptoProvider,
        storage: new MemoryStorage(),
        defaultServerUrl: 'https://zerovault.test',
        fetchFn,
        webSocketFactory,
      });
      await session3.initialize();
      await session3.recoverWithRecoveryKey({
        serverUrl: 'https://zerovault.test',
        email: 'interop@example.com',
        recoveryKey: recoveryKeyFormatted,
        newMasterPassword: 'Recovered-Master-Password-2026!',
      });
      await session3.login({
        serverUrl: 'https://zerovault.test',
        email: 'interop@example.com',
        masterPassword: 'Recovered-Master-Password-2026!',
      });
      expect(session3.getSnapshot().items).toHaveLength(2);

      session1.lock();
      session2.lock();
      session3.lock();
    } finally {
      h.cleanup();
    }
  }, 30_000);

});
