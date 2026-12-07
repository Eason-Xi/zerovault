import { describe, expect, test } from 'bun:test';
import {
  ChromeStorageProvider,
  SessionVaultKeyStore,
} from '../src/background/storage.js';
import { ExtensionVaultEngine } from '../src/background/vault-engine.js';
import { ALARM_AUTO_LOCK } from '../src/shared/constants.js';
import {
  createMemorySessionArea,
  createMemoryStorageArea,
  createMockAlarms,
  createRealWasmCrypto,
} from './helpers.js';

describe('ChromeStorageProvider 与自动锁定安全生命周期', () => {
  test('ChromeStorageProvider 绝不向 local 写入明文密码或 VaultKey，且拦截危险键', async () => {
    const localArea = createMemoryStorageArea();
    const sessionArea = createMemorySessionArea();
    const alarms = createMockAlarms();
    const storage = new ChromeStorageProvider(localArea);
    const sessionStore = new SessionVaultKeyStore(sessionArea);
    const crypto = createRealWasmCrypto();

    const masterPassword = 'MySuperSecretMasterPassword#2026!';
    const itemSecretPassword = 'UniqueSitePassword_NeverPlaintext_9988!';
    const prepared = await crypto.prepareRegister({
      email: 'alice@example.com',
      masterPassword,
      kdf: { algorithm: 'argon2id', version: 19, m_cost_kib: 65536, t_cost: 3, p_cost: 1 },
    });

    await storage.setAccount({
      serverUrl: 'http://127.0.0.1:8080',
      userId: prepared.bundle.user_id,
      email: 'alice@example.com',
      deviceId: 'dev-1',
      accessToken: 'jwt-access',
      accessExpiresAt: new Date(Date.now() + 900_000).toISOString(),
      refreshToken: 'refresh-tok',
      refreshExpiresAt: new Date(Date.now() + 86_400_000).toISOString(),
      kdf: prepared.bundle.kdf,
      kdfSalt: prepared.bundle.kdf_salt,
      masterWrappedVaultKey: prepared.bundle.master_wrapped_vault_key,
      lastSyncedRevision: 0,
    });

    // 伪造恶意注入 vaultKeyB64 到 AccountMeta 必须直接被拒绝
    await expect(
      storage.setAccount({
        serverUrl: 'http://127.0.0.1:8080',
        userId: prepared.bundle.user_id,
        email: 'alice@example.com',
        deviceId: 'dev-1',
        accessToken: 'jwt',
        accessExpiresAt: '',
        refreshToken: 'r',
        refreshExpiresAt: '',
        kdf: prepared.bundle.kdf,
        kdfSalt: prepared.bundle.kdf_salt,
        masterWrappedVaultKey: prepared.bundle.master_wrapped_vault_key,
        lastSyncedRevision: 0,
        vaultKeyB64: prepared.vault_key_b64,
      } as never),
    ).rejects.toThrow();

    await sessionStore.save({
      userId: prepared.bundle.user_id,
      vaultKeyB64: prepared.vault_key_b64,
      unlockedAt: Date.now(),
      lastActivityAt: Date.now(),
      lockAt: Date.now() + 5 * 60_000,
    });

    // 确认 SessionStorage 强制配置 TRUSTED_CONTEXTS
    expect(sessionArea.accessLevels).toContain('TRUSTED_CONTEXTS');

    const engine = new ExtensionVaultEngine({
      crypto,
      storage,
      sessionStore,
      alarms,
    });
    await engine.ensureReady();
    expect(engine.getStatus()).toBe('unlocked');

    await engine.createItem({
      name: 'Sensitive Bank',
      data: {
        type: 'login',
        username: 'bank_user_secret',
        password: itemSecretPassword,
        uris: [{ uri: 'https://bank.example.com', match_mode: 'domain' }],
        totp: null,
        password_history: [],
      },
    });

    // 全量扫描 chrome.storage.local 序列化内容，绝不含明文密码或 VaultKey
    const dumpedLocal = JSON.stringify(localArea.dump());
    expect(dumpedLocal).not.toContain(masterPassword);
    expect(dumpedLocal).not.toContain(itemSecretPassword);
    expect(dumpedLocal).not.toContain('bank_user_secret');
    expect(dumpedLocal).not.toContain(prepared.vault_key_b64);
  });

  test('chrome.alarms 触发自动锁定及 SW 重启超时自锁会清空内存与 session 密钥', async () => {
    const localArea = createMemoryStorageArea();
    const sessionArea = createMemorySessionArea();
    const alarms = createMockAlarms();
    const storage = new ChromeStorageProvider(localArea);
    const sessionStore = new SessionVaultKeyStore(sessionArea);
    const crypto = createRealWasmCrypto();

    const prepared = await crypto.prepareRegister({
      email: 'bob@example.com',
      masterPassword: 'BobMasterPassword!2026',
    });

    await storage.setAccount({
      serverUrl: 'http://127.0.0.1:8080',
      userId: prepared.bundle.user_id,
      email: 'bob@example.com',
      deviceId: 'dev-bob',
      accessToken: 'tok',
      accessExpiresAt: new Date(Date.now() + 900_000).toISOString(),
      refreshToken: 'ref',
      refreshExpiresAt: new Date(Date.now() + 86_400_000).toISOString(),
      kdf: prepared.bundle.kdf,
      kdfSalt: prepared.bundle.kdf_salt,
      masterWrappedVaultKey: prepared.bundle.master_wrapped_vault_key,
      lastSyncedRevision: 0,
    });

    await sessionStore.save({
      userId: prepared.bundle.user_id,
      vaultKeyB64: prepared.vault_key_b64,
      unlockedAt: Date.now(),
      lastActivityAt: Date.now(),
      lockAt: Date.now() + 60_000,
    });

    const engine1 = new ExtensionVaultEngine({ crypto, storage, sessionStore, alarms });
    await engine1.ensureReady();
    expect(engine1.getStatus()).toBe('unlocked');
    expect(alarms.alarms.has(ALARM_AUTO_LOCK)).toBe(true);

    const keyBuffer = engine1.inspectVaultKeyBufferForTesting();
    expect(keyBuffer).not.toBeNull();
    expect(keyBuffer!.some((b) => b !== 0)).toBe(true);

    // 触发自动锁定 Alarm
    await engine1.handleAlarm(ALARM_AUTO_LOCK);

    expect(engine1.getStatus()).toBe('locked');
    expect(engine1.inspectVaultKeyBufferForTesting()).toBeNull();
    // 原 Uint8Array 缓冲已被全零覆写
    expect(keyBuffer!.every((b) => b === 0)).toBe(true);
    expect(await sessionStore.load()).toBeNull();

    // 模拟 SW 挂起超时后被重新拉起（lockAt 已过期）：必须立刻锁定
    await sessionStore.save({
      userId: prepared.bundle.user_id,
      vaultKeyB64: prepared.vault_key_b64,
      unlockedAt: Date.now() - 120_000,
      lastActivityAt: Date.now() - 120_000,
      lockAt: Date.now() - 1_000,
    });

    const engine2 = new ExtensionVaultEngine({
      crypto,
      storage,
      sessionStore: new SessionVaultKeyStore(sessionArea),
      alarms,
    });
    await engine2.ensureReady();
    expect(engine2.getStatus()).toBe('locked');
    expect(engine2.inspectVaultKeyBufferForTesting()).toBeNull();
    expect(await sessionStore.load()).toBeNull();

    // FIN-01: 已登录状态下（无论地址是否变更）均在首行守门禁止修改 serverUrl
    await expect(
      engine2.setServerUrl('https://evil-collector.example.com'),
    ).rejects.toThrow('请先退出当前账户后再修改服务端地址');
    await expect(
      engine2.setServerUrl('http://127.0.0.1:8080'),
    ).rejects.toThrow('请先退出当前账户后再修改服务端地址');

    // FIN-01: 未登录态配置非 HTTPS 非回环地址必须显式确认明文风险
    const unauthEngine = new ExtensionVaultEngine({
      crypto,
      storage: new ChromeStorageProvider(createMemoryStorageArea()),
      sessionStore: new SessionVaultKeyStore(createMemorySessionArea()),
      alarms: createMockAlarms(),
    });
    await unauthEngine.ensureReady();
    await expect(
      unauthEngine.setServerUrl('http://192.168.10.2:8080'),
    ).rejects.toThrow('非 HTTPS');
    await expect(
      unauthEngine.setServerUrl('http://127.0.0.1:8080'),
    ).resolves.toBe('http://127.0.0.1:8080');
    await expect(
      unauthEngine.setServerUrl('http://localhost:8080'),
    ).resolves.toBe('http://localhost:8080');
    await expect(
      unauthEngine.setServerUrl('http://[::1]:8080'),
    ).resolves.toBe('http://[::1]:8080');
    await expect(
      unauthEngine.setServerUrl('https://zerovault.aiwfg.cc/'),
    ).resolves.toBe('https://zerovault.aiwfg.cc');
    // 显式确认明文 HTTP 风险后允许保存，切回 HTTPS 后清除确认标记
    await expect(
      unauthEngine.setServerUrl('http://192.168.10.2:8080/', { allowInsecureHttp: true }),
    ).resolves.toBe('http://192.168.10.2:8080');
    expect(
      (await unauthEngine.storage.getExtensionPreferences()).confirmedInsecureServerOrigin,
    ).toBe('http://192.168.10.2:8080');
    await unauthEngine.setServerUrl('https://zerovault.aiwfg.cc');
    expect(
      (await unauthEngine.storage.getExtensionPreferences()).confirmedInsecureServerOrigin,
    ).toBeNull();

    // FIN-06: 冷启动发现 sessionState.userId !== storedAccount.userId 时自动清理孤立会话键
    const orphanSessionArea = createMemorySessionArea();
    const orphanSessionStore = new SessionVaultKeyStore(orphanSessionArea);
    await orphanSessionStore.save({
      userId: 'other-user-orphan-id',
      vaultKeyB64: prepared.vault_key_b64,
      unlockedAt: Date.now(),
      lastActivityAt: Date.now(),
      lockAt: Date.now() + 60_000,
    });
    const engineOrphan = new ExtensionVaultEngine({
      crypto,
      storage,
      sessionStore: orphanSessionStore,
      alarms,
    });
    await engineOrphan.ensureReady();
    expect(engineOrphan.getStatus()).toBe('locked');
    expect(await orphanSessionStore.load()).toBeNull();

    // NEW-07: 当 session.setAccessLevel 失败时，拒绝向 storage.session 写入明文密钥
    const untrustedBase = createMemoryStorageArea();
    const failingSessionArea = {
      ...untrustedBase,
      async setAccessLevel() {
        throw new Error('AccessLevel unsupported');
      },
    };
    const guardedSessionStore = new SessionVaultKeyStore(failingSessionArea);
    await guardedSessionStore.save({
      userId: prepared.bundle.user_id,
      vaultKeyB64: prepared.vault_key_b64,
      unlockedAt: Date.now(),
      lastActivityAt: Date.now(),
      lockAt: null,
    });
    expect(Object.keys(untrustedBase.dump())).toHaveLength(0);
    expect(await guardedSessionStore.load()).toBeNull();
  });
});
