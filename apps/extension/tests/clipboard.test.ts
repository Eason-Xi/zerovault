import { describe, expect, test } from 'bun:test';
import { handleContextMenuClick } from '../src/background/badge-and-menus.js';
import {
  BackgroundClipboardManager,
  type ClipboardDriver,
  createDirectClipboardDriver,
} from '../src/background/clipboard.js';
import { createMessageRouter } from '../src/background/router.js';
import {
  ChromeStorageProvider,
  SessionVaultKeyStore,
} from '../src/background/storage.js';
import { ExtensionVaultEngine } from '../src/background/vault-engine.js';
import {
  constantTimeEqualHex,
  sha256Hex,
} from '../src/shared/clipboard-crypto.js';
import {
  ALARM_CLIPBOARD_CLEAR,
  CONTEXT_MENU_IDS,
  SESSION_CLIPBOARD_KEY,
} from '../src/shared/constants.js';
import {
  createMemorySessionArea,
  createMemoryStorageArea,
  createMockAlarms,
  createRealWasmCrypto,
} from './helpers.js';

function createMockOffscreenDriver(initialClipboard = '') {
  let clipboardContent = initialClipboard;
  let offscreenOpen = false;
  let closeCount = 0;
  let scheduled: { digestHex: string; delayMs: number } | null = null;

  const driver: ClipboardDriver = {
    mode: 'offscreen',
    async writeText(text: string) {
      offscreenOpen = true;
      clipboardContent = text;
      return true;
    },
    async clearIfDigestMatches(expectedDigestHex: string) {
      offscreenOpen = true;
      const currentDigest = await sha256Hex(clipboardContent);
      const matched = constantTimeEqualHex(currentDigest, expectedDigestHex);
      let cleared = false;
      if (matched) {
        clipboardContent = '';
        cleared = true;
      }
      offscreenOpen = false;
      closeCount += 1;
      return {
        done: !matched || cleared,
        cleared,
        matched,
      };
    },
    async scheduleOffscreenTimer(expectedDigestHex: string, delayMs: number) {
      offscreenOpen = true;
      scheduled = { digestHex: expectedDigestHex, delayMs };
      return true;
    },
    async cancelOffscreenTimer() {
      scheduled = null;
      if (offscreenOpen) {
        offscreenOpen = false;
        closeCount += 1;
      }
    },
    async closeIfIdle() {
      if (offscreenOpen) {
        offscreenOpen = false;
        closeCount += 1;
      }
    },
  };

  return {
    driver,
    getClipboard: () => clipboardContent,
    setClipboard: (v: string) => {
      clipboardContent = v;
    },
    isOffscreenOpen: () => offscreenOpen,
    getCloseCount: () => closeCount,
    getScheduled: () => scheduled,
  };
}

describe('FIN-02: 后台剪贴板 SHA-256 安全清理链路', () => {
  test('SHA-256 摘要与常量时间比对准确校验，绝不误判', async () => {
    const h1 = await sha256Hex('MyS3cret!Pass');
    const h2 = await sha256Hex('MyS3cret!Pass');
    const h3 = await sha256Hex('OtherUserText');

    expect(h1).toHaveLength(64);
    expect(constantTimeEqualHex(h1, h2)).toBe(true);
    expect(constantTimeEqualHex(h1, h2.toUpperCase())).toBe(true);
    expect(constantTimeEqualHex(h1, h3)).toBe(false);
    expect(constantTimeEqualHex(h1, h1.slice(0, 62))).toBe(false);
    expect(constantTimeEqualHex('', '')).toBe(false);
  });

  test('Chromium Offscreen 驱动：到期匹配清空并关闭 Offscreen，且不误清用户后续复制的新内容', async () => {
    const sessionArea = createMemorySessionArea();
    const sessionStore = new SessionVaultKeyStore(sessionArea);
    const alarms = createMockAlarms();
    const mock = createMockOffscreenDriver();
    let now = 1_700_000_000_000;

    const manager = new BackgroundClipboardManager({
      sessionStore,
      alarms,
      driver: mock.driver,
      nowFn: () => now,
    });

    // 1. 模拟 Popup 复制敏感密码并仅传递 SHA-256 摘要给后台
    const secret = 'P@ssword_Vault_9981!';
    mock.setClipboard(secret);
    const digest = await sha256Hex(secret);

    const snap = await manager.scheduleByDigest({
      digestHex: digest,
      clearSeconds: 15,
      label: '密码',
    });
    expect(snap?.active).toBe(true);
    expect(snap?.clearAt).toBe(now + 15_000);
    expect(alarms.alarms.has(ALARM_CLIPBOARD_CLEAR)).toBe(true);
    expect(mock.getScheduled()).toEqual({ digestHex: digest, delayMs: 15_000 });

    // 核查 chrome.storage.session 仅存摘要，绝不含明文
    const dumpedSession = JSON.stringify(sessionArea.dump());
    expect(dumpedSession).toContain(digest);
    expect(dumpedSession).not.toContain(secret);

    // 2. 到期执行校验清空：摘要匹配 -> 清空剪贴板 & 关闭 Offscreen & 清除 session 状态
    now += 15_000;
    const clearRes = await manager.clearIfMatchesNow();
    expect(clearRes.matched).toBe(true);
    expect(clearRes.cleared).toBe(true);
    expect(mock.getClipboard()).toBe('');
    expect(mock.isOffscreenOpen()).toBe(false);
    expect(mock.getCloseCount()).toBeGreaterThanOrEqual(1);
    expect(await sessionStore.loadClipboardState()).toBeNull();

    // 3. 再次复制敏感内容，但用户在到期前又复制了别的新内容 -> 绝不误清！
    const secret2 = 'RecoveryKey-XXXX-YYYY';
    mock.setClipboard(secret2);
    const digest2 = await sha256Hex(secret2);
    await manager.scheduleByDigest({
      digestHex: digest2,
      clearSeconds: 30,
      label: '恢复码',
    });

    mock.setClipboard('用户后来复制的会议链接 https://meet.example.com');
    const skipRes = await manager.clearIfMatchesNow();
    expect(skipRes.matched).toBe(false);
    expect(skipRes.cleared).toBe(false);
    expect(skipRes.done).toBe(true);
    expect(mock.getClipboard()).toBe('用户后来复制的会议链接 https://meet.example.com');
    expect(mock.isOffscreenOpen()).toBe(false);
    expect(await sessionStore.loadClipboardState()).toBeNull();
  });

  test('lock() 与 logout() 触发立即 SHA-256 校验清空，且 SW 重启后过期任务立即补清', async () => {
    const localArea = createMemoryStorageArea();
    const sessionArea = createMemorySessionArea();
    const alarms = createMockAlarms();
    const storage = new ChromeStorageProvider(localArea);
    const sessionStore = new SessionVaultKeyStore(sessionArea);
    const crypto = createRealWasmCrypto();
    const mock = createMockOffscreenDriver();

    const prepared = await crypto.prepareRegister({
      email: 'clip@example.com',
      masterPassword: 'ClipMasterPassword#2026',
    });
    await storage.setAccount({
      serverUrl: 'http://127.0.0.1:8080',
      userId: prepared.bundle.user_id,
      email: 'clip@example.com',
      deviceId: 'dev-clip',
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

    const engine = new ExtensionVaultEngine({
      crypto,
      storage,
      sessionStore,
      alarms,
      clipboardDriver: mock.driver,
    });
    await engine.ensureReady();

    // lock() 时清空匹配的剪贴板
    const totpCode = '482910';
    mock.setClipboard(totpCode);
    await engine.scheduleClipboardClear({
      digestHex: await sha256Hex(totpCode),
      clearSeconds: 30,
      label: 'TOTP 验证码',
    });
    await engine.lock();
    expect(mock.getClipboard()).toBe('');
    expect(mock.isOffscreenOpen()).toBe(false);

    // 确认 local 存储中绝无剪贴板内容
    expect(JSON.stringify(localArea.dump())).not.toContain(totpCode);

    // logout() 时若剪贴板为敏感密码则立即清空
    const secretPw = 'LogoutSensitivePassword#1';
    mock.setClipboard(secretPw);
    await engine.scheduleClipboardClear({
      digestHex: await sha256Hex(secretPw),
      clearSeconds: 60,
      label: '密码',
    });
    await engine.logout();
    expect(mock.getClipboard()).toBe('');
    expect(mock.isOffscreenOpen()).toBe(false);

    // SW 重启冷启动发现已过期的 session 剪贴板摘要 -> 自动校验并清空
    const expiredSecret = 'ExpiredBeforeRestart!9';
    mock.setClipboard(expiredSecret);
    await sessionArea.set({
      [SESSION_CLIPBOARD_KEY]: {
        digestHex: await sha256Hex(expiredSecret),
        clearAt: Date.now() - 5_000,
        totalSeconds: 30,
        label: '恢复码',
      },
    });
    const engineAfterRestart = new ExtensionVaultEngine({
      crypto,
      storage,
      sessionStore: new SessionVaultKeyStore(sessionArea),
      alarms,
      clipboardDriver: mock.driver,
    });
    await engineAfterRestart.ensureReady();
    expect(mock.getClipboard()).toBe('');
    expect(mock.isOffscreenOpen()).toBe(false);
  });

  test('右键「生成强密码并复制」与恢复码复制均接入同一后台 SHA-256 清理链路，且 Firefox 降级正常', async () => {
    // 1. Firefox 降级驱动（无 chrome.offscreen）验证
    let firefoxClip = '';
    const ffDriver = createDirectClipboardDriver({
      async readText() {
        return firefoxClip;
      },
      async writeText(val: string) {
        firefoxClip = val;
      },
    });
    const ffSessionStore = new SessionVaultKeyStore(createMemorySessionArea());
    const ffAlarms = createMockAlarms();
    let scheduledTimerCb: (() => void) | null = null;
    const ffManager = new BackgroundClipboardManager({
      sessionStore: ffSessionStore,
      alarms: ffAlarms,
      driver: ffDriver,
      setTimeoutFn: (fn) => {
        scheduledTimerCb = fn;
        return 1 as unknown as ReturnType<typeof setTimeout>;
      },
      clearTimeoutFn: () => {
        scheduledTimerCb = null;
      },
    });

    const ffCopied = await ffManager.copyText('FirefoxSecret#2026', {
      clearSeconds: 15,
      label: '强密码',
    });
    expect(ffCopied.written).toBe(true);
    expect(firefoxClip).toBe('FirefoxSecret#2026');
    expect(scheduledTimerCb).not.toBeNull();
    // 触发背景短延时定时器 -> 匹配清空
    scheduledTimerCb!();
    await new Promise((r) => setTimeout(r, 20));
    expect(firefoxClip).toBe('');

    // 2. 右键菜单 GEN_AND_COPY 直接通过后台写入并登记 SHA-256 清理
    const localArea = createMemoryStorageArea();
    const sessionArea = createMemorySessionArea();
    const alarms = createMockAlarms();
    const mock = createMockOffscreenDriver();
    const engine = new ExtensionVaultEngine({
      crypto: createRealWasmCrypto(),
      storage: new ChromeStorageProvider(localArea),
      sessionStore: new SessionVaultKeyStore(sessionArea),
      alarms,
      clipboardDriver: mock.driver,
    });
    await engine.ensureReady();

    await handleContextMenuClick(engine, {
      menuItemId: CONTEXT_MENU_IDS.GEN_AND_COPY,
    });
    const generated = mock.getClipboard();
    expect(generated.length).toBeGreaterThanOrEqual(12);
    expect(alarms.alarms.has(ALARM_CLIPBOARD_CLEAR)).toBe(true);
    const activeState = engine.clipboard.getActiveState();
    expect(activeState?.digestHex).toBe(await sha256Hex(generated));

    // Alarm 触发后自动校验清空生成的密码
    await engine.handleAlarm(ALARM_CLIPBOARD_CLEAR);
    expect(mock.getClipboard()).toBe('');

    // 3. Router EXT_SCHEDULE_CLIPBOARD_CLEAR（恢复码复制链路）与 EXT_CLEAR_CLIPBOARD_NOW
    const RUNTIME_ID = 'ext-clip-router-id';
    const router = createMessageRouter({
      engine,
      getRuntimeId: () => RUNTIME_ID,
      getExtensionBaseUrl: () => `chrome-extension://${RUNTIME_ID}/`,
      getActiveTab: async () => ({ tabId: null, url: '', title: '' }),
      getTabById: async () => null,
      sendCommandToTab: async () => true,
    });

    const recoveryCode = 'ZV-AAAA-BBBB-CCCC-DDDD';
    mock.setClipboard(recoveryCode);
    const schedResp = await router(
      {
        type: 'EXT_SCHEDULE_CLIPBOARD_CLEAR',
        clearSeconds: 30,
        digestHex: await sha256Hex(recoveryCode),
        label: '恢复码',
      },
      { id: RUNTIME_ID, url: `chrome-extension://${RUNTIME_ID}/popup.html` },
    );
    expect(schedResp.ok).toBe(true);

    const clearNowResp = await router(
      { type: 'EXT_CLEAR_CLIPBOARD_NOW' },
      { id: RUNTIME_ID, url: `chrome-extension://${RUNTIME_ID}/popup.html` },
    );
    expect(clearNowResp.ok).toBe(true);
    expect(mock.getClipboard()).toBe('');
  });
});
