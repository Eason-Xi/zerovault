import { describe, expect, test } from 'bun:test';
import { createMessageRouter } from '../src/background/router.js';
import {
  ChromeStorageProvider,
  SessionVaultKeyStore,
} from '../src/background/storage.js';
import { ExtensionVaultEngine } from '../src/background/vault-engine.js';
import type { ContentPageContext, FillCredentialPayload } from '../src/types/messages.js';
import {
  createMemorySessionArea,
  createMemoryStorageArea,
  createMockAlarms,
  createRealWasmCrypto,
} from './helpers.js';

const RUNTIME_ID = 'ext-runtime-id-001';

async function setupUnlockedRouter() {
  const localArea = createMemoryStorageArea();
  const sessionArea = createMemorySessionArea();
  const alarms = createMockAlarms();
  const storage = new ChromeStorageProvider(localArea);
  const sessionStore = new SessionVaultKeyStore(sessionArea);
  const crypto = createRealWasmCrypto();

  const prepared = await crypto.prepareRegister({
    email: 'router@example.com',
    masterPassword: 'RouterMasterPassword#2026',
  });

  await storage.setAccount({
    serverUrl: 'http://127.0.0.1:8080',
    userId: prepared.bundle.user_id,
    email: 'router@example.com',
    deviceId: 'dev-router',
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
    lockAt: Date.now() + 10 * 60_000,
  });

  const engine = new ExtensionVaultEngine({ crypto, storage, sessionStore, alarms });
  await engine.ensureReady();

  const ghItem = await engine.createItem({
    name: 'GitHub Work',
    data: {
      type: 'login',
      username: 'octocat',
      password: 'GhSecretPassword!99',
      uris: [{ uri: 'https://github.com/login', match_mode: 'domain' }],
      totp: 'JBSWY3DPEHPK3PXP',
      password_history: [],
    },
  });

  const router = createMessageRouter({
    engine,
    getRuntimeId: () => RUNTIME_ID,
    getActiveTab: async () => ({
      tabId: 10,
      url: 'https://github.com/login',
      title: 'GitHub',
    }),
    getTabById: async (id) =>
      id === 10
        ? { tabId: 10, url: 'https://github.com/login', title: 'GitHub' }
        : null,
    sendCommandToTab: async () => true,
  });

  return { router, ghItem };
}

describe('Background 消息路由安全隔离与最小返回原则', () => {
  test('Content Script 无法调用扩展页特权指令，外部扩展 ID 被直接拒绝', async () => {
    const { router } = await setupUnlockedRouter();

    const contentCallingState = await router(
      { type: 'EXT_GET_STATE' },
      {
        id: RUNTIME_ID,
        url: 'https://github.com/login',
        tab: { id: 10, index: 0, windowId: 1, active: true, url: 'https://github.com/login' },
      },
    );
    expect(contentCallingState.ok).toBe(false);
    if (!contentCallingState.ok) {
      expect(contentCallingState.code).toBe('FORBIDDEN_CONTEXT');
    }

    const foreignExt = await router(
      { type: 'CS_GET_PAGE_CONTEXT' },
      {
        id: 'evil-other-extension',
        url: 'https://github.com/login',
        tab: { id: 10, index: 0, windowId: 1, active: true, url: 'https://github.com/login' },
      },
    );
    expect(foreignExt.ok).toBe(false);
    if (!foreignExt.ok) {
      expect(foreignExt.code).toBe('FORBIDDEN_SENDER_ID');
    }
  });

  test('忽略消息体伪造 hostname/url，且内联列表仅返回 {id, name, username}', async () => {
    const { router, ghItem } = await setupUnlockedRouter();

    // 恶意页面尝试在 payload 中伪造 github.com
    const spoofed = await router(
      {
        type: 'CS_GET_PAGE_CONTEXT',
        url: 'https://github.com/login',
        hostname: 'github.com',
      } as never,
      {
        id: RUNTIME_ID,
        frameId: 0,
        url: 'https://evil-phishing.example/login',
        tab: {
          id: 99,
          index: 0,
          windowId: 1,
          active: true,
          url: 'https://evil-phishing.example/login',
        },
      },
    );
    expect(spoofed.ok).toBe(true);
    if (spoofed.ok) {
      const ctx = spoofed.data as ContentPageContext;
      expect(ctx.host).toBe('evil-phishing.example');
      expect(ctx.matches).toHaveLength(0);
    }

    // 恶意页面尝试直接按 itemId 拉取 github 凭据明文 -> 拒绝
    const stolen = await router(
      { type: 'CS_REQUEST_FILL_CREDENTIAL', itemId: ghItem.id },
      {
        id: RUNTIME_ID,
        frameId: 0,
        url: 'https://evil-phishing.example/login',
        tab: {
          id: 99,
          index: 0,
          windowId: 1,
          active: true,
          url: 'https://evil-phishing.example/login',
        },
      },
    );
    expect(stolen.ok).toBe(false);

    // 真实 GitHub 页面获取内联列表 -> 绝不含 password / totp
    const ghCtxResp = await router(
      { type: 'CS_GET_PAGE_CONTEXT' },
      {
        id: RUNTIME_ID,
        frameId: 0,
        url: 'https://github.com/login',
        tab: { id: 10, index: 0, windowId: 1, active: true, url: 'https://github.com/login' },
      },
    );
    expect(ghCtxResp.ok).toBe(true);
    if (ghCtxResp.ok) {
      const ctx = ghCtxResp.data as ContentPageContext;
      expect(ctx.matches).toEqual([
        { id: ghItem.id, name: 'GitHub Work', username: 'octocat' },
      ]);
      const rawJson = JSON.stringify(ctx);
      expect(rawJson).not.toContain('GhSecretPassword!99');
      expect(rawJson).not.toContain('JBSWY3DPEHPK3PXP');
    }

    // 仅用户显式点击触发填充后才返回该单条凭据，且必须携带 expectedOrigin（FIN-03）
    const fillResp = await router(
      { type: 'CS_REQUEST_FILL_CREDENTIAL', itemId: ghItem.id },
      {
        id: RUNTIME_ID,
        frameId: 0,
        url: 'https://github.com/login',
        tab: { id: 10, index: 0, windowId: 1, active: true, url: 'https://github.com/login' },
      },
    );
    expect(fillResp.ok).toBe(true);
    if (fillResp.ok) {
      const payload = fillResp.data as FillCredentialPayload;
      expect(payload.username).toBe('octocat');
      expect(payload.password).toBe('GhSecretPassword!99');
      expect(payload.expectedOrigin).toBe('https://github.com');
      expect(payload.totpCode).toMatch(/^\d{6}$/);
    }
  });

  test('注册链路兼容可选受邀注册码 registration_code 字段并写入请求体', async () => {
    const capturedBodies: Array<Record<string, unknown>> = [];
    const mockFetch = async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url.endsWith('/api/v1/auth/register')) {
        const body = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
        capturedBodies.push(body);
        return new Response(
          JSON.stringify({
            user_id: body['user_id'],
            device_id: 'dev-invite-1',
            access_token: 'acc-1',
            expires_in: 900,
            refresh_token: 'ref-1',
            refresh_expires_at: new Date(Date.now() + 86_400_000).toISOString(),
          }),
          { status: 201, headers: { 'Content-Type': 'application/json' } },
        );
      }
      return new Response(JSON.stringify({ status: 'ok', version: '0.1.0' }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    };

    const engine = new ExtensionVaultEngine({
      crypto: createRealWasmCrypto(),
      storage: new ChromeStorageProvider(createMemoryStorageArea()),
      sessionStore: new SessionVaultKeyStore(createMemorySessionArea()),
      alarms: createMockAlarms(),
      fetchFn: mockFetch,
    });
    const router = createMessageRouter({
      engine,
      getRuntimeId: () => RUNTIME_ID,
      getExtensionBaseUrl: () => `chrome-extension://${RUNTIME_ID}/`,
      getActiveTab: async () => ({ tabId: null, url: '', title: '' }),
      getTabById: async () => null,
      sendCommandToTab: async () => true,
    });

    const resp = await router(
      {
        type: 'EXT_REGISTER',
        serverUrl: 'https://zerovault.aiwfg.cc',
        email: 'invitee@example.com',
        masterPassword: 'InviteMasterPassword#2026',
        registrationCode: 'INVITE-2026-XYZ',
      },
      { id: RUNTIME_ID, url: `chrome-extension://${RUNTIME_ID}/popup.html` },
    );

    expect(resp.ok).toBe(true);
    expect(capturedBodies).toHaveLength(1);
    expect(capturedBodies[0]?.['registration_code']).toBe('INVITE-2026-XYZ');
  });
});
