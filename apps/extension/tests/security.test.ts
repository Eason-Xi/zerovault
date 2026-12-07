import { describe, expect, test } from 'bun:test';
import {
  assertTrustedSender,
  classifyTargetUrl,
  findSafeMatchingLogins,
  isInsecureRemoteHttpUrl,
  resolveTrustedPageUrl,
} from '../src/background/security.js';
import { createRealWasmCrypto, makeLoginItem } from './helpers.js';

const RUNTIME_ID = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';

describe('安全源校验与 URI 匹配守门', () => {
  test('严格校验 sender.id === runtimeId 并基于精确 baseUrl 区分扩展页与内容脚本（FIN-06）', () => {
    const foreign = assertTrustedSender(
      { id: 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb', url: `chrome-extension://${RUNTIME_ID}/popup.html` },
      RUNTIME_ID,
      true,
    );
    expect(foreign.ok).toBe(false);
    expect(foreign.reason).toBe('FORBIDDEN_SENDER_ID');

    const contentCallingExtApi = assertTrustedSender(
      {
        id: RUNTIME_ID,
        url: 'https://github.com/login',
        tab: { id: 1, index: 0, windowId: 1, active: true, url: 'https://github.com/login' },
      },
      RUNTIME_ID,
      true,
    );
    expect(contentCallingExtApi.ok).toBe(false);
    expect(contentCallingExtApi.reason).toBe('FORBIDDEN_CONTEXT');

    // Options 在标签页打开时 sender.tab 存在，但 sender.url 为扩展页地址，应被放行
    const optionsTab = assertTrustedSender(
      {
        id: RUNTIME_ID,
        url: `chrome-extension://${RUNTIME_ID}/options.html`,
        tab: {
          id: 2,
          index: 1,
          windowId: 1,
          active: true,
          url: `chrome-extension://${RUNTIME_ID}/options.html`,
        },
      },
      RUNTIME_ID,
      true,
    );
    expect(optionsTab.ok).toBe(true);
    expect(optionsTab.isExtensionPage).toBe(true);

    // FIN-06: Firefox / Chromium 统一基于精确 baseUrl 前缀比对，拒绝泛化 moz-extension://
    const firefoxBaseUrl = 'moz-extension://11111111-2222-3333-4444-555555555555/';
    const firefoxSelf = assertTrustedSender(
      { id: RUNTIME_ID, url: `${firefoxBaseUrl}popup.html` },
      RUNTIME_ID,
      true,
      firefoxBaseUrl,
    );
    expect(firefoxSelf.ok).toBe(true);
    expect(firefoxSelf.isExtensionPage).toBe(true);

    const firefoxOtherExt = assertTrustedSender(
      { id: RUNTIME_ID, url: 'moz-extension://99999999-8888-7777-6666-555555555555/popup.html' },
      RUNTIME_ID,
      true,
      firefoxBaseUrl,
    );
    expect(firefoxOtherExt.ok).toBe(false);
    expect(firefoxOtherExt.reason).toBe('FORBIDDEN_CONTEXT');

    // 未传入 baseUrl 时不再泛化放行任意 moz-extension://
    const firefoxGenericRejected = assertTrustedSender(
      { id: RUNTIME_ID, url: 'moz-extension://random-uuid/popup.html' },
      RUNTIME_ID,
      true,
    );
    expect(firefoxGenericRejected.ok).toBe(false);
    expect(firefoxGenericRejected.reason).toBe('FORBIDDEN_CONTEXT');
  });

  test('FIN-01: isInsecureRemoteHttpUrl 精确区分远程明文 HTTP 与安全 HTTPS / 本地回环地址', () => {
    expect(isInsecureRemoteHttpUrl('http://192.168.1.20:8080')).toBe(true);
    expect(isInsecureRemoteHttpUrl('http://vault.example.com')).toBe(true);
    expect(isInsecureRemoteHttpUrl('https://zerovault.aiwfg.cc')).toBe(false);
    expect(isInsecureRemoteHttpUrl('http://localhost:8080')).toBe(false);
    expect(isInsecureRemoteHttpUrl('http://127.0.0.1:8080')).toBe(false);
    expect(isInsecureRemoteHttpUrl('http://[::1]:8080')).toBe(false);
  });

  test('仅信任 sender.tab.url 并拦截跨源 iframe', () => {
    const topOk = resolveTrustedPageUrl(
      {
        id: RUNTIME_ID,
        frameId: 0,
        url: 'https://github.com/login',
        tab: { id: 1, index: 0, windowId: 1, active: true, url: 'https://github.com/login' },
      },
      { requireTopFrame: true },
    );
    expect(topOk.ok).toBe(true);

    // 跨源 iframe 必须拦截
    const crossOriginFrame = resolveTrustedPageUrl({
      id: RUNTIME_ID,
      frameId: 42,
      url: 'https://tracker.evil.example/iframe.html',
      tab: { id: 1, index: 0, windowId: 1, active: true, url: 'https://bank.example/login' },
    });
    expect(crossOriginFrame.ok).toBe(false);
    if (!crossOriginFrame.ok) {
      expect(crossOriginFrame.reason).toBe('CROSS_ORIGIN_IFRAME_BLOCKED');
    }

    // 同源 iframe 在非 requireTopFrame 下允许，在 requireTopFrame 下拦截
    const sameOriginFrame = resolveTrustedPageUrl(
      {
        id: RUNTIME_ID,
        frameId: 5,
        url: 'https://bank.example/embed/login',
        tab: { id: 1, index: 0, windowId: 1, active: true, url: 'https://bank.example/home' },
      },
      { requireTopFrame: false },
    );
    expect(sameOriginFrame.ok).toBe(true);
  });

  test('拒绝 javascript:/data:/about:/chrome: 等危险或内部协议', () => {
    for (const url of [
      'javascript:alert(1)',
      'data:text/html,<input type=password>',
      'about:blank',
      'chrome://settings',
      'blob:https://example.com/1234',
      'moz-extension://uuid/popup.html',
    ]) {
      const res = classifyTargetUrl(url);
      expect(res.ok).toBe(false);
    }
  });

  test('HTTPS 凭据与裸域名凭据严禁降级匹配 HTTP 页面（真实 zv-wasm 联动）', async () => {
    const crypto = createRealWasmCrypto();
    const ID_HTTPS = '11111111-1111-4111-8111-111111111111';
    const ID_BARE = '22222222-2222-4222-8222-222222222222';
    const ID_HTTP = '33333333-3333-4333-8333-333333333333';
    const ID_CO_UK = '44444444-4444-4444-8444-444444444444';
    const ID_FILE_EXACT = '55555555-5555-4555-8555-555555555555';
    const ID_FILE_DOMAIN = '66666666-6666-4666-8666-666666666666';

    const items = [
      makeLoginItem({
        id: ID_HTTPS,
        name: 'GitHub HTTPS',
        uris: [{ uri: 'https://github.com/login', match_mode: 'domain' }],
      }),
      makeLoginItem({
        id: ID_BARE,
        name: 'GitHub Bare',
        uris: [{ uri: 'github.com', match_mode: 'domain' }],
      }),
      makeLoginItem({
        id: ID_HTTP,
        name: 'Intranet HTTP',
        uris: [{ uri: 'http://intranet.local:8080/login', match_mode: 'host' }],
      }),
      makeLoginItem({
        id: ID_CO_UK,
        name: 'Shop UK',
        uris: [{ uri: 'https://shop.co.uk', match_mode: 'domain' }],
      }),
      makeLoginItem({
        id: ID_FILE_EXACT,
        name: 'Local Test',
        uris: [{ uri: 'file:///tmp/login.html', match_mode: 'exact' }],
      }),
      makeLoginItem({
        id: ID_FILE_DOMAIN,
        name: 'Local Domain Bad',
        uris: [{ uri: 'file:///tmp/login.html', match_mode: 'domain' }],
      }),
    ];

    // HTTP 页面：严禁匹配 https://github.com 与裸域 github.com
    const httpMatches = await findSafeMatchingLogins(crypto, items, 'http://github.com/login');
    expect(httpMatches).toHaveLength(0);

    // HTTP 页面：显式 http:// 条目可匹配
    const intranetHttp = await findSafeMatchingLogins(
      crypto,
      items,
      'http://intranet.local:8080/dashboard',
    );
    expect(intranetHttp.map((i) => i.id)).toEqual([ID_HTTP]);

    // HTTPS 页面：同时允许 https://、裸域与安全升级的 http:// 条目
    const httpsMatches = await findSafeMatchingLogins(crypto, items, 'https://gist.github.com/');
    expect(httpsMatches.map((i) => i.id).sort()).toEqual([ID_HTTPS, ID_BARE]);

    // eTLD+1 公共后缀验证
    const ukMatches = await findSafeMatchingLogins(crypto, items, 'https://auth.shop.co.uk/signin');
    expect(ukMatches.map((i) => i.id)).toEqual([ID_CO_UK]);
    const otherUkMatches = await findSafeMatchingLogins(crypto, items, 'https://evil.co.uk/signin');
    expect(otherUkMatches).toHaveLength(0);

    // file:// 仅在显式 exact 模式允许
    const fileMatches = await findSafeMatchingLogins(crypto, items, 'file:///tmp/login.html');
    expect(fileMatches.map((i) => i.id)).toEqual([ID_FILE_EXACT]);
  });
});
