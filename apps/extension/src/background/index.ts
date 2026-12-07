import { WasmCryptoProvider } from '@zerovault/client';
import { COMMAND_IDS } from '../shared/constants.js';
import type { BackgroundToContentCommand } from '../types/messages.js';
import {
  autofillBestMatchOnTab,
  handleContextMenuClick,
  rebuildContextMenus,
  sendCommandToTab,
  updateBadgeForTab,
} from './badge-and-menus.js';
import { createMessageRouter } from './router.js';
import { ExtensionVaultEngine } from './vault-engine.js';

const cryptoProvider = new WasmCryptoProvider({
  wasmSource: chrome.runtime.getURL('zv_wasm_bg.wasm'),
});

const engine = new ExtensionVaultEngine({
  crypto: cryptoProvider,
  onStateChanged: async () => {
    await updateBadgeForTab(engine);
    try {
      const [active] = await chrome.tabs.query({
        active: true,
        lastFocusedWindow: true,
      });
      if (active?.id) {
        await sendCommandToTab(active.id, { type: 'BG_CMD_STATE_CHANGED' });
      }
    } catch {
      // 忽略标签页不可达错误
    }
  },
});

const handleMessage = createMessageRouter({
  engine,
  getRuntimeId: () => chrome.runtime.id,
  getExtensionBaseUrl: () => chrome.runtime.getURL(''),
  getActiveTab: async () => {
    const [tab] = await chrome.tabs.query({
      active: true,
      lastFocusedWindow: true,
    });
    return {
      tabId: tab?.id ?? null,
      url: tab?.url ?? '',
      title: tab?.title ?? '',
    };
  },
  getTabById: async (tabId: number) => {
    try {
      const tab = await chrome.tabs.get(tabId);
      if (!tab?.id) return null;
      return {
        tabId: tab.id,
        url: tab.url ?? '',
        title: tab.title ?? '',
      };
    } catch {
      return null;
    }
  },
  sendCommandToTab: (tabId: number, command: BackgroundToContentCommand) =>
    sendCommandToTab(tabId, command),
});

// ==================== MV3 顶层同步事件注册 ====================

chrome.runtime.onInstalled.addListener(() => {
  void engine.ensureReady().then(async () => {
    await rebuildContextMenus();
    await updateBadgeForTab(engine);
  });
});

chrome.runtime.onStartup.addListener(() => {
  void engine.ensureReady().then(async () => {
    await rebuildContextMenus();
    await updateBadgeForTab(engine);
  });
});

chrome.alarms.onAlarm.addListener((alarm) => {
  void engine.handleAlarm(alarm.name);
});

chrome.tabs.onActivated.addListener((activeInfo) => {
  void chrome.tabs
    .get(activeInfo.tabId)
    .then((tab) => updateBadgeForTab(engine, tab.id, tab.url))
    .catch(() => {});
});

chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  if (changeInfo.url || changeInfo.status === 'complete') {
    if (tab.active) {
      void updateBadgeForTab(engine, tabId, tab.url);
    }
  }
});

chrome.commands.onCommand.addListener((command, tab) => {
  if (command === COMMAND_IDS.AUTOFILL_ACTIVE) {
    void autofillBestMatchOnTab(engine, tab);
  } else if (command === COMMAND_IDS.LOCK_VAULT) {
    void engine.ensureReady().then(() => engine.lock());
  }
});

chrome.contextMenus.onClicked.addListener((info, tab) => {
  void handleContextMenuClick(engine, info, tab);
});

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  // 忽略发往 Offscreen Document 的内部单向控制消息，交由 offscreen.js 处理
  if (
    message &&
    typeof message === 'object' &&
    (message as { target?: unknown }).target === 'zv-offscreen'
  ) {
    return;
  }
  void handleMessage(message, sender).then(sendResponse);
  return true;
});

void engine.ensureReady().then(() => updateBadgeForTab(engine));
