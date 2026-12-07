import { CONTEXT_MENU_IDS } from '../shared/constants.js';
import type { BackgroundToContentCommand } from '../types/messages.js';
import type { ExtensionVaultEngine } from './vault-engine.js';

/**
 * 同步当前活跃标签页的扩展图标徽章数量
 * 未登录或已锁定时清除徽章
 */
export async function updateBadgeForTab(
  engine: ExtensionVaultEngine,
  tabId?: number,
  url?: string,
): Promise<void> {
  if (!chrome.action) return;

  try {
    let targetTabId = tabId;
    let targetUrl = url;

    if (targetTabId === undefined || !targetUrl) {
      const [active] = await chrome.tabs.query({
        active: true,
        lastFocusedWindow: true,
      });
      if (!active?.id) {
        await chrome.action.setBadgeText({ text: '' });
        return;
      }
      targetTabId = active.id;
      targetUrl = active.url ?? '';
    }

    await engine.ensureReady();
    if (engine.getStatus() !== 'unlocked' || !targetUrl) {
      await chrome.action.setBadgeText({ text: '', tabId: targetTabId });
      return;
    }

    const matches = await engine.findMatchingLoginsForUrl(targetUrl);
    if (matches.length === 0) {
      await chrome.action.setBadgeText({ text: '', tabId: targetTabId });
      return;
    }

    const badgeText = matches.length > 99 ? '99+' : String(matches.length);
    await chrome.action.setBadgeBackgroundColor({
      color: '#2563EB',
      tabId: targetTabId,
    });
    await chrome.action.setBadgeTextColor?.({
      color: '#FFFFFF',
      tabId: targetTabId,
    });
    await chrome.action.setBadgeText({
      text: badgeText,
      tabId: targetTabId,
    });
  } catch {
    // 忽略标签页已关闭等瞬时竞态异常
  }
}

/**
 * 重建右键上下文菜单
 */
export async function rebuildContextMenus(): Promise<void> {
  if (!chrome.contextMenus) return;
  try {
    await chrome.contextMenus.removeAll();
    chrome.contextMenus.create({
      id: CONTEXT_MENU_IDS.ROOT,
      title: 'ZeroVault 密码管理器',
      contexts: ['page', 'editable'],
    });
    chrome.contextMenus.create({
      id: CONTEXT_MENU_IDS.FILL_BEST,
      parentId: CONTEXT_MENU_IDS.ROOT,
      title: '自动填充最佳匹配凭据',
      contexts: ['page', 'editable'],
    });
    chrome.contextMenus.create({
      id: CONTEXT_MENU_IDS.GEN_AND_FILL,
      parentId: CONTEXT_MENU_IDS.ROOT,
      title: '生成强密码并填入输入框',
      contexts: ['editable'],
    });
    chrome.contextMenus.create({
      id: CONTEXT_MENU_IDS.GEN_AND_COPY,
      parentId: CONTEXT_MENU_IDS.ROOT,
      title: '生成强密码并复制',
      contexts: ['page', 'editable'],
    });
    chrome.contextMenus.create({
      id: 'zv:ctx:sep',
      parentId: CONTEXT_MENU_IDS.ROOT,
      type: 'separator',
      contexts: ['page', 'editable'],
    });
    chrome.contextMenus.create({
      id: CONTEXT_MENU_IDS.LOCK_VAULT,
      parentId: CONTEXT_MENU_IDS.ROOT,
      title: '立即锁定 ZeroVault',
      contexts: ['page', 'editable'],
    });
  } catch {
    // 部分无头或测试环境可能不支持 contextMenus
  }
}

/**
 * 向指定标签页顶层 frame 发送指令
 */
export async function sendCommandToTab(
  tabId: number,
  command: BackgroundToContentCommand,
): Promise<boolean> {
  try {
    await chrome.tabs.sendMessage(tabId, command, { frameId: 0 });
    return true;
  } catch {
    return false;
  }
}

/**
 * 对当前激活标签页执行最佳匹配自动填充（供快捷键与右键菜单复用）
 */
export async function autofillBestMatchOnTab(
  engine: ExtensionVaultEngine,
  tab?: chrome.tabs.Tab,
): Promise<boolean> {
  await engine.ensureReady();
  if (engine.getStatus() !== 'unlocked') {
    return false;
  }

  let targetTab = tab;
  if (!targetTab?.id || !targetTab.url) {
    const [active] = await chrome.tabs.query({
      active: true,
      lastFocusedWindow: true,
    });
    targetTab = active;
  }
  if (!targetTab?.id || !targetTab.url) {
    return false;
  }

  const matches = await engine.findMatchingLoginsForUrl(targetTab.url);
  const best = matches[0];
  if (!best) {
    return false;
  }

  const payload = await engine.buildFillPayloadForUrl(targetTab.url, best.id);
  return sendCommandToTab(targetTab.id, {
    type: 'BG_CMD_FILL_CREDENTIAL',
    payload,
  });
}

/**
 * 处理右键菜单点击
 */
export async function handleContextMenuClick(
  engine: ExtensionVaultEngine,
  info: chrome.contextMenus.OnClickData,
  tab?: chrome.tabs.Tab,
): Promise<void> {
  const menuId = String(info.menuItemId);
  if (menuId === CONTEXT_MENU_IDS.LOCK_VAULT) {
    await engine.lock();
    return;
  }
  if (menuId === CONTEXT_MENU_IDS.FILL_BEST) {
    await autofillBestMatchOnTab(engine, tab);
    return;
  }
  if (menuId === CONTEXT_MENU_IDS.GEN_AND_FILL) {
    if (!tab?.id) return;
    const password = await engine.generatePassword();
    await sendCommandToTab(tab.id, {
      type: 'BG_CMD_FILL_GENERATED_PASSWORD',
      password,
    });
    return;
  }
  if (menuId === CONTEXT_MENU_IDS.GEN_AND_COPY) {
    const snap = await engine.buildStateSnapshot();
    const clearSecs = snap.preferences.clipboardClearSeconds;
    const password = await engine.generatePassword();

    // FIN-02: 优先通过后台 Offscreen / 背景页直接写入并托管 SHA-256 自动清理（不向网页泄露明文）
    const bgCopy = await engine.copyTextWithAutoClear(password, '强密码', clearSecs);
    if (bgCopy.written) {
      if (tab?.id) {
        await sendCommandToTab(tab.id, {
          type: 'BG_CMD_COPY_TEXT',
          text: '',
          label: clearSecs > 0 ? `强密码（${clearSecs} 秒后自动清空）` : '强密码',
          clearSeconds: clearSecs,
        });
      }
      return;
    }

    // 若后台无直接写入能力（例如部分受限 Firefox 上下文），降级由活跃标签页写入并统一由后台托管 SHA-256 清理
    if (!tab?.id) return;
    const sent = await sendCommandToTab(tab.id, {
      type: 'BG_CMD_COPY_TEXT',
      text: password,
      label: '强密码',
      clearSeconds: clearSecs,
    });
    if (sent && clearSecs > 0) {
      await engine.scheduleClipboardClear({
        digestHex: bgCopy.digestHex,
        clearSeconds: clearSecs,
        label: '强密码',
      });
    }
  }
}
