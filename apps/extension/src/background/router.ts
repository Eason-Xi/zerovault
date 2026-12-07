import { formatErrorMessage } from '@zerovault/client';
import type {
  BackgroundRequestMessage,
  BackgroundToContentCommand,
  RpcResponse,
} from '../types/messages.js';
import { assertTrustedSender, resolveTrustedPageUrl } from './security.js';
import type { ExtensionVaultEngine } from './vault-engine.js';

export interface RouterDependencies {
  engine: ExtensionVaultEngine;
  getRuntimeId: () => string;
  getExtensionBaseUrl?: () => string;
  getActiveTab: () => Promise<{ tabId: number | null; url: string; title: string }>;
  getTabById: (tabId: number) => Promise<{ tabId: number; url: string; title: string } | null>;
  sendCommandToTab: (
    tabId: number,
    command: BackgroundToContentCommand,
  ) => Promise<boolean>;
}

const TRUSTED_EXT_MESSAGE_TYPES = new Set<string>([
  'EXT_GET_STATE',
  'EXT_CHECK_HEALTH',
  'EXT_SET_SERVER_URL',
  'EXT_LOGIN',
  'EXT_REGISTER',
  'EXT_UNLOCK',
  'EXT_LOCK',
  'EXT_LOGOUT',
  'EXT_SYNC_NOW',
  'EXT_CREATE_ITEM',
  'EXT_UPDATE_ITEM',
  'EXT_DELETE_ITEM',
  'EXT_GENERATE_PASSWORD',
  'EXT_GENERATE_PASSPHRASE',
  'EXT_GENERATE_TOTP',
  'EXT_UPDATE_PREFERENCES',
  'EXT_FILL_ACTIVE_TAB',
  'EXT_FILL_GENERATED_PASSWORD',
  'EXT_SCHEDULE_CLIPBOARD_CLEAR',
  'EXT_CLEAR_CLIPBOARD_NOW',
  'EXT_ACK_CLIPBOARD_CLEARED',
  'EXT_OFFSCREEN_CLIPBOARD_CLEARED',
  'EXT_TOUCH_ACTIVITY',
]);

function ok<T>(data: T): RpcResponse<T> {
  return { ok: true, data };
}

function fail(code: string, error: string): RpcResponse<never> {
  return { ok: false, code, error };
}

/**
 * 创建带严格安全守门器的消息路由器
 *
 * - 校验 sender.id === runtimeId
 * - 扩展页消息（EXT_*）拒绝 Content Script 调用
 * - 页面消息（CS_*）严禁信任 payload 中的 URL/hostname，强制使用 sender.tab.url 与同源帧校验
 */
export function createMessageRouter(deps: RouterDependencies) {
  const { engine } = deps;

  return async function handleMessage(
    rawMessage: unknown,
    sender: chrome.runtime.MessageSender,
  ): Promise<RpcResponse> {
    if (!rawMessage || typeof rawMessage !== 'object' || !('type' in rawMessage)) {
      return fail('INVALID_MESSAGE', '消息格式无效');
    }

    const msg = rawMessage as BackgroundRequestMessage;
    const isExtMsg = TRUSTED_EXT_MESSAGE_TYPES.has(msg.type);
    const senderCheck = assertTrustedSender(
      sender,
      deps.getRuntimeId(),
      isExtMsg,
      deps.getExtensionBaseUrl?.(),
    );
    if (!senderCheck.ok) {
      return fail(senderCheck.reason ?? 'FORBIDDEN_SENDER', '拒绝来自未受信任上下文的请求');
    }

    try {
      switch (msg.type) {
        case 'EXT_GET_STATE': {
          const activeTab = await deps.getActiveTab();
          return ok(await engine.buildStateSnapshot(activeTab));
        }

        case 'EXT_CHECK_HEALTH': {
          return ok(
            await engine.checkServerHealth(msg.serverUrl, {
              allowInsecureHttp: msg.allowInsecureHttp,
            }),
          );
        }

        case 'EXT_SET_SERVER_URL': {
          const serverUrl = await engine.setServerUrl(msg.serverUrl, {
            allowInsecureHttp: msg.allowInsecureHttp,
          });
          return ok({ serverUrl });
        }

        case 'EXT_LOGIN': {
          await engine.login({
            serverUrl: msg.serverUrl,
            email: msg.email,
            masterPassword: msg.masterPassword,
            allowInsecureHttp: msg.allowInsecureHttp,
          });
          const activeTab = await deps.getActiveTab();
          return ok(await engine.buildStateSnapshot(activeTab));
        }

        case 'EXT_REGISTER': {
          const reg = await engine.register({
            serverUrl: msg.serverUrl,
            email: msg.email,
            masterPassword: msg.masterPassword,
            registrationCode: msg.registrationCode,
            allowInsecureHttp: msg.allowInsecureHttp,
          });
          const activeTab = await deps.getActiveTab();
          const state = await engine.buildStateSnapshot(activeTab);
          return ok({ state, recoveryKeyFormatted: reg.recoveryKeyFormatted });
        }

        case 'EXT_UNLOCK': {
          await engine.unlock(msg.masterPassword);
          const activeTab = await deps.getActiveTab();
          return ok(await engine.buildStateSnapshot(activeTab));
        }

        case 'EXT_LOCK': {
          await engine.ensureReady();
          await engine.lock();
          const activeTab = await deps.getActiveTab();
          return ok(await engine.buildStateSnapshot(activeTab));
        }

        case 'EXT_LOGOUT': {
          await engine.logout();
          const activeTab = await deps.getActiveTab();
          return ok(await engine.buildStateSnapshot(activeTab));
        }

        case 'EXT_SYNC_NOW': {
          const result = await engine.syncNow();
          const activeTab = await deps.getActiveTab();
          const state = await engine.buildStateSnapshot(activeTab);
          return ok({ result, state });
        }

        case 'EXT_CREATE_ITEM': {
          const item = await engine.createItem(msg.input);
          const activeTab = await deps.getActiveTab();
          const state = await engine.buildStateSnapshot(activeTab);
          return ok({ item, state });
        }

        case 'EXT_UPDATE_ITEM': {
          const item = await engine.updateItem(msg.id, msg.patch);
          const activeTab = await deps.getActiveTab();
          const state = await engine.buildStateSnapshot(activeTab);
          return ok({ item, state });
        }

        case 'EXT_DELETE_ITEM': {
          await engine.softDeleteItem(msg.id);
          const activeTab = await deps.getActiveTab();
          return ok(await engine.buildStateSnapshot(activeTab));
        }

        case 'EXT_GENERATE_PASSWORD': {
          const password = await engine.generatePassword(msg.options);
          return ok({ password });
        }

        case 'EXT_GENERATE_PASSPHRASE': {
          return ok(await engine.generatePassphrase(msg.options));
        }

        case 'EXT_GENERATE_TOTP': {
          return ok(await engine.generateTotp(msg.input, msg.unixSecs));
        }

        case 'EXT_UPDATE_PREFERENCES': {
          await engine.updatePreferences({
            preferences: msg.preferences,
            extPreferences: msg.extPreferences,
          });
          const activeTab = await deps.getActiveTab();
          return ok(await engine.buildStateSnapshot(activeTab));
        }

        case 'EXT_FILL_ACTIVE_TAB': {
          const tab = await deps.getTabById(msg.tabId);
          if (!tab?.url) {
            return fail('TAB_NOT_FOUND', '目标标签页不可用或没有有效地址');
          }
          const payload = await engine.buildFillPayloadForUrl(tab.url, msg.itemId);
          const filled = await deps.sendCommandToTab(tab.tabId, {
            type: 'BG_CMD_FILL_CREDENTIAL',
            payload,
          });
          if (!filled) {
            return fail('CONTENT_UNREACHABLE', '当前页面未就绪或不支持自动填充，请刷新页面后重试');
          }
          return ok({ filled: true });
        }

        case 'EXT_FILL_GENERATED_PASSWORD': {
          const tab = await deps.getTabById(msg.tabId);
          if (!tab) {
            return fail('TAB_NOT_FOUND', '目标标签页不可用');
          }
          const filled = await deps.sendCommandToTab(tab.tabId, {
            type: 'BG_CMD_FILL_GENERATED_PASSWORD',
            password: msg.password,
          });
          if (!filled) {
            return fail('CONTENT_UNREACHABLE', '当前页面不支持直接填入，请先点击复制');
          }
          await engine.touchActivity();
          return ok({ filled: true });
        }

        case 'EXT_SCHEDULE_CLIPBOARD_CLEAR': {
          return ok(
            await engine.scheduleClipboardClear({
              clearSeconds: msg.clearSeconds,
              digestHex: msg.digestHex,
              label: msg.label,
            }),
          );
        }

        case 'EXT_CLEAR_CLIPBOARD_NOW': {
          const res = await engine.clearClipboardNow();
          return ok({ cleared: res.cleared, matched: res.matched });
        }

        case 'EXT_ACK_CLIPBOARD_CLEARED': {
          await engine.ackClipboardCleared();
          return ok({ cleared: true });
        }

        case 'EXT_OFFSCREEN_CLIPBOARD_CLEARED': {
          await engine.handleOffscreenClipboardCleared({
            digestHex: msg.digestHex,
            cleared: msg.cleared,
            matched: msg.matched,
          });
          return ok({ ok: true });
        }

        case 'EXT_TOUCH_ACTIVITY': {
          await engine.touchActivity();
          return ok({ ok: true });
        }

        // ==================== Content Script 最小权限接口 ====================

        case 'CS_GET_PAGE_CONTEXT': {
          const page = resolveTrustedPageUrl(sender, { requireTopFrame: true });
          if (!page.ok) {
            return ok({
              status: engine.getStatus(),
              excluded: false,
              enableInlineAutofill: false,
              enableSavePrompt: false,
              host: '',
              fillable: false,
              matches: [],
            });
          }
          return ok(await engine.getContentPageContext(page.url));
        }

        case 'CS_REQUEST_FILL_CREDENTIAL': {
          const page = resolveTrustedPageUrl(sender, { requireTopFrame: true });
          if (!page.ok) {
            return fail(page.reason, '拒绝在不安全上下文或跨源帧中自动填充凭据');
          }
          const payload = await engine.buildFillPayloadForUrl(page.url, msg.itemId);
          return ok(payload);
        }

        case 'CS_NOTIFY_FORM_SUBMITTED': {
          const page = resolveTrustedPageUrl(sender, { requireTopFrame: true });
          if (!page.ok) {
            return ok({ action: 'none', host: '' });
          }
          return ok(
            await engine.evaluateFormSubmission(page.url, msg.username, msg.password),
          );
        }

        case 'CS_COMMIT_SAVE_CREDENTIAL': {
          const page = resolveTrustedPageUrl(sender, { requireTopFrame: true });
          if (!page.ok) {
            return fail(page.reason, '拒绝在不安全上下文保存凭据');
          }
          const result = await engine.commitSavedCredentialFromPage(page.url, {
            mode: msg.mode,
            existingItemId: msg.existingItemId,
            name: msg.name,
            username: msg.username,
            password: msg.password,
          });
          return ok(result);
        }

        case 'CS_ADD_EXCLUDED_DOMAIN': {
          const page = resolveTrustedPageUrl(sender, { requireTopFrame: true });
          if (!page.ok) {
            return fail(page.reason, '当前页面地址不支持加入黑名单');
          }
          return ok(await engine.addExcludedDomainFromUrl(page.url));
        }

        default:
          return fail('UNKNOWN_MESSAGE', '未知消息类型');
      }
    } catch (err) {
      return fail('ACTION_FAILED', formatErrorMessage(err));
    }
  };
}
