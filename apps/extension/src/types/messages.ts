import type {
  AccountMeta,
  ClientPreferences,
  CreateItemInput,
  HealthResponse,
  PassphraseOptions,
  PassphraseResult,
  PasswordOptions,
  SyncRunResult,
  SyncStatus,
  TotpCode,
  UpdateItemPatch,
  VaultItem,
  VaultSessionStatus,
} from '@zerovault/client';
import type { ExtensionPreferences } from '../shared/constants.js';

/** 对外展示的安全账户摘要（不含 token 与 wrap key 等敏感字段） */
export interface PublicAccountSummary {
  serverUrl: string;
  userId: string;
  email: string;
  deviceId: string;
  lastSyncedRevision: number;
}

/** 仅供 Content Script 内联提示浮层使用的最小摘要（严禁含密码或 TOTP 密钥！） */
export interface InlineCredentialSummary {
  id: string;
  name: string;
  username: string;
}

/** 当前活动标签页的上下文描述 */
export interface ActiveTabContext {
  tabId: number | null;
  url: string;
  title: string;
  host: string;
  scheme: string;
  fillable: boolean;
  excluded: boolean;
  blockReason?: string;
}

/** 后台剪贴板自动清理状态快照（绝不含明文与摘要） */
export interface ClipboardStatusSnapshot {
  active: boolean;
  label: string;
  clearAt: number;
  totalSeconds: number;
}

/** Popup 与 Options 使用的完整状态快照 */
export interface ExtensionStateSnapshot {
  status: VaultSessionStatus;
  serverUrl: string;
  account: PublicAccountSummary | null;
  preferences: ClientPreferences;
  extPreferences: ExtensionPreferences;
  syncStatus: SyncStatus;
  activeTab: ActiveTabContext;
  matchingItems: VaultItem[];
  items: VaultItem[];
  sessionNotice: string | null;
  pendingClipboardClear?: boolean;
  clipboard?: ClipboardStatusSnapshot | null;
}

/** Content Script 查询当前页内联上下文结果 */
export interface ContentPageContext {
  status: VaultSessionStatus;
  excluded: boolean;
  enableInlineAutofill: boolean;
  enableSavePrompt: boolean;
  host: string;
  fillable: boolean;
  matches: InlineCredentialSummary[];
}

/** 填充单条凭据负载（FIN-03: expectedOrigin 必填，用于防跨源导航 TOCTOU） */
export interface FillCredentialPayload {
  id: string;
  username: string;
  password: string;
  totpCode?: string;
  expectedOrigin: string;
}

/** 提交表单后的保存/更新决策 */
export interface FormSubmissionDecision {
  action: 'none' | 'create' | 'update';
  host: string;
  existingItemId?: string;
  existingItemName?: string;
}

/** 受信任扩展页（Popup / Options / Offscreen）发送给 Service Worker 的消息 */
export type ExtensionPageRequest =
  | { type: 'EXT_GET_STATE' }
  | { type: 'EXT_CHECK_HEALTH'; serverUrl: string; allowInsecureHttp?: boolean }
  | { type: 'EXT_SET_SERVER_URL'; serverUrl: string; allowInsecureHttp?: boolean }
  | {
      type: 'EXT_LOGIN';
      serverUrl: string;
      email: string;
      masterPassword: string;
      allowInsecureHttp?: boolean;
    }
  | {
      type: 'EXT_REGISTER';
      serverUrl: string;
      email: string;
      masterPassword: string;
      registrationCode?: string;
      allowInsecureHttp?: boolean;
    }
  | { type: 'EXT_UNLOCK'; masterPassword: string }
  | { type: 'EXT_LOCK' }
  | { type: 'EXT_LOGOUT' }
  | { type: 'EXT_SYNC_NOW' }
  | { type: 'EXT_CREATE_ITEM'; input: CreateItemInput }
  | { type: 'EXT_UPDATE_ITEM'; id: string; patch: UpdateItemPatch }
  | { type: 'EXT_DELETE_ITEM'; id: string }
  | { type: 'EXT_GENERATE_PASSWORD'; options?: Partial<PasswordOptions> }
  | { type: 'EXT_GENERATE_PASSPHRASE'; options?: Partial<PassphraseOptions> }
  | { type: 'EXT_GENERATE_TOTP'; input: string; unixSecs?: number }
  | {
      type: 'EXT_UPDATE_PREFERENCES';
      preferences?: Partial<ClientPreferences>;
      extPreferences?: Partial<ExtensionPreferences>;
    }
  | { type: 'EXT_FILL_ACTIVE_TAB'; tabId: number; itemId: string }
  | { type: 'EXT_FILL_GENERATED_PASSWORD'; tabId: number; password: string }
  | {
      type: 'EXT_SCHEDULE_CLIPBOARD_CLEAR';
      clearSeconds: number;
      digestHex: string;
      label?: string;
    }
  | { type: 'EXT_CLEAR_CLIPBOARD_NOW' }
  | { type: 'EXT_ACK_CLIPBOARD_CLEARED' }
  | {
      type: 'EXT_OFFSCREEN_CLIPBOARD_CLEARED';
      digestHex: string;
      cleared: boolean;
      matched: boolean;
    }
  | { type: 'EXT_TOUCH_ACTIVITY' };

/** Content Script 发送给 Service Worker 的最小权限消息（严禁携带 URL/hostname 信任源） */
export type ContentScriptRequest =
  | { type: 'CS_GET_PAGE_CONTEXT' }
  | { type: 'CS_REQUEST_FILL_CREDENTIAL'; itemId: string }
  | { type: 'CS_NOTIFY_FORM_SUBMITTED'; username: string; password: string }
  | {
      type: 'CS_COMMIT_SAVE_CREDENTIAL';
      mode: 'create' | 'update';
      existingItemId?: string;
      name?: string;
      username: string;
      password: string;
    }
  | { type: 'CS_ADD_EXCLUDED_DOMAIN' };

export type BackgroundRequestMessage = ExtensionPageRequest | ContentScriptRequest;

/** Background -> Content Script 主动下发的指令 */
export type BackgroundToContentCommand =
  | {
      type: 'BG_CMD_FILL_CREDENTIAL';
      payload: FillCredentialPayload;
    }
  | {
      type: 'BG_CMD_FILL_GENERATED_PASSWORD';
      password: string;
    }
  | {
      type: 'BG_CMD_COPY_TEXT';
      text: string;
      label: string;
      clearSeconds?: number;
    }
  | {
      type: 'BG_CMD_CLEAR_CLIPBOARD';
    }
  | {
      type: 'BG_CMD_STATE_CHANGED';
    };

/** Service Worker -> Offscreen Document 内部受信任指令（仅 Chromium 使用） */
export type OffscreenClipboardCommand =
  | {
      target: 'zv-offscreen';
      type: 'OFFSCREEN_WRITE_CLIPBOARD';
      text: string;
    }
  | {
      target: 'zv-offscreen';
      type: 'OFFSCREEN_CLEAR_CLIPBOARD_IF_MATCH';
      expectedDigestHex: string;
    }
  | {
      target: 'zv-offscreen';
      type: 'OFFSCREEN_SCHEDULE_CLIPBOARD_CLEAR';
      expectedDigestHex: string;
      delayMs: number;
    }
  | {
      target: 'zv-offscreen';
      type: 'OFFSCREEN_CANCEL_CLIPBOARD_CLEAR';
    };

export interface OffscreenClipboardResponse {
  ok: boolean;
  cleared?: boolean;
  matched?: boolean;
  unreadable?: boolean;
  written?: boolean;
}

export type RpcResponse<T = unknown> =
  | { ok: true; data: T }
  | { ok: false; code: string; error: string };

export interface RegisterExtensionResult {
  recoveryKeyFormatted: string;
}

export type ExtensionMessageResultMap = {
  EXT_GET_STATE: ExtensionStateSnapshot;
  EXT_CHECK_HEALTH: HealthResponse;
  EXT_SET_SERVER_URL: { serverUrl: string };
  EXT_LOGIN: ExtensionStateSnapshot;
  EXT_REGISTER: { state: ExtensionStateSnapshot; recoveryKeyFormatted: string };
  EXT_UNLOCK: ExtensionStateSnapshot;
  EXT_LOCK: ExtensionStateSnapshot;
  EXT_LOGOUT: ExtensionStateSnapshot;
  EXT_SYNC_NOW: { result: SyncRunResult; state: ExtensionStateSnapshot };
  EXT_CREATE_ITEM: { item: VaultItem; state: ExtensionStateSnapshot };
  EXT_UPDATE_ITEM: { item: VaultItem; state: ExtensionStateSnapshot };
  EXT_DELETE_ITEM: ExtensionStateSnapshot;
  EXT_GENERATE_PASSWORD: { password: string };
  EXT_GENERATE_PASSPHRASE: PassphraseResult;
  EXT_GENERATE_TOTP: TotpCode;
  EXT_UPDATE_PREFERENCES: ExtensionStateSnapshot;
  EXT_FILL_ACTIVE_TAB: { filled: boolean };
  EXT_FILL_GENERATED_PASSWORD: { filled: boolean };
  EXT_SCHEDULE_CLIPBOARD_CLEAR: { scheduled: boolean; clipboard: ClipboardStatusSnapshot | null };
  EXT_CLEAR_CLIPBOARD_NOW: { cleared: boolean; matched: boolean };
  EXT_ACK_CLIPBOARD_CLEARED: { cleared: boolean };
  EXT_OFFSCREEN_CLIPBOARD_CLEARED: { ok: true };
  EXT_TOUCH_ACTIVITY: { ok: true };
  CS_GET_PAGE_CONTEXT: ContentPageContext;
  CS_REQUEST_FILL_CREDENTIAL: FillCredentialPayload;
  CS_NOTIFY_FORM_SUBMITTED: FormSubmissionDecision;
  CS_COMMIT_SAVE_CREDENTIAL: { saved: boolean; itemId: string };
  CS_ADD_EXCLUDED_DOMAIN: { domain: string; excludedDomains: string[] };
};

export function toPublicAccountSummary(account: AccountMeta | null): PublicAccountSummary | null {
  if (!account) return null;
  return {
    serverUrl: account.serverUrl,
    userId: account.userId,
    email: account.email,
    deviceId: account.deviceId,
    lastSyncedRevision: account.lastSyncedRevision,
  };
}
