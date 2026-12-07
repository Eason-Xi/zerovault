/** 本地持久化存储键（chrome.storage.local，严禁存明文主密码或 VaultKey） */
export const STORAGE_KEYS = {
  SERVER_URL: 'zv:serverUrl',
  ACCOUNT: 'zv:account',
  PREFERENCES: 'zv:preferences',
  RECORDS: 'zv:records',
  PENDING_OPS: 'zv:pendingOps',
  CONFLICTS: 'zv:conflicts',
  EXT_PREFERENCES: 'zv:extPreferences',
} as const;

/** 受限会话内存存储键（chrome.storage.session，TRUSTED_CONTEXTS） */
export const SESSION_STORAGE_KEY = 'zv:session:state';
export const SESSION_CLIPBOARD_KEY = 'zv:session:clipboard';

/** Service Worker 闹钟名称 */
export const ALARM_AUTO_LOCK = 'zv:auto-lock';
export const ALARM_PERIODIC_SYNC = 'zv:periodic-sync';
export const ALARM_CLIPBOARD_CLEAR = 'zv:clipboard-clear';

/** 周期性后台增量同步间隔（分钟） */
export const PERIODIC_SYNC_INTERVAL_MINUTES = 5;

/** 右键菜单标识 */
export const CONTEXT_MENU_IDS = {
  ROOT: 'zv:ctx:root',
  FILL_BEST: 'zv:ctx:fill-best',
  GEN_AND_FILL: 'zv:ctx:gen-fill',
  GEN_AND_COPY: 'zv:ctx:gen-copy',
  LOCK_VAULT: 'zv:ctx:lock',
} as const;

/** 扩展快捷键命令标识（与 manifest.json commands 保持一致） */
export const COMMAND_IDS = {
  AUTOFILL_ACTIVE: 'autofill-active',
  LOCK_VAULT: 'lock-vault',
} as const;

/** Offscreen 剪贴板文档相对路径（仅 Chromium 使用） */
export const OFFSCREEN_DOCUMENT_PATH = 'offscreen.html';

/** 支持在构建期通过 VITE_DEFAULT_SERVER_URL 注入默认服务端地址 */
function resolveDefaultServerUrl(): string {
  const injected =
    typeof import.meta !== 'undefined'
      ? (import.meta as { env?: Record<string, string | undefined> }).env
          ?.VITE_DEFAULT_SERVER_URL
      : undefined;
  const trimmed = typeof injected === 'string' ? injected.trim().replace(/\/+$/, '') : '';
  return trimmed || 'http://127.0.0.1:8080';
}

export const DEFAULT_SERVER_URL = resolveDefaultServerUrl();

/** 浏览器扩展专属偏好设置 */
export interface ExtensionPreferences {
  /** 是否在网页输入框右侧展示 ZeroVault 内联触发图标 */
  enableInlineAutofill: boolean;
  /** 用户提交登录或改密表单后是否提示保存/更新凭据 */
  enableSavePrompt: boolean;
  /** 排除自动填充与保存提示的域名黑名单（小写规范化域名） */
  excludedDomains: string[];
  /** 用户显式确认明文 HTTP 风险的非回环服务端 Origin（切回 HTTPS 或退出登录时自动清除） */
  confirmedInsecureServerOrigin?: string | null;
}

export const DEFAULT_EXTENSION_PREFERENCES: ExtensionPreferences = {
  enableInlineAutofill: true,
  enableSavePrompt: true,
  excludedDomains: [],
  confirmedInsecureServerOrigin: null,
};
