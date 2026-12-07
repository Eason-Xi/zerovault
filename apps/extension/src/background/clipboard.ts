import {
  constantTimeEqualHex,
  isValidSha256Hex,
  sha256Hex,
} from '../shared/clipboard-crypto.js';
import {
  ALARM_CLIPBOARD_CLEAR,
  OFFSCREEN_DOCUMENT_PATH,
} from '../shared/constants.js';
import type {
  ClipboardStatusSnapshot,
  OffscreenClipboardCommand,
  OffscreenClipboardResponse,
} from '../types/messages.js';
import type { SessionClipboardState, SessionVaultKeyStore } from './storage.js';

export interface ClipboardAlarmsAdapter {
  create(name: string, info: chrome.alarms.AlarmCreateInfo): Promise<void> | void;
  clear(name: string): Promise<boolean> | boolean;
}

export interface ClipboardClearOutcome {
  /** 是否执行了清空覆写（或确认用户已改为其他内容，因此无需继续等待） */
  done: boolean;
  /** 是否实际覆写清空了剪贴板 */
  cleared: boolean;
  /** 当前剪贴板内容是否与记录的 SHA-256 摘要一致 */
  matched: boolean;
  /** 当前上下文是否无法读取/操作剪贴板 */
  unreadable?: boolean;
}

/**
 * 剪贴板底层执行驱动接口（Chromium Offscreen / Firefox 直接背景页 / 单测 Mock）
 */
export interface ClipboardDriver {
  readonly mode: 'offscreen' | 'direct';
  writeText(text: string): Promise<boolean>;
  clearIfDigestMatches(expectedDigestHex: string): Promise<ClipboardClearOutcome>;
  /** 仅 Offscreen 驱动提供：在 Offscreen 文档内托管精确短延时（15s/30s/60s）定时清理 */
  scheduleOffscreenTimer?(expectedDigestHex: string, delayMs: number): Promise<boolean>;
  cancelOffscreenTimer?(): Promise<void>;
  closeIfIdle?(): Promise<void>;
}

/**
 * 判断当前运行环境是否具备 Chromium Offscreen Document 能力
 */
export function hasChromiumOffscreenApi(): boolean {
  return (
    typeof chrome !== 'undefined' &&
    typeof chrome.offscreen?.createDocument === 'function' &&
    typeof chrome.offscreen?.closeDocument === 'function'
  );
}

/**
 * Chromium Offscreen Document 剪贴板驱动：
 * - 通过 chrome.offscreen.createDocument(reasons: ['CLIPBOARD']) 在无 Popup 焦点时可靠读写剪贴板；
 * - 清理完毕立即关闭 Offscreen 文档释放内存；
 * - 对并发 createDocument 加单飞锁防竞争报错。
 */
export function createOffscreenClipboardDriver(): ClipboardDriver {
  let creatingPromise: Promise<void> | null = null;

  async function hasOffscreenDocument(): Promise<boolean> {
    if (typeof chrome === 'undefined') return false;
    const offscreenUrl = chrome.runtime.getURL(OFFSCREEN_DOCUMENT_PATH);
    if (typeof chrome.runtime.getContexts === 'function') {
      try {
        const contexts = await chrome.runtime.getContexts({
          contextTypes: ['OFFSCREEN_DOCUMENT'],
          documentUrls: [offscreenUrl],
        });
        return contexts.length > 0;
      } catch {
        // 回退至 hasDocument
      }
    }
    if (typeof chrome.offscreen?.hasDocument === 'function') {
      try {
        return await chrome.offscreen.hasDocument();
      } catch {
        return false;
      }
    }
    return false;
  }

  async function ensureOffscreenDocument(): Promise<boolean> {
    if (!hasChromiumOffscreenApi()) {
      return false;
    }
    if (await hasOffscreenDocument()) {
      return true;
    }
    if (creatingPromise) {
      await creatingPromise;
      return true;
    }
    creatingPromise = chrome.offscreen
      .createDocument({
        url: OFFSCREEN_DOCUMENT_PATH,
        reasons: ['CLIPBOARD'],
        justification: '在后台按 SHA-256 摘要比对并定时自动清空剪贴板中的敏感凭据',
      })
      .catch((err) => {
        // 并发竞态下若文档已存在则视作成功
        const msg = err instanceof Error ? err.message : String(err);
        if (!/single offscreen document/i.test(msg)) {
          throw err;
        }
      })
      .finally(() => {
        creatingPromise = null;
      });
    try {
      await creatingPromise;
      return true;
    } catch {
      return false;
    }
  }

  async function closeOffscreenDocument(): Promise<void> {
    if (!hasChromiumOffscreenApi()) return;
    try {
      if (await hasOffscreenDocument()) {
        await chrome.offscreen.closeDocument();
      }
    } catch {
      // 忽略文档已关闭的瞬时错误
    }
  }

  async function sendToOffscreen(
    command: OffscreenClipboardCommand,
  ): Promise<OffscreenClipboardResponse | null> {
    const ready = await ensureOffscreenDocument();
    if (!ready) return null;
    try {
      const resp = (await chrome.runtime.sendMessage<
        OffscreenClipboardCommand,
        OffscreenClipboardResponse
      >(command)) as OffscreenClipboardResponse | undefined;
      return resp ?? null;
    } catch {
      return null;
    }
  }

  return {
    mode: 'offscreen',

    async writeText(text: string): Promise<boolean> {
      const resp = await sendToOffscreen({
        target: 'zv-offscreen',
        type: 'OFFSCREEN_WRITE_CLIPBOARD',
        text,
      });
      return Boolean(resp?.ok && resp.written);
    },

    async clearIfDigestMatches(expectedDigestHex: string): Promise<ClipboardClearOutcome> {
      const resp = await sendToOffscreen({
        target: 'zv-offscreen',
        type: 'OFFSCREEN_CLEAR_CLIPBOARD_IF_MATCH',
        expectedDigestHex,
      });
      await closeOffscreenDocument();
      if (!resp || !resp.ok) {
        return { done: false, cleared: false, matched: false, unreadable: true };
      }
      if (resp.unreadable) {
        return { done: false, cleared: false, matched: false, unreadable: true };
      }
      const matched = Boolean(resp.matched);
      const cleared = Boolean(resp.cleared);
      return {
        // 若内容已不匹配（用户复制了其他新文本），绝不误清且任务视作已完成
        done: !matched || cleared,
        cleared,
        matched,
      };
    },

    async scheduleOffscreenTimer(
      expectedDigestHex: string,
      delayMs: number,
    ): Promise<boolean> {
      const resp = await sendToOffscreen({
        target: 'zv-offscreen',
        type: 'OFFSCREEN_SCHEDULE_CLIPBOARD_CLEAR',
        expectedDigestHex,
        delayMs,
      });
      return Boolean(resp?.ok);
    },

    async cancelOffscreenTimer(): Promise<void> {
      if (await hasOffscreenDocument()) {
        await sendToOffscreen({
          target: 'zv-offscreen',
          type: 'OFFSCREEN_CANCEL_CLIPBOARD_CLEAR',
        });
        await closeOffscreenDocument();
      }
    },

    async closeIfIdle(): Promise<void> {
      await closeOffscreenDocument();
    },
  };
}

/**
 * Firefox / 无 Offscreen 环境兼容驱动：
 * - 利用背景脚本环境的 navigator.clipboard.readText/writeText 执行 SHA-256 常量时间比对；
 * - 仅在摘要完全匹配时清空，绝不误清用户后续复制的其他文本。
 */
export function createDirectClipboardDriver(clipboardOverride?: {
  readText?: () => Promise<string>;
  writeText?: (text: string) => Promise<void>;
}): ClipboardDriver {
  const getClipboard = () =>
    clipboardOverride ?? (typeof navigator !== 'undefined' ? navigator.clipboard : undefined);

  return {
    mode: 'direct',

    async writeText(text: string): Promise<boolean> {
      const clip = getClipboard();
      if (!clip?.writeText) return false;
      try {
        await clip.writeText(text);
        return true;
      } catch {
        return false;
      }
    },

    async clearIfDigestMatches(expectedDigestHex: string): Promise<ClipboardClearOutcome> {
      const clip = getClipboard();
      if (!clip?.readText || !clip?.writeText) {
        return { done: false, cleared: false, matched: false, unreadable: true };
      }
      let currentText: string;
      try {
        currentText = await clip.readText();
      } catch {
        return { done: false, cleared: false, matched: false, unreadable: true };
      }
      const currentDigest = await sha256Hex(currentText);
      const matched = constantTimeEqualHex(currentDigest, expectedDigestHex);
      if (!matched) {
        // 用户已经复制了其他文本，绝不误清
        return { done: true, cleared: false, matched: false };
      }
      try {
        await clip.writeText('');
        return { done: true, cleared: true, matched: true };
      } catch {
        return { done: false, cleared: false, matched: true, unreadable: true };
      }
    },
  };
}

export interface BackgroundClipboardManagerOptions {
  sessionStore: SessionVaultKeyStore;
  alarms: ClipboardAlarmsAdapter;
  driver?: ClipboardDriver;
  nowFn?: () => number;
  setTimeoutFn?: (fn: () => void, ms: number) => ReturnType<typeof setTimeout>;
  clearTimeoutFn?: (id: ReturnType<typeof setTimeout>) => void;
}

/**
 * 统一后台剪贴板安全清理管理器（FIN-02）
 *
 * - 内存与受限 TRUSTED_CONTEXTS 的 chrome.storage.session 仅保存 SHA-256 摘要和过期时间；
 * - 同时调度 chrome.alarms（防 Service Worker 休眠）与精确短延时定时器（Offscreen / Firefox 背景页）；
 * - 到期、lock()、logout() 或手动清空时均执行 SHA-256 常量时间比对，仅内容匹配时覆写清空。
 */
export class BackgroundClipboardManager {
  private readonly sessionStore: SessionVaultKeyStore;
  private readonly alarms: ClipboardAlarmsAdapter;
  private readonly driver: ClipboardDriver;
  private readonly nowFn: () => number;
  private readonly setTimeoutFn: (fn: () => void, ms: number) => ReturnType<typeof setTimeout>;
  private readonly clearTimeoutFn: (id: ReturnType<typeof setTimeout>) => void;

  private activeState: SessionClipboardState | null = null;
  private localTimer: ReturnType<typeof setTimeout> | null = null;
  private pendingRetry = false;

  constructor(options: BackgroundClipboardManagerOptions) {
    this.sessionStore = options.sessionStore;
    this.alarms = options.alarms;
    this.driver =
      options.driver ??
      (hasChromiumOffscreenApi()
        ? createOffscreenClipboardDriver()
        : createDirectClipboardDriver());
    this.nowFn = options.nowFn ?? (() => Date.now());
    this.setTimeoutFn =
      options.setTimeoutFn ?? ((fn, ms) => globalThis.setTimeout(fn, ms));
    this.clearTimeoutFn =
      options.clearTimeoutFn ?? ((id) => globalThis.clearTimeout(id));
  }

  private clearLocalTimer(): void {
    if (this.localTimer !== null) {
      this.clearTimeoutFn(this.localTimer);
      this.localTimer = null;
    }
  }

  /** 测试与状态查询辅助 */
  getActiveState(): SessionClipboardState | null {
    return this.activeState ? { ...this.activeState } : null;
  }

  hasPendingRetry(): boolean {
    return this.pendingRetry;
  }

  getStatusSnapshot(): ClipboardStatusSnapshot | null {
    if (!this.activeState) {
      return null;
    }
    const now = this.nowFn();
    if (now >= this.activeState.clearAt) {
      return null;
    }
    return {
      active: true,
      label: this.activeState.label,
      clearAt: this.activeState.clearAt,
      totalSeconds: this.activeState.totalSeconds,
    };
  }

  /**
   * Service Worker 唤醒初始化：从受限 session 存储恢复摘要，已过期则立即校验清理，未过期则续接定时器
   */
  async initialize(): Promise<void> {
    const saved = await this.sessionStore.loadClipboardState();
    if (!saved) {
      this.activeState = null;
      this.pendingRetry = false;
      return;
    }
    this.activeState = saved;
    const remainingMs = saved.clearAt - this.nowFn();
    if (remainingMs <= 0) {
      await this.clearIfMatchesNow();
    } else {
      await this.scheduleTimers(saved.digestHex, saved.clearAt, remainingMs);
    }
  }

  private async scheduleTimers(
    digestHex: string,
    clearAt: number,
    delayMs: number,
  ): Promise<void> {
    this.clearLocalTimer();
    await this.alarms.create(ALARM_CLIPBOARD_CLEAR, { when: clearAt });

    if (this.driver.mode === 'offscreen' && this.driver.scheduleOffscreenTimer) {
      await this.driver.scheduleOffscreenTimer(digestHex, delayMs);
      return;
    }

    // Firefox 背景脚本或无 Offscreen 环境：托管背景定时器以支持 15s/30s 短延时
    this.localTimer = this.setTimeoutFn(() => {
      this.localTimer = null;
      void this.clearIfMatchesNow();
    }, delayMs);
  }

  /**
   * 登记已复制敏感内容的 SHA-256 摘要并启动后台清理任务（Popup / AuthView / 右键均走此统一入口）
   */
  async scheduleByDigest(params: {
    digestHex: string;
    clearSeconds: number;
    label?: string;
  }): Promise<ClipboardStatusSnapshot | null> {
    if (!Number.isFinite(params.clearSeconds) || params.clearSeconds <= 0) {
      await this.resetStateAndClose();
      return null;
    }
    const normalizedDigest = params.digestHex.trim().toLowerCase();
    if (!isValidSha256Hex(normalizedDigest)) {
      throw new Error('无效的剪贴板摘要格式');
    }

    const totalSeconds = Math.max(1, Math.trunc(params.clearSeconds));
    const delayMs = totalSeconds * 1000;
    const clearAt = this.nowFn() + delayMs;
    const state: SessionClipboardState = {
      digestHex: normalizedDigest,
      clearAt,
      totalSeconds,
      label: params.label?.trim() || '敏感内容',
    };

    this.activeState = state;
    this.pendingRetry = false;
    await this.sessionStore.saveClipboardState(state);
    await this.scheduleTimers(state.digestHex, state.clearAt, delayMs);
    return this.getStatusSnapshot();
  }

  /**
   * 由后台直接写入剪贴板并自动登记 SHA-256 定时清理（用于右键生成并复制等场景）
   */
  async copyText(
    text: string,
    options: { clearSeconds: number; label?: string },
  ): Promise<{ written: boolean; digestHex: string; snapshot: ClipboardStatusSnapshot | null }> {
    const digestHex = await sha256Hex(text);
    const written = await this.driver.writeText(text);
    if (!written) {
      if (this.driver.mode === 'offscreen') {
        await this.driver.closeIfIdle?.();
      }
      return { written: false, digestHex, snapshot: null };
    }

    if (options.clearSeconds > 0) {
      const snapshot = await this.scheduleByDigest({
        digestHex,
        clearSeconds: options.clearSeconds,
        label: options.label,
      });
      return { written: true, digestHex, snapshot };
    }

    // 未开启自动清理时，Chromium 写入后立即关闭 Offscreen 文档释放资源
    if (this.driver.mode === 'offscreen') {
      await this.driver.closeIfIdle?.();
    }
    return { written: true, digestHex, snapshot: null };
  }

  /**
   * 立即执行 SHA-256 常量时间比对清理（到期 / lock() / logout() / 用户手动点击「立即清空」）
   */
  async clearIfMatchesNow(): Promise<ClipboardClearOutcome> {
    this.clearLocalTimer();
    await this.alarms.clear(ALARM_CLIPBOARD_CLEAR);

    const state = this.activeState ?? (await this.sessionStore.loadClipboardState());
    if (!state) {
      this.pendingRetry = false;
      await this.driver.closeIfIdle?.();
      return { done: true, cleared: false, matched: false };
    }

    const outcome = await this.driver.clearIfDigestMatches(state.digestHex);
    if (outcome.done) {
      this.activeState = null;
      this.pendingRetry = false;
      await this.sessionStore.clearClipboardState();
    } else {
      // 保留摘要以待下次有焦点上下文补清（仍绝不存明文）
      this.activeState = state;
      this.pendingRetry = true;
    }
    return outcome;
  }

  /**
   * 收到 Offscreen 文档定时清理完成回调：核对摘要一致后清空状态并及时关闭 Offscreen 文档
   */
  async handleOffscreenCleared(params: {
    digestHex: string;
    cleared: boolean;
    matched: boolean;
  }): Promise<void> {
    const current = this.activeState ?? (await this.sessionStore.loadClipboardState());
    if (
      current &&
      isValidSha256Hex(params.digestHex) &&
      !constantTimeEqualHex(current.digestHex, params.digestHex)
    ) {
      // 用户在旧定时器触发前复制了新的敏感内容，保留新任务不误关
      return;
    }

    this.clearLocalTimer();
    await this.alarms.clear(ALARM_CLIPBOARD_CLEAR);
    if (!params.matched || params.cleared) {
      this.activeState = null;
      this.pendingRetry = false;
      await this.sessionStore.clearClipboardState();
    } else {
      this.pendingRetry = true;
    }
    await this.driver.closeIfIdle?.();
  }

  /**
   * 外部受信任页（如 Popup 聚焦兜底）已完成清理后的确认回调
   */
  async acknowledgeCleared(): Promise<void> {
    await this.resetStateAndClose();
  }

  private async resetStateAndClose(): Promise<void> {
    this.clearLocalTimer();
    this.activeState = null;
    this.pendingRetry = false;
    await this.alarms.clear(ALARM_CLIPBOARD_CLEAR);
    await this.sessionStore.clearClipboardState();
    await this.driver.cancelOffscreenTimer?.();
    await this.driver.closeIfIdle?.();
  }
}
