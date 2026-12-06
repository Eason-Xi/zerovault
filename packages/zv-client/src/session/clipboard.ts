export interface ClipboardWriter {
  writeText(text: string): Promise<void>;
}

export interface ClipboardCountdownState {
  active: boolean;
  label: string | null;
  remainingSeconds: number;
  totalSeconds: number;
}

const defaultWriter: ClipboardWriter = {
  async writeText(text: string) {
    if (typeof navigator !== 'undefined' && navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(text);
    }
  },
};

/**
 * 剪贴板安全复制助手：支持复制后倒计时自动清空敏感内容
 */
export class SecureClipboard {
  private readonly writer: ClipboardWriter;
  private readonly onStateChange?: (state: ClipboardCountdownState) => void;
  private timer: ReturnType<typeof setInterval> | null = null;
  private state: ClipboardCountdownState = {
    active: false,
    label: null,
    remainingSeconds: 0,
    totalSeconds: 0,
  };

  constructor(options?: {
    writer?: ClipboardWriter;
    onStateChange?: (state: ClipboardCountdownState) => void;
  }) {
    this.writer = options?.writer ?? defaultWriter;
    this.onStateChange = options?.onStateChange;
  }

  getState(): ClipboardCountdownState {
    return { ...this.state };
  }

  private emit(next: ClipboardCountdownState): void {
    this.state = next;
    this.onStateChange?.(this.getState());
  }

  /**
   * 复制文本并根据 autoClearSeconds 启动倒计时自动清理（0 表示不自动清理）
   */
  async copy(
    text: string,
    options: { label?: string; autoClearSeconds?: number } = {},
  ): Promise<void> {
    await this.writer.writeText(text);
    this.stopTimerOnly();

    const total = Math.max(0, Math.floor(options.autoClearSeconds ?? 30));
    if (total === 0) {
      this.emit({
        active: false,
        label: null,
        remainingSeconds: 0,
        totalSeconds: 0,
      });
      return;
    }

    this.emit({
      active: true,
      label: options.label ?? null,
      remainingSeconds: total,
      totalSeconds: total,
    });

    this.timer = setInterval(() => {
      const nextRemaining = this.state.remainingSeconds - 1;
      if (nextRemaining <= 0) {
        void this.clearNow();
      } else {
        this.emit({
          ...this.state,
          remainingSeconds: nextRemaining,
        });
      }
    }, 1_000);
  }

  /** 立即清空剪贴板并终止倒计时 */
  async clearNow(): Promise<void> {
    const wasActive = this.state.active;
    this.stopTimerOnly();
    if (wasActive) {
      try {
        await this.writer.writeText('');
      } catch {
        // 部分浏览器在页面失焦时禁止写入剪贴板，忽略清理异常
      }
    }
    this.emit({
      active: false,
      label: null,
      remainingSeconds: 0,
      totalSeconds: 0,
    });
  }

  private stopTimerOnly(): void {
    if (this.timer !== null) {
      clearInterval(this.timer);
      this.timer = null;
    }
  }
}
