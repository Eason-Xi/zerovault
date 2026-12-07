/**
 * 跨平台宿主适配器接口
 *
 * - Web PWA：由 createWebPlatformAdapter() 实现（Browser Clipboard API / <a download> / <input type="file">）
 * - Tauri v2 Desktop：可注入原生剪贴板、系统浏览器打开、原生文件对话框与 macOS 本机解锁
 * - Chrome MV3 Extension：可注入 chrome.tabs.create 等扩展能力
 */
export interface PlatformAdapter {
  /** 平台标识（上报给服务端 devices.platform，例如 "web" | "desktop" | "extension"） */
  platform: string;
  /** 默认设备名称 */
  deviceName: string;
  /** 写入系统剪贴板 */
  clipboardWrite(text: string): Promise<void>;
  /** 在外部浏览器打开网址（实现层需校验协议安全） */
  openExternalUrl(url: string): Promise<void>;
  /** 导出保存文本文件 */
  saveTextFile(options: {
    filename: string;
    content: string;
    mimeType?: string;
  }): Promise<void>;
  /** 打开文件选择器并读取文本内容（取消返回 null） */
  pickTextFile(options?: { accept?: string }): Promise<{
    name: string;
    content: string;
  } | null>;
  localUnlock?: LocalUnlockAdapter;
}

export type LocalUnlockMethod = 'touch_id' | 'pin';

export interface LocalUnlockAdapter {
  status(): Promise<{
    touchConfigured: boolean;
    touchState: 'ready' | 'signing' | 'unavailable' | 'reenroll' | 'retry';
    pinConfigured: boolean;
    pinAvailable: boolean;
  }>;
  enable(method: LocalUnlockMethod, masterPassword: string, pin?: string, confirmation?: string): Promise<void>;
  disable(method: LocalUnlockMethod, masterPassword?: string): Promise<void>;
  unlock(method: LocalUnlockMethod, pin?: string): Promise<void>;
}

function detectWebDeviceName(): string {
  if (typeof navigator === 'undefined') {
    return 'Web Browser';
  }
  const ua = navigator.userAgent;
  if (/Edg\//.test(ua)) return 'Edge 浏览器';
  if (/Chrome\//.test(ua)) return 'Chrome 浏览器';
  if (/Firefox\//.test(ua)) return 'Firefox 浏览器';
  if (/Safari\//.test(ua) && !/Chrome\//.test(ua)) return 'Safari 浏览器';
  return 'Web 浏览器';
}

export function isSafeHttpUrl(rawUrl: string): string | null {
  const trimmed = rawUrl.trim();
  if (!trimmed) return null;
  const candidate = trimmed.includes('://') ? trimmed : `https://${trimmed}`;
  try {
    const parsed = new URL(candidate);
    if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
      return parsed.toString();
    }
    return null;
  } catch {
    return null;
  }
}

export function createWebPlatformAdapter(
  overrides: Partial<PlatformAdapter> = {},
): PlatformAdapter {
  return {
    platform: 'web',
    deviceName: detectWebDeviceName(),
    async clipboardWrite(text: string) {
      if (typeof navigator !== 'undefined' && navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(text);
        return;
      }
      if (typeof document !== 'undefined') {
        const textarea = document.createElement('textarea');
        textarea.value = text;
        textarea.style.position = 'fixed';
        textarea.style.opacity = '0';
        document.body.appendChild(textarea);
        textarea.focus();
        textarea.select();
        document.execCommand('copy');
        document.body.removeChild(textarea);
      }
    },
    async openExternalUrl(url: string) {
      const safe = isSafeHttpUrl(url);
      if (!safe) {
        throw new Error('仅支持打开 http:// 或 https:// 协议的链接');
      }
      if (typeof window !== 'undefined') {
        window.open(safe, '_blank', 'noopener,noreferrer');
      }
    },
    async saveTextFile({ filename, content, mimeType = 'text/plain;charset=utf-8' }) {
      if (typeof document === 'undefined') return;
      const blob = new Blob([content], { type: mimeType });
      const objectUrl = URL.createObjectURL(blob);
      const anchor = document.createElement('a');
      anchor.href = objectUrl;
      anchor.download = filename;
      anchor.rel = 'noopener';
      document.body.appendChild(anchor);
      anchor.click();
      document.body.removeChild(anchor);
      setTimeout(() => URL.revokeObjectURL(objectUrl), 1000);
    },
    async pickTextFile(options) {
      if (typeof document === 'undefined') return null;
      return new Promise((resolve, reject) => {
        const input = document.createElement('input');
        input.type = 'file';
        if (options?.accept) {
          input.accept = options.accept;
        }
        input.style.display = 'none';
        let settled = false;
        const cleanup = () => {
          window.removeEventListener('focus', onFocus);
          if (input.parentNode) {
            input.parentNode.removeChild(input);
          }
        };
        const onFocus = () => {
          setTimeout(() => {
            if (!settled && (!input.files || input.files.length === 0)) {
              settled = true;
              cleanup();
              resolve(null);
            }
          }, 350);
        };
        input.onchange = async () => {
          if (settled) return;
          settled = true;
          const file = input.files?.[0];
          cleanup();
          if (!file) {
            resolve(null);
            return;
          }
          try {
            const content = await file.text();
            resolve({ name: file.name, content });
          } catch (err) {
            reject(err);
          }
        };
        window.addEventListener('focus', onFocus, { once: true });
        document.body.appendChild(input);
        input.click();
      });
    },
    ...overrides,
  };
}
