import { createWebPlatformAdapter, isSafeHttpUrl, type PlatformAdapter } from '@zerovault/ui';
import {
  clearClipboardIfMatching,
  extractDesktopError,
  getKeychainSecret,
  openExternalUrlNative,
  pickTextFileNative,
  saveTextFileNative,
  writeSecureClipboard,
} from '../desktop/native-bridge.js';

export interface TauriPlatformAdapterOptions {
  deviceName?: string;
  getClipboardClearSeconds: () => number;
  getKeychainUnlockAccount?: () => string | null;
  keychainAvailable?: boolean;
  keychainBackendLabel?: string;
}

function parseAcceptExtensions(accept?: string): string[] | undefined {
  if (!accept) return undefined;
  const exts = accept
    .split(',')
    .map((part) => part.trim())
    .filter((part) => part.startsWith('.'))
    .map((part) => part.slice(1).toLowerCase())
    .filter(Boolean);
  return exts.length > 0 ? exts : undefined;
}

/**
 * 构建 Tauri v2 桌面端 PlatformAdapter
 *
 * 复用原生安全剪贴板（SHA-256 比对定时清理）、系统默认浏览器、原生文件对话框与可选系统钥匙串解锁。
 */
export function createTauriPlatformAdapter(
  options: TauriPlatformAdapterOptions,
): PlatformAdapter {
  const webFallback = createWebPlatformAdapter();
  const unlockAccount = options.getKeychainUnlockAccount?.() ?? null;
  const keychainLabel = options.keychainBackendLabel
    ? `使用 ${options.keychainBackendLabel} 快速解锁`
    : '使用系统钥匙串快速解锁';

  return {
    platform: 'desktop',
    deviceName: options.deviceName || 'ZeroVault 桌面端',

    async clipboardWrite(text: string): Promise<void> {
      try {
        if (text === '') {
          // 仅当系统剪贴板仍等于上次复制的敏感内容时才清理，绝不误清用户后续复制内容
          await clearClipboardIfMatching();
          return;
        }
        const clearSeconds = Math.max(0, Math.floor(options.getClipboardClearSeconds()));
        await writeSecureClipboard(text, clearSeconds);
      } catch (err) {
        const { message } = extractDesktopError(err);
        throw new Error(message);
      }
    },

    async openExternalUrl(url: string): Promise<void> {
      const safe = isSafeHttpUrl(url);
      if (!safe) {
        throw new Error('仅支持在系统浏览器中打开 http:// 或 https:// 协议的链接');
      }
      try {
        await openExternalUrlNative(safe);
      } catch (err) {
        const { message } = extractDesktopError(err);
        throw new Error(message);
      }
    },

    async saveTextFile(saveOptions): Promise<void> {
      try {
        await saveTextFileNative(saveOptions.filename, saveOptions.content);
      } catch (err) {
        const { code, message } = extractDesktopError(err);
        if (code === 'TAURI_IPC_ERROR') {
          await webFallback.saveTextFile(saveOptions);
          return;
        }
        throw new Error(message);
      }
    },

    async pickTextFile(pickOptions) {
      try {
        const extensions = parseAcceptExtensions(pickOptions?.accept);
        return await pickTextFileNative(extensions);
      } catch (err) {
        const { code, message } = extractDesktopError(err);
        if (code === 'TAURI_IPC_ERROR') {
          return webFallback.pickTextFile(pickOptions);
        }
        throw new Error(message);
      }
    },

    ...(options.keychainAvailable && unlockAccount
      ? {
          biometricUnlock: {
            available: true,
            label: keychainLabel,
            unlock: async () => {
              return getKeychainSecret(unlockAccount);
            },
          },
        }
      : {}),
  };
}
