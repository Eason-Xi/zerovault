import { invoke } from '@tauri-apps/api/core';

export interface DesktopDeviceInfo {
  platform: string;
  deviceName: string;
  os: string;
  arch: string;
}

export interface KeychainStatus {
  available: boolean;
  backend: string;
  detail: string;
}

export interface PickedTextFile {
  name: string;
  content: string;
}

export interface ShortcutStatus {
  lockShortcut: string;
  lockRegistered: boolean;
  showShortcut: string;
  showRegistered: boolean;
  degradedReason: string | null;
}

export interface DesktopRuntimeStatus {
  sessionKeyInMemory: boolean;
  shortcuts: ShortcutStatus;
}

export interface DesktopErrorPayload {
  code?: string;
  message?: string;
}

/**
 * 检测当前是否运行在 Tauri v2 原生 WebView 宿主环境中
 */
export function isTauriRuntime(): boolean {
  if (typeof window === 'undefined') return false;
  const win = window as unknown as {
    __TAURI_INTERNALS__?: unknown;
    __TAURI__?: unknown;
  };
  return Boolean(win.__TAURI_INTERNALS__ || win.__TAURI__);
}

export function extractDesktopError(err: unknown): { code: string; message: string } {
  if (typeof err === 'object' && err !== null) {
    const candidate = err as DesktopErrorPayload;
    if (typeof candidate.code === 'string' && typeof candidate.message === 'string') {
      return { code: candidate.code, message: candidate.message };
    }
  }
  if (typeof err === 'string') {
    try {
      const parsed = JSON.parse(err) as DesktopErrorPayload;
      if (typeof parsed.code === 'string' && typeof parsed.message === 'string') {
        return { code: parsed.code, message: parsed.message };
      }
    } catch {
      // 保留原始文本错误
    }
    return { code: 'TAURI_IPC_ERROR', message: err };
  }
  if (err instanceof Error) {
    return { code: 'TAURI_IPC_ERROR', message: err.message };
  }
  return { code: 'TAURI_IPC_ERROR', message: String(err) };
}

export async function invokeDesktop<T>(
  command: string,
  args?: Record<string, unknown>,
): Promise<T> {
  return invoke<T>(command, args);
}

export function getDesktopDeviceInfo(): Promise<DesktopDeviceInfo> {
  return invokeDesktop<DesktopDeviceInfo>('desktop_get_device_info');
}

export function clearRustSessionSecrets(): Promise<void> {
  return invokeDesktop<void>('desktop_clear_session_secrets');
}

export function writeSecureClipboard(
  text: string,
  autoClearSeconds: number,
): Promise<void> {
  return invokeDesktop<void>('desktop_clipboard_write', {
    text,
    autoClearSeconds,
  });
}

export function clearClipboardIfMatching(): Promise<{ cleared: boolean }> {
  return invokeDesktop<{ cleared: boolean }>(
    'desktop_clipboard_clear_if_matching',
  );
}

export function openExternalUrlNative(url: string): Promise<void> {
  return invokeDesktop<void>('desktop_open_external_url', { url });
}

export function saveTextFileNative(
  filename: string,
  content: string,
): Promise<boolean> {
  return invokeDesktop<boolean>('desktop_save_text_file', {
    filename,
    content,
  });
}

export function pickTextFileNative(
  extensions?: string[],
): Promise<PickedTextFile | null> {
  return invokeDesktop<PickedTextFile | null>('desktop_pick_text_file', {
    extensions: extensions ?? null,
  });
}

export function getKeychainStatus(): Promise<KeychainStatus> {
  return invokeDesktop<KeychainStatus>('keychain_status');
}

export function setKeychainSecret(account: string, secret: string): Promise<void> {
  return invokeDesktop<void>('keychain_set_secret', { account, secret });
}

export function getKeychainSecret(account: string): Promise<string | null> {
  return invokeDesktop<string | null>('keychain_get_secret', { account });
}

export function hasKeychainSecret(account: string): Promise<boolean> {
  return invokeDesktop<boolean>('keychain_has_secret', { account });
}

export function deleteKeychainSecret(account: string): Promise<void> {
  return invokeDesktop<void>('keychain_delete_secret', { account });
}

export function getDesktopRuntimeStatus(): Promise<DesktopRuntimeStatus> {
  return invokeDesktop<DesktopRuntimeStatus>('desktop_get_runtime_status');
}
