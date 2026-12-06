import { listen } from '@tauri-apps/api/event';
import { formatErrorMessage, VaultSession } from '@zerovault/client';
import { VaultApp } from '@zerovault/ui';
import { useEffect, useMemo, useRef, useState, useSyncExternalStore } from 'react';
import { TauriCryptoProvider } from './crypto/tauri-crypto-provider.js';
import {
  clearRustSessionSecrets,
  deleteKeychainSecret,
  getDesktopDeviceInfo,
  getKeychainSecret,
  getKeychainStatus,
  isTauriRuntime,
} from './desktop/native-bridge.js';
import { createTauriPlatformAdapter } from './platform/tauri-platform-adapter.js';
import { TauriStorageProvider } from './storage/tauri-storage-provider.js';

const DEFAULT_SERVER_URL =
  import.meta.env.VITE_DEFAULT_SERVER_URL || 'http://127.0.0.1:8080';

export function DesktopApp() {
  const isTauri = useMemo(() => isTauriRuntime(), []);
  const crypto = useMemo(() => new TauriCryptoProvider(), []);
  const storage = useMemo(() => new TauriStorageProvider(), []);

  const [ready, setReady] = useState(false);
  const [initError, setInitError] = useState<string | null>(null);
  const [deviceName, setDeviceName] = useState('ZeroVault 桌面端');
  const [keychainInfo, setKeychainInfo] = useState<{
    available: boolean;
    backend: string;
    hasStoredSecret: boolean;
  }>({
    available: false,
    backend: '',
    hasStoredSecret: false,
  });

  const sessionRef = useRef<VaultSession | null>(null);
  if (!sessionRef.current) {
    sessionRef.current = new VaultSession({
      crypto,
      storage,
      defaultServerUrl: DEFAULT_SERVER_URL,
      clipboardWriter: {
        writeText: async (text) => {
          await platformRef.current?.clipboardWrite(text);
        },
      },
    });
  }
  const session = sessionRef.current;
  const snapshot = useSyncExternalStore(session.subscribe, session.getSnapshot);

  const platformRef = useRef<ReturnType<typeof createTauriPlatformAdapter> | null>(null);
  const platform = useMemo(() => {
    const adapter = createTauriPlatformAdapter({
      deviceName,
      getClipboardClearSeconds: () =>
        session.getSnapshot().preferences.clipboardClearSeconds,
      keychainAvailable: keychainInfo.available && keychainInfo.hasStoredSecret,
      keychainBackendLabel: keychainInfo.backend,
      getKeychainUnlockAccount: () =>
        snapshot.account ? `unlock:${snapshot.account.userId}` : null,
    });
    platformRef.current = adapter;
    return adapter;
  }, [
    deviceName,
    keychainInfo.available,
    keychainInfo.backend,
    keychainInfo.hasStoredSecret,
    session,
    snapshot.account,
  ]);

  // 初始化会话与原生设备探测（永不阻塞启动）
  useEffect(() => {
    if (!isTauri) return;
    let active = true;

    void Promise.all([
      session.initialize(),
      getDesktopDeviceInfo().catch(() => null),
      getKeychainStatus().catch(() => null),
    ])
      .then(async ([, devInfo, kcStatus]) => {
        if (!active) return;
        if (devInfo?.deviceName) {
          setDeviceName(devInfo.deviceName);
        }
        const acc = session.getSnapshot().account;
        let hasStoredSecret = false;
        if (kcStatus?.available && acc) {
          const found = await getKeychainSecret(`unlock:${acc.userId}`).catch(
            () => null,
          );
          hasStoredSecret = Boolean(found);
        }
        if (active && kcStatus) {
          setKeychainInfo({
            available: kcStatus.available,
            backend: kcStatus.backend,
            hasStoredSecret,
          });
        }
        if (active) setReady(true);
      })
      .catch((err) => {
        if (active) setInitError(formatErrorMessage(err));
      });

    return () => {
      active = false;
    };
  }, [isTauri, session]);

  // 订阅系统托盘 / 全局热键发送的 zv://lock 与 zv://sync 事件
  useEffect(() => {
    if (!isTauri) return;
    let disposed = false;
    let unlistenLock: (() => void) | undefined;
    let unlistenSync: (() => void) | undefined;

    void listen('zv://lock', () => {
      void session.lock();
      void clearRustSessionSecrets().catch(() => {});
    }).then((fn) => {
      if (disposed) fn();
      else unlistenLock = fn;
    });

    void listen('zv://sync', () => {
      if (session.getSnapshot().status === 'unlocked') {
        void session.syncNow().catch(() => {});
      }
    }).then((fn) => {
      if (disposed) fn();
      else unlistenSync = fn;
    });

    return () => {
      disposed = true;
      unlistenLock?.();
      unlistenSync?.();
    };
  }, [isTauri, session]);

  // 当会话锁定或登出时，同步通知 Rust 原生侧清零内存态并清理残留钥匙串条目
  const prevStatusRef = useRef(snapshot.status);
  const prevUserIdRef = useRef(snapshot.account?.userId ?? null);
  useEffect(() => {
    if (!isTauri) return;
    const prevStatus = prevStatusRef.current;
    const prevUserId = prevUserIdRef.current;
    prevStatusRef.current = snapshot.status;
    prevUserIdRef.current = snapshot.account?.userId ?? null;

    if (
      prevStatus === 'unlocked' &&
      (snapshot.status === 'locked' || snapshot.status === 'unauthenticated')
    ) {
      void clearRustSessionSecrets().catch(() => {});
    }
    if (snapshot.status === 'unauthenticated' && prevUserId) {
      void deleteKeychainSecret(`unlock:${prevUserId}`).catch(() => {});
    }
  }, [isTauri, snapshot.status, snapshot.account]);

  if (!isTauri) {
    return (
      <div className="zv-auth-shell">
        <div className="zv-auth-card" style={{ maxWidth: 460 }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 10, marginBottom: 10 }}>
            <svg
              width="22"
              height="22"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              strokeWidth="2"
              strokeLinecap="round"
              strokeLinejoin="round"
              style={{ color: 'var(--zv-warn)', flexShrink: 0 }}
              aria-hidden="true"
            >
              <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
              <line x1="12" y1="8" x2="12" y2="12" />
              <line x1="12" y1="16" x2="12.01" y2="16" />
            </svg>
            <strong style={{ fontSize: 16 }}>请在 ZeroVault 桌面应用内运行</strong>
          </div>
          <p style={{ margin: 0, fontSize: 13.5, color: 'var(--zv-text-secondary)', lineHeight: 1.6 }}>
            当前页面为 Tauri v2 原生桌面端前端入口，依赖 Rust 原生 `zv-core` 密码学、SQLite
            离线加密缓存及系统钥匙串能力。请使用 `cargo tauri dev` 或打包后的桌面客户端启动。
          </p>
        </div>
      </div>
    );
  }

  if (initError) {
    return (
      <div className="zv-auth-shell">
        <div className="zv-auth-card">
          <h2 style={{ marginTop: 0, color: 'var(--zv-danger)' }}>
            桌面端内核初始化失败
          </h2>
          <p style={{ fontSize: 13, color: 'var(--zv-text-secondary)' }}>{initError}</p>
        </div>
      </div>
    );
  }

  if (!ready) {
    return (
      <div className="zv-auth-shell">
        <div
          style={{
            display: 'flex',
            alignItems: 'center',
            gap: 10,
            color: 'var(--zv-text-secondary)',
          }}
        >
          <span>正在连接 ZeroVault 原生安全内核…</span>
        </div>
      </div>
    );
  }

  return <VaultApp session={session} platform={platform} />;
}
