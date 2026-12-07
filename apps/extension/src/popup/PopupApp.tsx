import {
  formatErrorMessage,
  type PassphraseOptions,
  type PasswordOptions,
  type VaultItem,
} from '@zerovault/client';
import { PasswordGeneratorPanel } from '@zerovault/ui';
import {
  Dices,
  KeyRound,
  Lock,
  RefreshCw,
  Settings,
  Shield,
  X,
} from 'lucide-react';
import { useCallback, useEffect, useState } from 'react';
import { sha256Hex } from '../shared/clipboard-crypto.js';
import { sendExtensionMessage } from '../shared/rpc.js';
import { applyThemePreference } from '../shared/theme.js';
import type {
  ClipboardStatusSnapshot,
  ExtensionStateSnapshot,
} from '../types/messages.js';
import { AuthView } from './components/AuthView.js';
import { ItemDetailSheet } from './components/ItemDetailSheet.js';
import { LockView } from './components/LockView.js';
import { QuickAddDrawer } from './components/QuickAddDrawer.js';
import { VaultTab } from './components/VaultTab.js';

export function PopupApp() {
  const [state, setState] = useState<ExtensionStateSnapshot | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [activeTabKey, setActiveTabKey] = useState<'vault' | 'generator'>('vault');
  const [selectedItem, setSelectedItem] = useState<VaultItem | null>(null);
  const [showQuickAdd, setShowQuickAdd] = useState(false);
  const [syncing, setSyncing] = useState(false);
  const [toast, setToast] = useState<string | null>(null);
  const [clipboardBanner, setClipboardBanner] = useState<ClipboardStatusSnapshot | null>(null);
  const [remainingClipSeconds, setRemainingClipSeconds] = useState(0);

  const showToastMessage = useCallback((msg: string) => {
    setToast(msg);
  }, []);

  useEffect(() => {
    if (!toast) return;
    const t = setTimeout(() => setToast(null), 2600);
    return () => clearTimeout(t);
  }, [toast]);

  // 仅用于 Popup 打开期间展示后台倒计时；真正清理任务完全由 Background + Offscreen/Alarm 托管
  useEffect(() => {
    if (!clipboardBanner?.active) {
      setRemainingClipSeconds(0);
      return;
    }
    const updateRemaining = () => {
      const left = Math.ceil((clipboardBanner.clearAt - Date.now()) / 1000);
      if (left <= 0) {
        setClipboardBanner(null);
        setRemainingClipSeconds(0);
      } else {
        setRemainingClipSeconds(left);
      }
    };
    updateRemaining();
    const timer = setInterval(updateRemaining, 500);
    return () => clearInterval(timer);
  }, [clipboardBanner]);

  const refreshState = useCallback(async () => {
    try {
      const snap = await sendExtensionMessage({ type: 'EXT_GET_STATE' });
      if (snap.pendingClipboardClear) {
        // 后台无法读剪贴板时的兜底补清：委托后台校验摘要后清理，不无脑清空他人剪贴板
        await sendExtensionMessage({ type: 'EXT_CLEAR_CLIPBOARD_NOW' }).catch(() => {});
      }
      setState(snap);
      setClipboardBanner(snap.clipboard ?? null);
      applyThemePreference(snap.preferences.theme);
      setLoadError(null);
    } catch (err) {
      setLoadError(formatErrorMessage(err));
    }
  }, []);

  useEffect(() => {
    void refreshState();
  }, [refreshState]);

  const handleOpenOptions = useCallback(() => {
    void chrome.runtime.openOptionsPage();
  }, []);

  const handleCopy = useCallback(
    (text: string, label: string) => {
      const clearSecs = state?.preferences.clipboardClearSeconds ?? 30;
      void (async () => {
        try {
          if (!navigator.clipboard?.writeText) {
            throw new Error('剪贴板不可用');
          }
          await navigator.clipboard.writeText(text);
          if (clearSecs > 0) {
            const digestHex = await sha256Hex(text);
            const scheduled = await sendExtensionMessage({
              type: 'EXT_SCHEDULE_CLIPBOARD_CLEAR',
              clearSeconds: clearSecs,
              digestHex,
              label,
            });
            setClipboardBanner(scheduled.clipboard);
          } else {
            setClipboardBanner(null);
          }
          showToastMessage(
            clearSecs > 0
              ? `已复制${label}（${clearSecs} 秒后后台自动清空）`
              : `已复制${label}`,
          );
        } catch {
          showToastMessage('复制失败，请检查浏览器剪贴板权限');
        }
      })();
      void sendExtensionMessage({ type: 'EXT_TOUCH_ACTIVITY' }).catch(() => {});
    },
    [state?.preferences.clipboardClearSeconds, showToastMessage],
  );

  const handleGeneratePassword = useCallback(
    (options?: Partial<PasswordOptions>) =>
      sendExtensionMessage({ type: 'EXT_GENERATE_PASSWORD', options }).then(
        (r) => r.password,
      ),
    [],
  );

  const handleGeneratePassphrase = useCallback(
    (options?: Partial<PassphraseOptions>) =>
      sendExtensionMessage({ type: 'EXT_GENERATE_PASSPHRASE', options }),
    [],
  );

  const handleGenerateTotp = useCallback(
    (input: string, unixSecs?: number) =>
      sendExtensionMessage({ type: 'EXT_GENERATE_TOTP', input, unixSecs }),
    [],
  );

  const handleSyncNow = async () => {
    setSyncing(true);
    try {
      const res = await sendExtensionMessage({ type: 'EXT_SYNC_NOW' });
      setState(res.state);
      showToastMessage(
        `同步完成 · 新增拉取 ${res.result.pulled} 条`,
      );
    } catch (err) {
      showToastMessage(`同步失败：${formatErrorMessage(err)}`);
    } finally {
      setSyncing(false);
    }
  };

  const handleLock = async () => {
    const next = await sendExtensionMessage({ type: 'EXT_LOCK' });
    setSelectedItem(null);
    setShowQuickAdd(false);
    setClipboardBanner(null);
    setState(next);
  };

  const handleFillItem = async (itemId: string) => {
    const tabId = state?.activeTab.tabId;
    if (!tabId) {
      showToastMessage('未检测到可填充的活动标签页');
      return;
    }
    try {
      await sendExtensionMessage({
        type: 'EXT_FILL_ACTIVE_TAB',
        tabId,
        itemId,
      });
      showToastMessage('已向当前页安全填充凭据');
      setTimeout(() => window.close(), 350);
    } catch (err) {
      showToastMessage(formatErrorMessage(err));
    }
  };

  const handleFillGenerated = async (value: string) => {
    const tabId = state?.activeTab.tabId;
    if (!tabId) {
      handleCopy(value, '生成的密码');
      return;
    }
    try {
      await sendExtensionMessage({
        type: 'EXT_FILL_GENERATED_PASSWORD',
        tabId,
        password: value,
      });
      showToastMessage('已填入当前页面输入框');
      setTimeout(() => window.close(), 350);
    } catch {
      handleCopy(value, '生成的密码');
    }
  };

  const handleDeleteItem = async (id: string) => {
    try {
      const next = await sendExtensionMessage({ type: 'EXT_DELETE_ITEM', id });
      setState(next);
      setSelectedItem(null);
      showToastMessage('条目已移入回收站');
    } catch (err) {
      showToastMessage(formatErrorMessage(err));
    }
  };

  if (loadError && !state) {
    return (
      <div className="zve-shell">
        <div className="zve-body" style={{ justifyContent: 'center' }}>
          <div className="zve-card">
            <strong style={{ fontSize: 13.5 }}>初始化失败</strong>
            <div style={{ fontSize: 12, color: 'var(--zv-danger)' }}>{loadError}</div>
            <button type="button" className="zv-btn zv-btn-primary" onClick={() => void refreshState()}>
              重试连接
            </button>
          </div>
        </div>
      </div>
    );
  }

  if (!state) {
    return (
      <div className="zve-shell">
        <div className="zve-body" style={{ alignItems: 'center', justifyContent: 'center' }}>
          <Shield size={24} style={{ color: 'var(--zv-accent)' }} />
          <span style={{ fontSize: 12.5, color: 'var(--zv-text-muted)' }}>正在加载 ZeroVault…</span>
        </div>
      </div>
    );
  }

  if (state.status === 'unauthenticated' || !state.account) {
    return (
      <AuthView
        initialServerUrl={state.serverUrl}
        sessionNotice={state.sessionNotice}
        clipboardClearSeconds={state.preferences.clipboardClearSeconds}
        onAuthenticated={(next) => {
          setState(next);
          setClipboardBanner(next.clipboard ?? null);
          applyThemePreference(next.preferences.theme);
        }}
        onOpenOptions={handleOpenOptions}
      />
    );
  }

  if (state.status === 'locked') {
    return (
      <LockView
        account={state.account}
        onUnlocked={(next) => {
          setState(next);
          applyThemePreference(next.preferences.theme);
        }}
        onLoggedOut={(next) => setState(next)}
        onOpenOptions={handleOpenOptions}
      />
    );
  }

  return (
    <div className="zve-shell">
      <div className="zve-topbar">
        <div className="zve-brand">
          <div className="zve-brand-badge">
            <Shield size={15} />
          </div>
          <div style={{ minWidth: 0 }}>
            <div className="zve-brand-title">ZeroVault</div>
            <div className="zve-brand-sub">
              {state.account.email} · r{state.syncStatus.latestRevision}
              {state.syncStatus.pendingCount > 0
                ? ` · 待推 ${state.syncStatus.pendingCount}`
                : ''}
            </div>
          </div>
        </div>

        <div className="zve-actions">
          <button
            type="button"
            className="zv-btn zv-btn-ghost zv-btn-icon"
            title="立即同步"
            disabled={syncing}
            onClick={() => void handleSyncNow()}
          >
            <RefreshCw size={14} className={syncing ? 'zve-spin' : undefined} />
          </button>
          <button
            type="button"
            className="zv-btn zv-btn-ghost zv-btn-icon"
            title="立即锁定密码库"
            onClick={() => void handleLock()}
          >
            <Lock size={14} />
          </button>
          <button
            type="button"
            className="zv-btn zv-btn-ghost zv-btn-icon"
            title="打开设置"
            onClick={handleOpenOptions}
          >
            <Settings size={14} />
          </button>
        </div>
      </div>

      <div className="zve-seg-tabs">
        <button
          type="button"
          className={`zve-seg-tab ${activeTabKey === 'vault' ? 'active' : ''}`}
          onClick={() => setActiveTabKey('vault')}
        >
          <KeyRound size={14} />
          当前网站 / 密码库
        </button>
        <button
          type="button"
          className={`zve-seg-tab ${activeTabKey === 'generator' ? 'active' : ''}`}
          onClick={() => setActiveTabKey('generator')}
        >
          <Dices size={14} />
          生成器
        </button>
      </div>

      <div className="zve-body">
        {activeTabKey === 'vault' ? (
          <VaultTab
            activeTab={state.activeTab}
            matchingItems={state.matchingItems}
            items={state.items}
            onFillItem={handleFillItem}
            onCopy={handleCopy}
            onSelectItem={(item) => setSelectedItem(item)}
            onOpenQuickAdd={() => setShowQuickAdd(true)}
            generateTotp={handleGenerateTotp}
          />
        ) : (
          <div className="zve-card">
            <PasswordGeneratorPanel
              generatePassword={handleGeneratePassword}
              generatePassphrase={handleGeneratePassphrase}
              onCopy={handleCopy}
              onUseValue={
                state.activeTab.fillable
                  ? (val) => void handleFillGenerated(val)
                  : undefined
              }
            />
          </div>
        )}
      </div>

      <div className="zve-footer-bar">
        {clipboardBanner?.active && remainingClipSeconds > 0 ? (
          <>
            <span>
              剪贴板将在{' '}
              <strong className="zv-mono" style={{ color: 'var(--zv-accent-text)' }}>
                {remainingClipSeconds}s
              </strong>{' '}
              后后台自动清空（{clipboardBanner.label}）
            </span>
            <button
              type="button"
              className="zv-btn zv-btn-ghost zv-btn-sm"
              style={{ height: 24, padding: '0 6px' }}
              onClick={() => {
                void sendExtensionMessage({ type: 'EXT_CLEAR_CLIPBOARD_NOW' })
                  .then(() => {
                    setClipboardBanner(null);
                    showToastMessage('已安全核对并清空剪贴板');
                  })
                  .catch(() => {});
              }}
            >
              立即清空
            </button>
          </>
        ) : (
          <>
            <span>
              共 {state.items.length} 条 · 当前匹配 {state.matchingItems.length} 条
            </span>
            <span style={{ color: 'var(--zv-text-muted)' }}>
              {state.syncStatus.isSyncing ? '同步中…' : '零知识保护'}
            </span>
          </>
        )}
      </div>

      {showQuickAdd ? (
        <QuickAddDrawer
          activeTab={state.activeTab}
          onClose={() => setShowQuickAdd(false)}
          onCreated={(next) => {
            setState(next);
            setShowQuickAdd(false);
            showToastMessage('已加密保存并加入同步队列');
          }}
        />
      ) : null}

      {selectedItem ? (
        <ItemDetailSheet
          item={selectedItem}
          canFillActiveTab={state.activeTab.fillable && Boolean(state.activeTab.tabId)}
          onClose={() => setSelectedItem(null)}
          onFill={handleFillItem}
          onCopy={handleCopy}
          onDelete={handleDeleteItem}
          generateTotp={handleGenerateTotp}
        />
      ) : null}

      {toast ? (
        <div className="zve-toast">
          <span>{toast}</span>
          <button
            type="button"
            style={{
              border: 'none',
              background: 'transparent',
              color: '#94a3b8',
              cursor: 'pointer',
              padding: 0,
              display: 'inline-flex',
            }}
            onClick={() => setToast(null)}
          >
            <X size={14} />
          </button>
        </div>
      ) : null}
    </div>
  );
}
