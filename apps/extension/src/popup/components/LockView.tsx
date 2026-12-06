import { formatErrorMessage } from '@zerovault/client';
import { Lock, LogOut, Settings, Shield, Unlock } from 'lucide-react';
import { type FormEvent, useState } from 'react';
import { sendExtensionMessage } from '../../shared/rpc.js';
import type { ExtensionStateSnapshot, PublicAccountSummary } from '../../types/messages.js';

export interface LockViewProps {
  account: PublicAccountSummary;
  onUnlocked: (state: ExtensionStateSnapshot) => void;
  onLoggedOut: (state: ExtensionStateSnapshot) => void;
  onOpenOptions: () => void;
}

export function LockView({
  account,
  onUnlocked,
  onLoggedOut,
  onOpenOptions,
}: LockViewProps) {
  const [masterPassword, setMasterPassword] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleUnlock = async (ev: FormEvent) => {
    ev.preventDefault();
    if (!masterPassword) return;
    setBusy(true);
    setError(null);
    try {
      const next = await sendExtensionMessage({
        type: 'EXT_UNLOCK',
        masterPassword,
      });
      onUnlocked(next);
    } catch (err) {
      setError(formatErrorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  const handleLogout = async () => {
    setBusy(true);
    try {
      const next = await sendExtensionMessage({ type: 'EXT_LOGOUT' });
      onLoggedOut(next);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="zve-shell">
      <div className="zve-topbar">
        <div className="zve-brand">
          <div className="zve-brand-badge">
            <Shield size={15} />
          </div>
          <div>
            <div className="zve-brand-title">ZeroVault</div>
            <div className="zve-brand-sub">密码库已锁定</div>
          </div>
        </div>
        <button
          type="button"
          className="zv-btn zv-btn-ghost zv-btn-icon"
          title="打开设置"
          onClick={onOpenOptions}
        >
          <Settings size={15} />
        </button>
      </div>

      <div className="zve-body" style={{ justifyContent: 'center' }}>
        <form className="zve-card" style={{ gap: 14 }} onSubmit={(e) => void handleUnlock(e)}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
            <div
              style={{
                width: 38,
                height: 38,
                borderRadius: 10,
                background: 'var(--zv-bg-subtle)',
                border: '1px solid var(--zv-border)',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                color: 'var(--zv-accent-text)',
                flexShrink: 0,
              }}
            >
              <Lock size={18} />
            </div>
            <div style={{ minWidth: 0 }}>
              <div style={{ fontSize: 13.5, fontWeight: 600, overflow: 'hidden', textOverflow: 'ellipsis' }}>
                {account.email}
              </div>
              <div style={{ fontSize: 11.5, color: 'var(--zv-text-muted)', overflow: 'hidden', textOverflow: 'ellipsis' }}>
                {account.serverUrl}
              </div>
            </div>
          </div>

          <div>
            <label className="zv-label">主密码</label>
            <input
              className="zv-input"
              type="password"
              autoFocus
              placeholder="输入主密码以解封 VaultKey"
              value={masterPassword}
              onChange={(e) => setMasterPassword(e.target.value)}
              required
            />
          </div>

          {error ? (
            <div
              className="zv-badge zv-badge-danger"
              style={{
                padding: '7px 10px',
                borderRadius: 'var(--zv-radius-sm)',
                whiteSpace: 'normal',
              }}
            >
              {error}
            </div>
          ) : null}

          <button type="submit" className="zv-btn zv-btn-primary" disabled={busy}>
            <Unlock size={14} />
            {busy ? '正在解封密钥…' : '立即解锁'}
          </button>

          <button
            type="button"
            className="zv-btn zv-btn-ghost zv-btn-sm"
            disabled={busy}
            onClick={() => void handleLogout()}
          >
            <LogOut size={13} />
            退出当前账户
          </button>
        </form>
      </div>
    </div>
  );
}
