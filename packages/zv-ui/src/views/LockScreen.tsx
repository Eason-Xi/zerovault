import { formatErrorMessage, type VaultSession } from '@zerovault/client';
import { Eye, EyeOff, Fingerprint, Lock, LogOut, Unlock } from 'lucide-react';
import { type FormEvent, useState } from 'react';
import type { PlatformAdapter } from '../platform.js';

export function LockScreen({
  session,
  email,
  serverUrl,
  platform,
  onUnlocked,
}: {
  session: VaultSession;
  email: string;
  serverUrl: string;
  platform: PlatformAdapter;
  onUnlocked: () => void;
}) {
  const [masterPassword, setMasterPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const handleUnlock = async (e: FormEvent) => {
    e.preventDefault();
    if (!masterPassword) return;
    setSubmitting(true);
    setErrorMsg(null);
    await new Promise((r) => setTimeout(r, 16));
    try {
      await session.unlock(masterPassword);
      setMasterPassword('');
      onUnlocked();
    } catch (err) {
      setErrorMsg(formatErrorMessage(err));
    } finally {
      setSubmitting(false);
    }
  };

  const handleBiometric = async () => {
    if (!platform.biometricUnlock?.available) return;
    setSubmitting(true);
    setErrorMsg(null);
    await new Promise((r) => setTimeout(r, 16));
    try {
      const secret = await platform.biometricUnlock.unlock();
      if (secret) {
        await session.unlock(secret);
        onUnlocked();
      }
    } catch (err) {
      setErrorMsg(formatErrorMessage(err));
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="zv-auth-shell">
      <div className="zv-auth-card">
        <div className="zv-auth-brand">
          <div className="zv-brand-mark">
            <Lock size={21} />
          </div>
          <div style={{ minWidth: 0 }}>
            <div style={{ fontSize: 17, fontWeight: 700 }}>密码库已锁定</div>
            <div
              className="zv-mono"
              style={{
                fontSize: 12.5,
                color: 'var(--zv-text-secondary)',
                overflow: 'hidden',
                textOverflow: 'ellipsis',
              }}
            >
              {email}
            </div>
            <div style={{ fontSize: 11.5, color: 'var(--zv-text-muted)' }}>
              {serverUrl}
            </div>
          </div>
        </div>

        <form onSubmit={(e) => void handleUnlock(e)} style={{ display: 'flex', flexDirection: 'column', gap: 13 }}>
          <div>
            <label className="zv-label" htmlFor="zv-unlock-password">
              输入主密码解锁
            </label>
            <div style={{ position: 'relative' }}>
              <input
                id="zv-unlock-password"
                type={showPassword ? 'text' : 'password'}
                autoFocus
                required
                autoComplete="current-password"
                className="zv-input"
                style={{ paddingRight: 36 }}
                placeholder="请输入主密码"
                value={masterPassword}
                onChange={(e) => setMasterPassword(e.target.value)}
              />
              <button
                type="button"
                className="zv-btn zv-btn-ghost zv-btn-icon"
                style={{ position: 'absolute', right: 3, top: 2 }}
                onClick={() => setShowPassword((v) => !v)}
                aria-label={showPassword ? '隐藏密码' : '显示密码'}
              >
                {showPassword ? <EyeOff size={15} /> : <Eye size={15} />}
              </button>
            </div>
          </div>

          {errorMsg ? (
            <div
              style={{
                padding: '8px 11px',
                borderRadius: 'var(--zv-radius-sm)',
                background: 'var(--zv-danger-soft)',
                color: 'var(--zv-danger)',
                fontSize: 12.5,
              }}
            >
              {errorMsg}
            </div>
          ) : null}

          <button
            type="submit"
            className="zv-btn zv-btn-primary"
            style={{ height: 38 }}
            disabled={submitting}
          >
            <Unlock size={15} />
            {submitting ? '正在本地解封密钥…' : '解锁密码库'}
          </button>

          {platform.biometricUnlock?.available ? (
            <button
              type="button"
              className="zv-btn"
              disabled={submitting}
              onClick={() => void handleBiometric()}
            >
              <Fingerprint size={16} />
              {platform.biometricUnlock.label ?? '使用系统生物识别解锁'}
            </button>
          ) : null}
        </form>

        <div
          style={{
            marginTop: 18,
            paddingTop: 14,
            borderTop: '1px solid var(--zv-border)',
            display: 'flex',
            justifyContent: 'space-between',
            alignItems: 'center',
          }}
        >
          <span style={{ fontSize: 12, color: 'var(--zv-text-muted)' }}>
            内存密钥已清零（支持离线解锁）
          </span>
          <button
            type="button"
            className="zv-btn zv-btn-ghost zv-btn-sm"
            style={{ color: 'var(--zv-danger)' }}
            onClick={() => void session.logout()}
          >
            <LogOut size={13} />
            退出登录
          </button>
        </div>
      </div>
    </div>
  );
}
