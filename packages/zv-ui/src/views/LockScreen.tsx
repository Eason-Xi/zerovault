import { formatErrorMessage, type VaultSession } from '@zerovault/client';
import { Eye, EyeOff, Fingerprint, Lock, LogOut, Unlock } from 'lucide-react';
import { type FormEvent, useEffect, useState } from 'react';
import type { LocalUnlockAdapter, LocalUnlockMethod, PlatformAdapter } from '../platform.js';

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

  const [localStatus, setLocalStatus] = useState<Awaited<ReturnType<LocalUnlockAdapter['status']>>>();
  const [pin, setPin] = useState('');
  const local = platform.localUnlock;

  useEffect(() => {
    let active = true;
    void local?.status().then((status) => {
      if (active) setLocalStatus(status);
    }).catch(() => {});
    return () => { active = false; };
  }, [local]);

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

  const handleLocalUnlock = async (method: LocalUnlockMethod) => {
    if (!local || submitting) return;
    setSubmitting(true);
    setErrorMsg(null);
    try {
      await local.unlock(method, method === 'pin' ? pin : undefined);
      onUnlocked();
    } catch (err) {
      setErrorMsg(formatErrorMessage(err));
      void local.status().then(setLocalStatus).catch(() => {});
    } finally {
      setPin('');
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

          {localStatus?.touchConfigured && localStatus.touchState === 'ready' ? (
            <button
              type="button"
              className="zv-btn"
              disabled={submitting}
              onClick={() => void handleLocalUnlock('touch_id')}
            >
              <Fingerprint size={16} />
              使用 Touch ID 解锁
            </button>
          ) : null}
        </form>
        {localStatus?.touchConfigured && localStatus.touchState !== 'ready' ? (
          <p role="status">{localStatus.touchState === 'reenroll'
            ? '指纹录入已变化，请使用主密码解锁后重新开启 Touch ID。'
            : 'Touch ID 暂不可用，请使用主密码。'}</p>
        ) : null}
        {localStatus?.pinConfigured ? (
          <form onSubmit={(event) => {
            event.preventDefault();
            void handleLocalUnlock('pin');
          }} style={{ display: 'grid', gap: 8, marginTop: 12 }}>
            <label>
              本机 PIN
              <input type="password" inputMode="numeric" autoComplete="off" className="zv-input"
                required pattern="[0-9]{6,12}" maxLength={12}
                value={pin} disabled={submitting} onChange={(event) => setPin(event.target.value)} />
            </label>
            <button type="submit" className="zv-btn" disabled={submitting}>使用 PIN 解锁</button>
          </form>
        ) : null}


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
