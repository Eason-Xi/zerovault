import { formatErrorMessage } from '@zerovault/client';
import { AlertTriangle, CheckCircle2, Copy, KeyRound, Server, Shield } from 'lucide-react';
import { type FormEvent, useState } from 'react';
import { isInsecureRemoteHttpUrl } from '../../background/security.js';
import { sha256Hex } from '../../shared/clipboard-crypto.js';
import { sendExtensionMessage } from '../../shared/rpc.js';
import type { ExtensionStateSnapshot } from '../../types/messages.js';

export interface AuthViewProps {
  initialServerUrl: string;
  sessionNotice: string | null;
  clipboardClearSeconds?: number;
  onAuthenticated: (state: ExtensionStateSnapshot) => void;
  onOpenOptions: () => void;
}

export function AuthView({
  initialServerUrl,
  sessionNotice,
  clipboardClearSeconds = 30,
  onAuthenticated,
  onOpenOptions,
}: AuthViewProps) {
  const [mode, setMode] = useState<'login' | 'register'>('login');
  const [serverUrl, setServerUrl] = useState(initialServerUrl);
  const [confirmedInsecureHttp, setConfirmedInsecureHttp] = useState(false);
  const [email, setEmail] = useState('');
  const [masterPassword, setMasterPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [registrationCode, setRegistrationCode] = useState('');
  const [busy, setBusy] = useState(false);
  const [healthText, setHealthText] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [recoveryModal, setRecoveryModal] = useState<{
    recoveryKey: string;
    pendingState: ExtensionStateSnapshot;
  } | null>(null);
  const [copiedRecovery, setCopiedRecovery] = useState(false);

  const isInsecureRemote = isInsecureRemoteHttpUrl(serverUrl);
  const effectiveClearSecs = clipboardClearSeconds > 0 ? clipboardClearSeconds : 30;

  const handleCheckHealth = async () => {
    if (isInsecureRemote && !confirmedInsecureHttp) {
      setError('检测到非 HTTPS 远程地址，请先勾选下方风险确认或改用 HTTPS');
      return;
    }
    setHealthText('检测中…');
    setError(null);
    try {
      const res = await sendExtensionMessage({
        type: 'EXT_CHECK_HEALTH',
        serverUrl,
        ...(isInsecureRemote ? { allowInsecureHttp: true } : {}),
      });
      setHealthText(`已连通 (${res.status} · v${res.version})`);
    } catch (err) {
      setHealthText(null);
      setError(`服务端连通失败：${formatErrorMessage(err)}`);
    }
  };

  const handleSubmit = async (ev: FormEvent) => {
    ev.preventDefault();
    setError(null);

    if (!serverUrl.trim() || !email.trim() || !masterPassword) {
      setError('请完整填写服务端地址、邮箱和主密码');
      return;
    }

    if (isInsecureRemote && !confirmedInsecureHttp) {
      setError('检测到非 HTTPS 远程地址，请先勾选下方明文 HTTP 风险确认或改用 HTTPS');
      return;
    }

    if (mode === 'register') {
      if (masterPassword.length < 10) {
        setError('主密码长度至少需要 10 个字符');
        return;
      }
      if (masterPassword !== confirmPassword) {
        setError('两次输入的主密码不一致');
        return;
      }
    }

    setBusy(true);
    try {
      if (mode === 'login') {
        const nextState = await sendExtensionMessage({
          type: 'EXT_LOGIN',
          serverUrl: serverUrl.trim(),
          email: email.trim(),
          masterPassword,
          ...(isInsecureRemote ? { allowInsecureHttp: true } : {}),
        });
        onAuthenticated(nextState);
      } else {
        const res = await sendExtensionMessage({
          type: 'EXT_REGISTER',
          serverUrl: serverUrl.trim(),
          email: email.trim(),
          masterPassword,
          ...(registrationCode.trim() ? { registrationCode: registrationCode.trim() } : {}),
          ...(isInsecureRemote ? { allowInsecureHttp: true } : {}),
        });
        setRecoveryModal({
          recoveryKey: res.recoveryKeyFormatted,
          pendingState: res.state,
        });
      }
    } catch (err) {
      setError(formatErrorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  if (recoveryModal) {
    return (
      <div className="zve-shell">
        <div className="zve-body" style={{ justifyContent: 'center' }}>
          <div className="zve-card" style={{ gap: 12 }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
              <KeyRound size={18} style={{ color: 'var(--zv-warn)' }} />
              <strong style={{ fontSize: 14 }}>请立即备份您的恢复码</strong>
            </div>
            <p style={{ margin: 0, fontSize: 12, color: 'var(--zv-text-secondary)', lineHeight: 1.55 }}>
              ZeroVault 采用零知识加密，服务端无法找回主密码。请将以下恢复码抄录并保存在安全离线位置，关闭此页后将不再展示：
            </p>
            <div
              className="zv-mono"
              style={{
                background: 'var(--zv-bg-subtle)',
                border: '1px solid var(--zv-border-strong)',
                borderRadius: 'var(--zv-radius-sm)',
                padding: 10,
                fontSize: 12,
                lineHeight: 1.6,
                wordBreak: 'break-all',
                userSelect: 'all',
              }}
            >
              {recoveryModal.recoveryKey}
            </div>
            <div style={{ display: 'flex', gap: 8 }}>
              <button
                type="button"
                className="zv-btn"
                style={{ flex: 1 }}
                onClick={() => {
                  void (async () => {
                    if (!navigator.clipboard?.writeText) return;
                    await navigator.clipboard.writeText(recoveryModal.recoveryKey);
                    const digestHex = await sha256Hex(recoveryModal.recoveryKey);
                    setCopiedRecovery(true);
                    await sendExtensionMessage({
                      type: 'EXT_SCHEDULE_CLIPBOARD_CLEAR',
                      clearSeconds: effectiveClearSecs,
                      digestHex,
                      label: '恢复码',
                    }).catch(() => {});
                  })();
                }}
              >
                <Copy size={14} />
                {copiedRecovery
                  ? `已复制（${effectiveClearSecs}s 后后台清空）`
                  : '复制恢复码'}
              </button>
              <button
                type="button"
                className="zv-btn zv-btn-primary"
                style={{ flex: 1 }}
                onClick={() => onAuthenticated(recoveryModal.pendingState)}
              >
                <CheckCircle2 size={14} />
                我已妥善保存
              </button>
            </div>
          </div>
        </div>
      </div>
    );
  }

  return (
    <div className="zve-shell">
      <div className="zve-topbar">
        <div className="zve-brand">
          <div className="zve-brand-badge">
            <Shield size={15} />
          </div>
          <div>
            <div className="zve-brand-title">ZeroVault</div>
            <div className="zve-brand-sub">零知识端到端加密</div>
          </div>
        </div>
        <button type="button" className="zv-btn zv-btn-sm zv-btn-ghost" onClick={onOpenOptions}>
          设置
        </button>
      </div>

      <div className="zve-body">
        {sessionNotice ? (
          <div
            className="zve-card"
            style={{
              background: 'var(--zv-warn-soft)',
              borderColor: 'transparent',
              color: 'var(--zv-warn)',
              fontSize: 12,
              flexDirection: 'row',
              alignItems: 'flex-start',
              gap: 8,
            }}
          >
            <AlertTriangle size={15} style={{ flexShrink: 0, marginTop: 1 }} />
            <span>{sessionNotice}</span>
          </div>
        ) : null}

        <div className="zv-tabs" style={{ gridTemplateColumns: '1fr 1fr', marginBottom: 0 }}>
          <button
            type="button"
            className={`zv-tab ${mode === 'login' ? 'active' : ''}`}
            onClick={() => {
              setMode('login');
              setError(null);
            }}
          >
            登录账户
          </button>
          <button
            type="button"
            className={`zv-tab ${mode === 'register' ? 'active' : ''}`}
            onClick={() => {
              setMode('register');
              setError(null);
            }}
          >
            注册新账户
          </button>
        </div>

        <form className="zve-card" onSubmit={(e) => void handleSubmit(e)}>
          <div>
            <label className="zv-label">服务端地址</label>
            <div style={{ display: 'flex', gap: 6 }}>
              <input
                className="zv-input"
                type="url"
                placeholder="https://zerovault.example.com"
                value={serverUrl}
                onChange={(e) => {
                  setServerUrl(e.target.value);
                  setConfirmedInsecureHttp(false);
                }}
                required
              />
              <button
                type="button"
                className="zv-btn"
                title="检测服务端连通性"
                disabled={isInsecureRemote && !confirmedInsecureHttp}
                onClick={() => void handleCheckHealth()}
              >
                <Server size={14} />
                测试
              </button>
            </div>
            {isInsecureRemote ? (
              <div
                style={{
                  marginTop: 6,
                  padding: '8px 10px',
                  borderRadius: 'var(--zv-radius-sm)',
                  background: 'var(--zv-warn-soft)',
                  border: '1px solid var(--zv-warn)',
                  color: 'var(--zv-warn)',
                  fontSize: 11.5,
                  lineHeight: 1.45,
                  display: 'flex',
                  flexDirection: 'column',
                  gap: 6,
                }}
              >
                <span>
                  警告：非 HTTPS 远程地址存在明文 HTTP 传输风险，建议优先使用 HTTPS。
                </span>
                <label
                  style={{
                    display: 'flex',
                    alignItems: 'center',
                    gap: 6,
                    cursor: 'pointer',
                    color: 'var(--zv-text)',
                  }}
                >
                  <input
                    type="checkbox"
                    checked={confirmedInsecureHttp}
                    onChange={(e) => setConfirmedInsecureHttp(e.target.checked)}
                  />
                  <span>我已确认明文 HTTP 传输风险</span>
                </label>
              </div>
            ) : null}
            {healthText ? (
              <div style={{ marginTop: 4, fontSize: 11.5, color: 'var(--zv-success)' }}>
                {healthText}
              </div>
            ) : null}
          </div>

          <div>
            <label className="zv-label">邮箱</label>
            <input
              className="zv-input"
              type="email"
              placeholder="alice@example.com"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              autoComplete="email"
              required
            />
          </div>

          <div>
            <label className="zv-label">主密码</label>
            <input
              className="zv-input"
              type="password"
              placeholder={mode === 'register' ? '至少 10 位高强度主密码' : '输入主密码解密密库'}
              value={masterPassword}
              onChange={(e) => setMasterPassword(e.target.value)}
              autoComplete={mode === 'login' ? 'current-password' : 'new-password'}
              required
            />
          </div>

          {mode === 'register' ? (
            <>
              <div>
                <label className="zv-label">确认主密码</label>
                <input
                  className="zv-input"
                  type="password"
                  placeholder="再次输入主密码"
                  value={confirmPassword}
                  onChange={(e) => setConfirmPassword(e.target.value)}
                  autoComplete="new-password"
                  required
                />
              </div>

              <div>
                <label className="zv-label">注册邀请码（选填）</label>
                <input
                  className="zv-input"
                  type="password"
                  placeholder="若服务端开启受邀注册请填写"
                  value={registrationCode}
                  onChange={(e) => setRegistrationCode(e.target.value)}
                  autoComplete="off"
                />
              </div>
            </>
          ) : null}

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
            {busy ? '正在派生零知识密钥…' : mode === 'login' ? '登录并解锁' : '创建零知识账户'}
          </button>
        </form>

        <div style={{ fontSize: 11.5, color: 'var(--zv-text-muted)', lineHeight: 1.55, padding: '0 2px' }}>
          提示：所有主密码派生（Argon2id）与记录加解密（XChaCha20-Poly1305）均在本地 WebAssembly 安全沙箱内完成，明文永不离开设备。若已在 Web 端注册，可直接使用相同服务端地址登录。
        </div>
      </div>
    </div>
  );
}
