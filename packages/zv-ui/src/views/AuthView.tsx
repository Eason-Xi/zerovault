import { formatErrorMessage, type VaultSession } from '@zerovault/client';
import {
  AlertTriangle,
  CheckCircle2,
  Copy,
  Download,
  Eye,
  EyeOff,
  KeyRound,
  RefreshCw,
  Server,
  Shield,
} from 'lucide-react';
import { type FormEvent, useState } from 'react';
import { PasswordStrengthBar } from '../components/PasswordStrengthBar.js';
import type { PlatformAdapter } from '../platform.js';

export interface AuthViewProps {
  session: VaultSession;
  platform: PlatformAdapter;
  initialServerUrl: string;
  invitationServerUrl?: string;
  sessionNotice: string | null;
  onDismissNotice: () => void;
  onRegisteredWithRecoveryKey: (recoveryKeyFormatted: string, email: string) => void;
  onNotify: (kind: 'info' | 'success' | 'error', text: string) => void;
}

/**
 * 认证与引导页：服务器连通性检测、登录、零知识注册、恢复码重置主密码
 */
export function AuthView({
  session,
  platform,
  initialServerUrl,
  invitationServerUrl,
  sessionNotice,
  onDismissNotice,
  onRegisteredWithRecoveryKey,
  onNotify,
}: AuthViewProps) {
  const [mode, setMode] = useState<'login' | 'register' | 'recover'>('login');
  const [serverUrl, setServerUrl] = useState(
    initialServerUrl || 'http://127.0.0.1:8080',
  );
  const [healthState, setHealthState] = useState<{
    status: 'idle' | 'checking' | 'ok' | 'error';
    detail?: string;
  }>({ status: 'idle' });

  const [email, setEmail] = useState('');
  const [registrationCode, setRegistrationCode] = useState('');
  const requiresRegistrationCode =
    mode === 'register' && serverUrl.trim().replace(/\/+$/, '') === invitationServerUrl;
  const [masterPassword, setMasterPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [recoveryKey, setRecoveryKey] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const handleCheckServer = async () => {
    setHealthState({ status: 'checking' });
    setErrorMsg(null);
    try {
      const res = await session.checkServerHealth(serverUrl);
      setHealthState({
        status: 'ok',
        detail: `已连接（v${res.version}）`,
      });
    } catch (err) {
      setHealthState({
        status: 'error',
        detail: formatErrorMessage(err),
      });
    }
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    onDismissNotice();

    if (!serverUrl.trim()) {
      setErrorMsg('请先填写服务端地址');
      return;
    }
    if (!email.trim()) {
      setErrorMsg('请输入邮箱地址');
      return;
    }
    if (!masterPassword) {
      setErrorMsg('请输入主密码');
      return;
    }

    if ((mode === 'register' || mode === 'recover') && masterPassword !== confirmPassword) {
      setErrorMsg('两次输入的主密码不一致');
      return;
    }

    if ((mode === 'register' || mode === 'recover') && masterPassword.length < 8) {
      setErrorMsg('主密码长度建议至少 8 位');
      return;
    }

    setSubmitting(true);
    await new Promise((r) => setTimeout(r, 16));
    try {
      if (mode === 'login') {
        await session.login({
          serverUrl,
          email,
          masterPassword,
          deviceName: platform.deviceName,
          platform: platform.platform,
        });
        onNotify('success', '登录成功，密码库已解锁');
      } else if (mode === 'register') {
        const res = await session.register({
          serverUrl,
          registrationCode: requiresRegistrationCode ? registrationCode.trim() : undefined,
          email,
          masterPassword,
          deviceName: platform.deviceName,
          platform: platform.platform,
        });
        onRegisteredWithRecoveryKey(res.recoveryKeyFormatted, email.trim().toLowerCase());
      } else {
        if (!recoveryKey.trim()) {
          setErrorMsg('请输入恢复码（ZV1-...）');
          setSubmitting(false);
          return;
        }
        await session.recoverWithRecoveryKey({
          serverUrl,
          email,
          recoveryKey,
          newMasterPassword: masterPassword,
        });
        setMasterPassword('');
        setConfirmPassword('');
        setRecoveryKey('');
        setMode('login');
        onNotify('success', '主密码已通过恢复码重置，请使用新主密码登录');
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
            <Shield size={22} />
          </div>
          <div>
            <div style={{ fontSize: 18, fontWeight: 700, letterSpacing: '-0.02em' }}>
              ZeroVault
            </div>
            <div style={{ fontSize: 12.5, color: 'var(--zv-text-muted)' }}>
              端到端零知识加密密码库
            </div>
          </div>
        </div>

        {sessionNotice ? (
          <div
            style={{
              display: 'flex',
              alignItems: 'flex-start',
              gap: 8,
              padding: '10px 12px',
              borderRadius: 'var(--zv-radius-sm)',
              background: 'var(--zv-warn-soft)',
              color: 'var(--zv-warn)',
              fontSize: 12.5,
              marginBottom: 14,
            }}
          >
            <AlertTriangle size={16} style={{ flexShrink: 0, marginTop: 1 }} />
            <span style={{ flex: 1 }}>{sessionNotice}</span>
          </div>
        ) : null}

        {/* 服务器地址与连通性检测 */}
        <div style={{ marginBottom: 16 }}>
          <label className="zv-label" htmlFor="zv-server-url">
            服务端地址
          </label>
          <div style={{ display: 'flex', gap: 6 }}>
            <div style={{ position: 'relative', flex: 1 }}>
              <Server
                size={14}
                style={{
                  position: 'absolute',
                  left: 10,
                  top: '50%',
                  transform: 'translateY(-50%)',
                  color: 'var(--zv-text-muted)',
                }}
              />
              <input
                id="zv-server-url"
                type="url"
                className="zv-input zv-mono"
                style={{ paddingLeft: 30 }}
                placeholder="https://vault.example.com"
                value={serverUrl}
                onChange={(e) => {
                  setServerUrl(e.target.value);
                  setHealthState({ status: 'idle' });
                }}
              />
            </div>
            <button
              type="button"
              className="zv-btn"
              onClick={() => void handleCheckServer()}
              disabled={healthState.status === 'checking'}
            >
              <RefreshCw
                size={13}
                style={{
                  animation:
                    healthState.status === 'checking'
                      ? 'spin 1s linear infinite'
                      : undefined,
                }}
              />
              检测
            </button>
          </div>
          {healthState.status === 'ok' ? (
            <div
              style={{
                display: 'flex',
                alignItems: 'center',
                gap: 5,
                marginTop: 5,
                fontSize: 12,
                color: 'var(--zv-success)',
              }}
            >
              <CheckCircle2 size={13} />
              <span>{healthState.detail}</span>
            </div>
          ) : null}
          {healthState.status === 'error' ? (
            <div
              style={{
                marginTop: 5,
                fontSize: 12,
                color: 'var(--zv-danger)',
              }}
            >
              连接失败：{healthState.detail}
            </div>
          ) : null}
        </div>

        <div className="zv-tabs" role="tablist">
          <button
            type="button"
            role="tab"
            aria-selected={mode === 'login'}
            className={`zv-tab ${mode === 'login' ? 'active' : ''}`}
            onClick={() => {
              setMode('login');
              setErrorMsg(null);
            }}
          >
            登录
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={mode === 'register'}
            className={`zv-tab ${mode === 'register' ? 'active' : ''}`}
            onClick={() => {
              setMode('register');
              setErrorMsg(null);
            }}
          >
            注册账号
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={mode === 'recover'}
            className={`zv-tab ${mode === 'recover' ? 'active' : ''}`}
            onClick={() => {
              setMode('recover');
              setErrorMsg(null);
            }}
          >
            恢复密码
          </button>
        </div>

        <form onSubmit={(e) => void handleSubmit(e)} style={{ display: 'flex', flexDirection: 'column', gap: 13 }}>
          <div>
            <label className="zv-label" htmlFor="zv-auth-email">
              邮箱地址
            </label>
            <input
              id="zv-auth-email"
              type="email"
              required
              autoComplete="email"
              className="zv-input"
              placeholder="you@example.com"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
            />
          </div>

          {mode === 'recover' ? (
            <div>
              <label className="zv-label" htmlFor="zv-auth-recovery">
                恢复码（ZV1-...）
              </label>
              <textarea
                id="zv-auth-recovery"
                className="zv-textarea zv-mono"
                style={{ minHeight: 72 }}
                placeholder="ZV1-XXXXX-XXXXX-..."
                value={recoveryKey}
                onChange={(e) => setRecoveryKey(e.target.value)}
              />
            </div>
          ) : null}

          <div>
            <label className="zv-label" htmlFor="zv-auth-password">
              {mode === 'recover' ? '新主密码' : '主密码'}
            </label>
            <div style={{ position: 'relative' }}>
              <input
                id="zv-auth-password"
                type={showPassword ? 'text' : 'password'}
                required
                autoComplete={mode === 'login' ? 'current-password' : 'new-password'}
                className="zv-input"
                style={{ paddingRight: 36 }}
                placeholder="主密码绝不离开本设备"
                value={masterPassword}
                onChange={(e) => setMasterPassword(e.target.value)}
              />
              <button
                type="button"
                className="zv-btn zv-btn-ghost zv-btn-icon"
                style={{ position: 'absolute', right: 3, top: 2 }}
                onClick={() => setShowPassword((v) => !v)}
                aria-label={showPassword ? '隐藏主密码' : '显示主密码'}
              >
                {showPassword ? <EyeOff size={15} /> : <Eye size={15} />}
              </button>
            </div>
          </div>

          {requiresRegistrationCode ? (
            <div>
              <label className="zv-label" htmlFor="zv-auth-invitation">注册邀请码</label>
              <input
                id="zv-auth-invitation"
                type="password"
                required
                autoComplete="off"
                className="zv-input"
                value={registrationCode}
                onChange={(e) => setRegistrationCode(e.target.value)}
              />
            </div>
          ) : null}

          {mode === 'register' || mode === 'recover' ? (
            <>
              <PasswordStrengthBar password={masterPassword} />
              <div>
                <label className="zv-label" htmlFor="zv-auth-confirm">
                  确认主密码
                </label>
                <input
                  id="zv-auth-confirm"
                  type={showPassword ? 'text' : 'password'}
                  required
                  autoComplete="new-password"
                  className="zv-input"
                  placeholder="再次输入主密码"
                  value={confirmPassword}
                  onChange={(e) => setConfirmPassword(e.target.value)}
                />
              </div>
            </>
          ) : null}

          {errorMsg ? (
            <div
              style={{
                padding: '9px 11px',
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
            style={{ height: 38, marginTop: 4 }}
            disabled={submitting}
          >
            <KeyRound size={15} />
            {submitting
              ? '正在本地派生密钥与认证…'
              : mode === 'login'
                ? '登录并解锁密码库'
                : mode === 'register'
                  ? '创建零知识账户'
                  : '验证恢复码并重置主密码'}
          </button>

          <div
            style={{
              fontSize: 11.5,
              color: 'var(--zv-text-muted)',
              textAlign: 'center',
              lineHeight: 1.5,
            }}
          >
            Argon2id 与 XChaCha20-Poly1305 运算均在本地 WebAssembly 中完成，服务端无法获取明文。
          </div>
        </form>
      </div>
    </div>
  );
}

/**
 * 注册成功后的恢复码一次性安全展示页
 */
export function RecoveryKeyOnboarding({
  email,
  recoveryKeyFormatted,
  platform,
  onCopy,
  onConfirmed,
}: {
  email: string;
  recoveryKeyFormatted: string;
  platform: PlatformAdapter;
  onCopy: (text: string) => void;
  onConfirmed: () => void;
}) {
  const [savedChecked, setSavedChecked] = useState(false);

  const handleDownload = async () => {
    const content = [
      'ZeroVault 账号紧急恢复码',
      '========================================',
      `账户邮箱: ${email}`,
      `生成时间: ${new Date().toISOString()}`,
      '',
      '恢复码（请妥善离线打印或保存，切勿上传至未加密网盘）：',
      recoveryKeyFormatted,
      '',
      '重要说明：',
      '- ZeroVault 采用零知识加密架构，服务端无法为您找回忘记的主密码。',
      '- 此恢复码是您遗忘主密码后唯一能够无损恢复加密数据的凭证。',
    ].join('\n');

    await platform.saveTextFile({
      filename: `zerovault-recovery-${email.replace(/[^a-z0-9._-]/gi, '_')}.txt`,
      content,
    });
  };

  return (
    <div className="zv-auth-shell">
      <div className="zv-auth-card zv-auth-card-wide">
        <div className="zv-auth-brand">
          <div
            className="zv-brand-mark"
            style={{ background: 'var(--zv-warn-soft)', color: 'var(--zv-warn)' }}
          >
            <KeyRound size={22} />
          </div>
          <div>
            <div style={{ fontSize: 17, fontWeight: 700 }}>
              请立即保存您的账户恢复码
            </div>
            <div style={{ fontSize: 12.5, color: 'var(--zv-text-muted)' }}>
              此恢复码仅在此刻展示一次，关闭页面后系统将不再保留
            </div>
          </div>
        </div>

        <p style={{ fontSize: 13, color: 'var(--zv-text-secondary)', marginTop: 0 }}>
          账号 <strong className="zv-mono">{email}</strong> 已创建成功。由于 ZeroVault 绝不向服务端传输主密码，如日后遗忘主密码，唯有此恢复码可以重置密码并保全所有密码库数据。
        </p>

        <div className="zv-recovery-box" data-testid="recovery-key-display">
          {recoveryKeyFormatted}
        </div>

        <div style={{ display: 'flex', gap: 10, marginTop: 14 }}>
          <button
            type="button"
            className="zv-btn"
            style={{ flex: 1 }}
            onClick={() => onCopy(recoveryKeyFormatted)}
          >
            <Copy size={14} />
            复制恢复码
          </button>
          <button
            type="button"
            className="zv-btn"
            style={{ flex: 1 }}
            onClick={() => void handleDownload()}
          >
            <Download size={14} />
            下载为 .txt 备份
          </button>
        </div>

        <label
          style={{
            display: 'flex',
            alignItems: 'center',
            gap: 9,
            marginTop: 18,
            padding: '10px 12px',
            borderRadius: 'var(--zv-radius-sm)',
            background: 'var(--zv-bg-subtle)',
            border: '1px solid var(--zv-border)',
            fontSize: 13,
            cursor: 'pointer',
          }}
        >
          <input
            type="checkbox"
            checked={savedChecked}
            onChange={(e) => setSavedChecked(e.target.checked)}
          />
          <span>我已妥善抄写或离线保存此恢复码，明白丢失将无法找回数据</span>
        </label>

        <button
          type="button"
          className="zv-btn zv-btn-primary"
          style={{ width: '100%', height: 38, marginTop: 16 }}
          disabled={!savedChecked}
          onClick={onConfirmed}
        >
          进入密码库工作台
        </button>
      </div>
    </div>
  );
}
