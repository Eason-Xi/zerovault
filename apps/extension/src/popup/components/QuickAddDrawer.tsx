import { formatErrorMessage } from '@zerovault/client';
import { ArrowLeft, Dices, Eye, EyeOff, Save } from 'lucide-react';
import { type FormEvent, useState } from 'react';
import { sendExtensionMessage } from '../../shared/rpc.js';
import type { ActiveTabContext, ExtensionStateSnapshot } from '../../types/messages.js';

export interface QuickAddDrawerProps {
  activeTab: ActiveTabContext;
  onClose: () => void;
  onCreated: (state: ExtensionStateSnapshot) => void;
}

function deriveInitialOrigin(activeTab: ActiveTabContext): string {
  if (!activeTab.url) return '';
  try {
    const parsed = new URL(activeTab.url);
    if (parsed.protocol === 'https:' || parsed.protocol === 'http:') {
      return parsed.origin;
    }
  } catch {
    // 忽略非法 URL
  }
  return '';
}

export function QuickAddDrawer({
  activeTab,
  onClose,
  onCreated,
}: QuickAddDrawerProps) {
  const [name, setName] = useState(activeTab.host || activeTab.title || '');
  const [uri, setUri] = useState(deriveInitialOrigin(activeTab));
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [totp, setTotp] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleGenerate = async () => {
    try {
      const res = await sendExtensionMessage({ type: 'EXT_GENERATE_PASSWORD' });
      setPassword(res.password);
      setShowPassword(true);
    } catch (err) {
      setError(formatErrorMessage(err));
    }
  };

  const handleSubmit = async (ev: FormEvent) => {
    ev.preventDefault();
    if (!name.trim()) {
      setError('请输入条目名称');
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const cleanUri = uri.trim();
      const res = await sendExtensionMessage({
        type: 'EXT_CREATE_ITEM',
        input: {
          name: name.trim(),
          data: {
            type: 'login',
            username: username.trim(),
            password,
            uris: cleanUri ? [{ uri: cleanUri, match_mode: 'domain' }] : [],
            totp: totp.trim() || null,
            password_history: [],
          },
        },
      });
      onCreated(res.state);
    } catch (err) {
      setError(formatErrorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="zve-drawer">
      <div className="zve-topbar">
        <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
          <button
            type="button"
            className="zv-btn zv-btn-ghost zv-btn-icon"
            title="返回"
            onClick={onClose}
          >
            <ArrowLeft size={16} />
          </button>
          <span style={{ fontSize: 13.5, fontWeight: 700 }}>新增登录凭据</span>
        </div>
      </div>

      <form className="zve-body" onSubmit={(e) => void handleSubmit(e)}>
        <div className="zve-card">
          <div>
            <label className="zv-label">条目名称</label>
            <input
              className="zv-input"
              placeholder="例如 GitHub"
              value={name}
              onChange={(e) => setName(e.target.value)}
              autoFocus
              required
            />
          </div>

          <div>
            <label className="zv-label">网站地址 (URI)</label>
            <input
              className="zv-input zv-mono"
              placeholder="https://example.com"
              value={uri}
              onChange={(e) => setUri(e.target.value)}
            />
          </div>

          <div>
            <label className="zv-label">用户名 / 邮箱</label>
            <input
              className="zv-input"
              placeholder="alice@example.com"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
            />
          </div>

          <div>
            <label className="zv-label">密码</label>
            <div style={{ display: 'flex', gap: 6 }}>
              <input
                className="zv-input zv-mono"
                type={showPassword ? 'text' : 'password'}
                placeholder="输入或生成强密码"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
              />
              <button
                type="button"
                className="zv-btn zv-btn-icon"
                title={showPassword ? '隐藏密码' : '显示密码'}
                onClick={() => setShowPassword((v) => !v)}
              >
                {showPassword ? <EyeOff size={14} /> : <Eye size={14} />}
              </button>
              <button
                type="button"
                className="zv-btn zv-btn-icon"
                title="随机生成强密码"
                onClick={() => void handleGenerate()}
              >
                <Dices size={14} />
              </button>
            </div>
          </div>

          <div>
            <label className="zv-label">TOTP 密钥 / otpauth URI（可选）</label>
            <input
              className="zv-input zv-mono"
              placeholder="JBSWY3DPEHPK3PXP 或 otpauth://..."
              value={totp}
              onChange={(e) => setTotp(e.target.value)}
            />
          </div>

          {error ? (
            <div className="zv-badge zv-badge-danger" style={{ padding: '6px 10px' }}>
              {error}
            </div>
          ) : null}

          <div style={{ display: 'flex', gap: 8, marginTop: 4 }}>
            <button type="button" className="zv-btn" style={{ flex: 1 }} onClick={onClose}>
              取消
            </button>
            <button type="submit" className="zv-btn zv-btn-primary" style={{ flex: 1 }} disabled={busy}>
              <Save size={14} />
              {busy ? '加密保存中…' : '保存并同步'}
            </button>
          </div>
        </div>
      </form>
    </div>
  );
}
