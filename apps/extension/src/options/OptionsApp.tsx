import { formatErrorMessage, type ThemePreference } from '@zerovault/client';
import {
  AlertTriangle,
  Ban,
  CheckCircle2,
  Clock,
  Globe,
  Lock,
  LogOut,
  Monitor,
  Moon,
  Plus,
  RefreshCw,
  Server,
  Shield,
  Sun,
  Trash2,
} from 'lucide-react';
import { type FormEvent, useCallback, useEffect, useState } from 'react';
import { isInsecureRemoteHttpUrl, normalizeExcludedDomain } from '../background/security.js';
import { sendExtensionMessage } from '../shared/rpc.js';
import { applyThemePreference } from '../shared/theme.js';
import type {
  BackgroundRequestMessage,
  ExtensionStateSnapshot,
} from '../types/messages.js';

export function OptionsApp() {
  const [state, setState] = useState<ExtensionStateSnapshot | null>(null);
  const [serverUrl, setServerUrl] = useState('');
  const [confirmedInsecureHttp, setConfirmedInsecureHttp] = useState(false);
  const [domainInput, setDomainInput] = useState('');
  const [healthStatus, setHealthStatus] = useState<string | null>(null);
  const [notice, setNotice] = useState<{ type: 'ok' | 'err'; text: string } | null>(null);
  const [busy, setBusy] = useState(false);

  const loadState = useCallback(async () => {
    const snap = await sendExtensionMessage({ type: 'EXT_GET_STATE' });
    setState(snap);
    setServerUrl(snap.serverUrl);
    setConfirmedInsecureHttp(false);
    applyThemePreference(snap.preferences.theme);
  }, []);

  useEffect(() => {
    void loadState().catch((err) => {
      setNotice({ type: 'err', text: formatErrorMessage(err) });
    });
  }, [loadState]);

  const showOk = (text: string) => setNotice({ type: 'ok', text });
  const showErr = (text: string) => setNotice({ type: 'err', text });

  const isInsecureRemote = !state?.account && isInsecureRemoteHttpUrl(serverUrl);

  const handleSaveServerUrl = async (ev: FormEvent) => {
    ev.preventDefault();
    if (state?.account) {
      showErr('已登录状态下如需切换服务器，请先退出登录');
      return;
    }
    if (isInsecureRemote && !confirmedInsecureHttp) {
      showErr('该远程地址使用明文 HTTP，请先勾选下方风险确认或改用 HTTPS 地址');
      return;
    }
    setBusy(true);
    setHealthStatus(null);
    try {
      await sendExtensionMessage({
        type: 'EXT_SET_SERVER_URL',
        serverUrl,
        ...(isInsecureRemote ? { allowInsecureHttp: true } : {}),
      });
      const health = await sendExtensionMessage({
        type: 'EXT_CHECK_HEALTH',
        serverUrl,
        ...(isInsecureRemote ? { allowInsecureHttp: true } : {}),
      });
      setHealthStatus(`服务端在线 (${health.status} · v${health.version})`);
      await loadState();
      showOk('服务端地址已保存并校验连通');
    } catch (err) {
      showErr(formatErrorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  const handleUpdatePrefs = async (
    patch: Extract<BackgroundRequestMessage, { type: 'EXT_UPDATE_PREFERENCES' }>,
  ) => {
    try {
      const next = await sendExtensionMessage(patch);
      setState(next);
      applyThemePreference(next.preferences.theme);
      showOk('偏好设置已保存');
    } catch (err) {
      showErr(formatErrorMessage(err));
    }
  };

  const handleAddExcluded = async (ev: FormEvent) => {
    ev.preventDefault();
    const normalized = normalizeExcludedDomain(domainInput);
    if (!normalized) {
      showErr('请输入合法的域名或网址，例如 bank.example.com');
      return;
    }
    const current = state?.extPreferences.excludedDomains ?? [];
    if (current.includes(normalized)) {
      setDomainInput('');
      return;
    }
    await handleUpdatePrefs({
      type: 'EXT_UPDATE_PREFERENCES',
      extPreferences: {
        excludedDomains: [...current, normalized],
      },
    });
    setDomainInput('');
  };

  const handleRemoveExcluded = async (domain: string) => {
    const current = state?.extPreferences.excludedDomains ?? [];
    await handleUpdatePrefs({
      type: 'EXT_UPDATE_PREFERENCES',
      extPreferences: {
        excludedDomains: current.filter((d) => d !== domain),
      },
    });
  };

  const handleSyncNow = async () => {
    setBusy(true);
    try {
      const res = await sendExtensionMessage({ type: 'EXT_SYNC_NOW' });
      setState(res.state);
      showOk(`同步成功 · 最新版本 r${res.result.latestRevision}`);
    } catch (err) {
      showErr(formatErrorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  const handleLock = async () => {
    const next = await sendExtensionMessage({ type: 'EXT_LOCK' });
    setState(next);
    showOk('已立即锁定密码库并清空会话密钥');
  };

  const handleLogout = async () => {
    const next = await sendExtensionMessage({ type: 'EXT_LOGOUT' });
    setState(next);
    showOk('已退出登录并清空本地密文缓存');
  };

  if (!state) {
    return (
      <div className="zvo-page">
        <div style={{ color: 'var(--zv-text-muted)' }}>正在加载 ZeroVault 扩展设置…</div>
      </div>
    );
  }

  return (
    <div className="zvo-page">
      <div className="zvo-header">
        <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
          <div className="zv-brand-mark">
            <Shield size={20} />
          </div>
          <div>
            <h1 style={{ margin: 0, fontSize: 19, fontWeight: 700 }}>ZeroVault 扩展设置</h1>
            <div style={{ fontSize: 12.5, color: 'var(--zv-text-muted)' }}>
              Manifest V3 零知识密码管理与自动填充安全策略
            </div>
          </div>
        </div>

        <span
          className={`zv-badge ${
            state.status === 'unlocked'
              ? 'zv-badge-success'
              : state.status === 'locked'
                ? 'zv-badge-warn'
                : ''
          }`}
        >
          {state.status === 'unlocked'
            ? '已解锁'
            : state.status === 'locked'
              ? '已锁定'
              : '未登录'}
        </span>
      </div>

      {notice ? (
        <div
          className={`zv-badge ${notice.type === 'ok' ? 'zv-badge-success' : 'zv-badge-danger'}`}
          style={{
            padding: '9px 14px',
            borderRadius: 'var(--zv-radius-md)',
            fontSize: 12.5,
            justifyContent: 'flex-start',
          }}
        >
          <CheckCircle2 size={14} />
          {notice.text}
        </div>
      ) : null}

      {/* 服务器与账户 */}
      <section className="zvo-card">
        <div className="zvo-card-title">
          <Server size={16} />
          服务器与账户同步
        </div>

        <form onSubmit={(e) => void handleSaveServerUrl(e)} style={{ display: 'flex', gap: 8 }}>
          <input
            className="zv-input"
            type="url"
            placeholder="https://zerovault.example.com"
            value={serverUrl}
            onChange={(e) => {
              setServerUrl(e.target.value);
              setConfirmedInsecureHttp(false);
            }}
            readOnly={Boolean(state.account)}
            disabled={busy || Boolean(state.account)}
            required
          />
          <button
            type="submit"
            className="zv-btn zv-btn-primary"
            disabled={
              busy ||
              Boolean(state.account) ||
              (isInsecureRemote && !confirmedInsecureHttp)
            }
          >
            保存并测试连通
          </button>
        </form>

        {state.account ? (
          <div style={{ fontSize: 12, color: 'var(--zv-text-muted)' }}>
            已登录状态下如需切换服务器，请先退出登录。
          </div>
        ) : null}

        {isInsecureRemote ? (
          <div
            style={{
              background: 'var(--zv-warn-soft)',
              border: '1px solid var(--zv-warn)',
              borderRadius: 'var(--zv-radius-md)',
              padding: '10px 12px',
              display: 'flex',
              flexDirection: 'column',
              gap: 8,
              fontSize: 12,
              color: 'var(--zv-warn)',
            }}
          >
            <div style={{ display: 'flex', alignItems: 'flex-start', gap: 6, lineHeight: 1.5 }}>
              <AlertTriangle size={15} style={{ flexShrink: 0, marginTop: 1 }} />
              <span>
                检测到非 HTTPS 且非本地回环（localhost / 127.0.0.1 / [::1]）的服务端地址。使用明文 HTTP
                传输可能暴露同步元数据与会话令牌，请优先配置 HTTPS。
              </span>
            </div>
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
              <span>我已知晓明文 HTTP 传输风险，仍确认连接该非加密地址</span>
            </label>
          </div>
        ) : null}

        {healthStatus ? (
          <div style={{ fontSize: 12.5, color: 'var(--zv-success)' }}>{healthStatus}</div>
        ) : null}

        {state.account ? (
          <div
            style={{
              borderTop: '1px solid var(--zv-border)',
              paddingTop: 12,
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              flexWrap: 'wrap',
              gap: 12,
            }}
          >
            <div>
              <div style={{ fontSize: 13.5, fontWeight: 600 }}>{state.account.email}</div>
              <div style={{ fontSize: 12, color: 'var(--zv-text-muted)' }}>
                设备 ID：<span className="zv-mono">{state.account.deviceId.slice(0, 8)}</span> ·
                当前修订：<span className="zv-mono">r{state.syncStatus.latestRevision}</span> ·
                待推送：<span className="zv-mono">{state.syncStatus.pendingCount}</span>
              </div>
            </div>

            <div style={{ display: 'flex', gap: 8 }}>
              <button
                type="button"
                className="zv-btn zv-btn-sm"
                disabled={busy}
                onClick={() => void handleSyncNow()}
              >
                <RefreshCw size={13} />
                立即同步
              </button>
              {state.status === 'unlocked' ? (
                <button
                  type="button"
                  className="zv-btn zv-btn-sm"
                  onClick={() => void handleLock()}
                >
                  <Lock size={13} />
                  立即锁定
                </button>
              ) : null}
              <button
                type="button"
                className="zv-btn zv-btn-danger zv-btn-sm"
                onClick={() => void handleLogout()}
              >
                <LogOut size={13} />
                退出登录
              </button>
            </div>
          </div>
        ) : (
          <div style={{ fontSize: 12.5, color: 'var(--zv-text-muted)' }}>
            当前尚未登录账户，请点击浏览器工具栏 ZeroVault 图标登录或注册。
          </div>
        )}
      </section>

      {/* 安全与锁定 */}
      <section className="zvo-card">
        <div className="zvo-card-title">
          <Clock size={16} />
          会话安全与自动清理
        </div>

        <div className="zvo-row">
          <div>
            <div style={{ fontSize: 13.5, fontWeight: 600 }}>空闲自动锁定</div>
            <div className="zvo-row-desc">
              基于 Service Worker Alarm 定时器；锁定时立即擦除内存与会话 VaultKey
            </div>
          </div>
          <select
            className="zv-select"
            style={{ width: 170 }}
            value={state.preferences.autoLockMinutes}
            onChange={(e) =>
              void handleUpdatePrefs({
                type: 'EXT_UPDATE_PREFERENCES',
                preferences: { autoLockMinutes: Number(e.target.value) },
              })
            }
          >
            <option value={1}>1 分钟</option>
            <option value={5}>5 分钟</option>
            <option value={15}>15 分钟</option>
            <option value={30}>30 分钟</option>
            <option value={0}>仅浏览器关闭时锁定</option>
          </select>
        </div>

        <div className="zvo-row" style={{ borderTop: '1px solid var(--zv-border)', paddingTop: 12 }}>
          <div>
            <div style={{ fontSize: 13.5, fontWeight: 600 }}>剪贴板自动清理</div>
            <div className="zvo-row-desc">复制密码或 TOTP 动态码后自动覆写剪贴板</div>
          </div>
          <select
            className="zv-select"
            style={{ width: 170 }}
            value={state.preferences.clipboardClearSeconds}
            onChange={(e) =>
              void handleUpdatePrefs({
                type: 'EXT_UPDATE_PREFERENCES',
                preferences: { clipboardClearSeconds: Number(e.target.value) },
              })
            }
          >
            <option value={15}>15 秒</option>
            <option value={30}>30 秒</option>
            <option value={60}>60 秒</option>
            <option value={0}>关闭自动清理</option>
          </select>
        </div>
      </section>

      {/* 自动填充偏好 */}
      <section className="zvo-card">
        <div className="zvo-card-title">
          <Globe size={16} />
          自动填充与站点策略
        </div>

        <label className="zvo-row" style={{ cursor: 'pointer' }}>
          <div>
            <div style={{ fontSize: 13.5, fontWeight: 600 }}>显示输入框内联图标</div>
            <div className="zvo-row-desc">
              使用 Closed Shadow DOM 在账号/密码输入框旁展示安全隔离填充微标
            </div>
          </div>
          <input
            type="checkbox"
            checked={state.extPreferences.enableInlineAutofill}
            onChange={(e) =>
              void handleUpdatePrefs({
                type: 'EXT_UPDATE_PREFERENCES',
                extPreferences: { enableInlineAutofill: e.target.checked },
              })
            }
          />
        </label>

        <label
          className="zvo-row"
          style={{
            borderTop: '1px solid var(--zv-border)',
            paddingTop: 12,
            cursor: 'pointer',
          }}
        >
          <div>
            <div style={{ fontSize: 13.5, fontWeight: 600 }}>提交表单后提示保存/更新凭据</div>
            <div className="zvo-row-desc">
              检测到登录或改密提交且与现有记录不同时弹出确认提示条
            </div>
          </div>
          <input
            type="checkbox"
            checked={state.extPreferences.enableSavePrompt}
            onChange={(e) =>
              void handleUpdatePrefs({
                type: 'EXT_UPDATE_PREFERENCES',
                extPreferences: { enableSavePrompt: e.target.checked },
              })
            }
          />
        </label>

        <div style={{ borderTop: '1px solid var(--zv-border)', paddingTop: 12 }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 6, marginBottom: 6 }}>
            <Ban size={14} style={{ color: 'var(--zv-text-muted)' }} />
            <span style={{ fontSize: 13.5, fontWeight: 600 }}>排除域名黑名单</span>
          </div>
          <div className="zvo-row-desc" style={{ marginBottom: 10 }}>
            黑名单中的域名（含其子域名）不会展示内联填充图标、不匹配凭据也不弹出保存提示。
          </div>

          <form onSubmit={(e) => void handleAddExcluded(e)} style={{ display: 'flex', gap: 8 }}>
            <input
              className="zv-input zv-mono"
              placeholder="输入域名，例如 bank.example.com"
              value={domainInput}
              onChange={(e) => setDomainInput(e.target.value)}
            />
            <button type="submit" className="zv-btn">
              <Plus size={14} />
              添加域名
            </button>
          </form>

          {state.extPreferences.excludedDomains.length > 0 ? (
            <div className="zvo-domain-list" style={{ marginTop: 10 }}>
              {state.extPreferences.excludedDomains.map((domain) => (
                <span key={domain} className="zvo-domain-chip zv-mono">
                  {domain}
                  <button
                    type="button"
                    aria-label={`移除 ${domain}`}
                    style={{
                      border: 'none',
                      background: 'transparent',
                      padding: 0,
                      cursor: 'pointer',
                      color: 'var(--zv-text-muted)',
                      display: 'inline-flex',
                    }}
                    onClick={() => void handleRemoveExcluded(domain)}
                  >
                    <Trash2 size={12} />
                  </button>
                </span>
              ))}
            </div>
          ) : (
            <div style={{ marginTop: 8, fontSize: 12, color: 'var(--zv-text-muted)' }}>
              暂无排除域名
            </div>
          )}
        </div>
      </section>

      {/* 外观主题 */}
      <section className="zvo-card">
        <div className="zvo-card-title">
          <Sun size={16} />
          外观主题
        </div>

        <div className="zvo-theme-group">
          {(
            [
              { value: 'system', label: '跟随系统', icon: Monitor },
              { value: 'light', label: '浅色模式', icon: Sun },
              { value: 'dark', label: '深色模式', icon: Moon },
            ] as Array<{ value: ThemePreference; label: string; icon: typeof Sun }>
          ).map((opt) => {
            const Icon = opt.icon;
            const active = state.preferences.theme === opt.value;
            return (
              <button
                key={opt.value}
                type="button"
                className={`zv-btn ${active ? 'zv-btn-primary' : ''}`}
                onClick={() =>
                  void handleUpdatePrefs({
                    type: 'EXT_UPDATE_PREFERENCES',
                    preferences: { theme: opt.value },
                  })
                }
              >
                <Icon size={14} />
                {opt.label}
              </button>
            );
          })}
        </div>
      </section>
    </div>
  );
}
