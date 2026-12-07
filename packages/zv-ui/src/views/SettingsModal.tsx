import {
  type DeviceSummary,
  formatErrorMessage,
  type SyncStatus,
  type ThemePreference,
  type VaultSession,
} from '@zerovault/client';
import {
  KeyRound,
  Laptop,
  LogOut,
  RefreshCw,
  Shield,
  Trash2,
  X,
} from 'lucide-react';
import { type FormEvent, useCallback, useEffect, useState } from 'react';
import { PasswordStrengthBar } from '../components/PasswordStrengthBar.js';
import { formatDateTime } from '../utils/itemHelpers.js';

import { LocalUnlockSettings } from './LocalUnlockSettings.js';
import type { LocalUnlockAdapter } from '../platform.js';

export function SettingsModal({
  session,
  email,
  serverUrl,
  autoLockMinutes,
  clipboardClearSeconds,
  theme,
  syncStatus,
  localUnlock,
  onClose,
  onNotify,
}: {
  session: VaultSession;
  email: string;
  serverUrl: string;
  autoLockMinutes: number;
  clipboardClearSeconds: number;
  theme: ThemePreference;
  syncStatus: SyncStatus;
  localUnlock?: LocalUnlockAdapter;
  onClose: () => void;
  onNotify: (kind: 'info' | 'success' | 'error', text: string) => void;
}) {
  const [tab, setTab] = useState<'general' | 'password' | 'devices'>('general');

  // 改密表单
  const [oldPw, setOldPw] = useState('');
  const [newPw, setNewPw] = useState('');
  const [newPwConfirm, setNewPwConfirm] = useState('');
  const [rotating, setRotating] = useState(false);
  const [pwError, setPwError] = useState<string | null>(null);

  // 设备管理
  const [devices, setDevices] = useState<DeviceSummary[]>([]);
  const [loadingDevices, setLoadingDevices] = useState(false);
  const [devicesError, setDevicesError] = useState<string | null>(null);

  const loadDevices = useCallback(async () => {
    setLoadingDevices(true);
    setDevicesError(null);
    try {
      const list = await session.listDevices();
      setDevices(list);
    } catch (err) {
      setDevicesError(formatErrorMessage(err));
    } finally {
      setLoadingDevices(false);
    }
  }, [session]);

  useEffect(() => {
    if (tab === 'devices') {
      void loadDevices();
    }
  }, [tab, loadDevices]);

  const handleRotatePassword = async (e: FormEvent) => {
    e.preventDefault();
    setPwError(null);
    if (!oldPw || !newPw) {
      setPwError('请完整填写当前主密码与新主密码');
      return;
    }
    if (newPw !== newPwConfirm) {
      setPwError('两次输入的新主密码不一致');
      return;
    }
    if (newPw.length < 8) {
      setPwError('新主密码长度建议至少 8 位');
      return;
    }
    setRotating(true);
    try {
      await session.rotateMasterPassword({
        oldMasterPassword: oldPw,
        newMasterPassword: newPw,
      });
      setOldPw('');
      setNewPw('');
      setNewPwConfirm('');
      onNotify('success', '主密码修改成功，其他设备会话已自动吊销');
    } catch (err) {
      setPwError(formatErrorMessage(err));
    } finally {
      setRotating(false);
    }
  };

  return (
    <div className="zv-modal-backdrop" onClick={onClose}>
      <div className="zv-modal" onClick={(e) => e.stopPropagation()}>
        <div className="zv-modal-header">
          <strong style={{ fontSize: 15 }}>安全与设置中心</strong>
          <button
            type="button"
            className="zv-btn zv-btn-ghost zv-btn-icon"
            onClick={onClose}
            aria-label="关闭设置弹窗"
          >
            <X size={16} />
          </button>
        </div>

        <div className="zv-modal-body" style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
          <div className="zv-tabs" style={{ marginBottom: 0 }}>
            <button
              type="button"
              className={`zv-tab ${tab === 'general' ? 'active' : ''}`}
              onClick={() => setTab('general')}
            >
              偏好与同步
            </button>
            <button
              type="button"
              className={`zv-tab ${tab === 'password' ? 'active' : ''}`}
              onClick={() => setTab('password')}
            >
              修改主密码
            </button>
            <button
              type="button"
              className={`zv-tab ${tab === 'devices' ? 'active' : ''}`}
              onClick={() => setTab('devices')}
            >
              已登录设备
            </button>
          </div>

          {tab === 'general' && localUnlock ? <LocalUnlockSettings adapter={localUnlock} /> : null}
          {tab === 'general' ? (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
              <div className="zv-card" style={{ padding: 14 }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 8 }}>
                  <div>
                    <div style={{ fontWeight: 600 }}>{email}</div>
                    <div className="zv-mono" style={{ fontSize: 12, color: 'var(--zv-text-muted)' }}>
                      {serverUrl}
                    </div>
                  </div>
                  <button
                    type="button"
                    className="zv-btn zv-btn-danger zv-btn-sm"
                    onClick={() => {
                      onClose();
                      void session.logout();
                    }}
                  >
                    <LogOut size={13} />
                    退出登录
                  </button>
                </div>

                <div
                  style={{
                    display: 'flex',
                    flexWrap: 'wrap',
                    gap: 10,
                    alignItems: 'center',
                    justifyContent: 'space-between',
                    paddingTop: 10,
                    borderTop: '1px solid var(--zv-border)',
                    fontSize: 12,
                  }}
                >
                  <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8 }}>
                    <span className={`zv-badge ${syncStatus.isOnline ? 'zv-badge-success' : 'zv-badge-warn'}`}>
                      {syncStatus.isOnline ? '网络在线' : '离线模式'}
                    </span>
                    <span className="zv-badge">
                      WS：{syncStatus.wsStatus === 'connected' ? '已连接' : syncStatus.wsStatus === 'connecting' ? '连接中' : syncStatus.wsStatus === 'reconnecting' ? '重连中' : '未连接'}
                    </span>
                    <span className="zv-badge zv-mono">rev.{syncStatus.latestRevision}</span>
                    {syncStatus.pendingCount > 0 ? (
                      <span className="zv-badge zv-badge-warn">
                        待同步 {syncStatus.pendingCount}
                      </span>
                    ) : null}
                  </div>
                  <button
                    type="button"
                    className="zv-btn zv-btn-sm"
                    disabled={syncStatus.isSyncing}
                    onClick={() =>
                      void session
                        .syncNow()
                        .then((r) =>
                          onNotify(
                            'success',
                            `同步完成：推送 ${r.pushed}，拉取 ${r.pulled}（rev.${r.latestRevision}）`,
                          ),
                        )
                        .catch((err) => onNotify('error', formatErrorMessage(err)))
                    }
                  >
                    <RefreshCw size={13} />
                    立即同步
                  </button>
                </div>
                {syncStatus.lastSyncedAt ? (
                  <div style={{ fontSize: 11.5, color: 'var(--zv-text-muted)', marginTop: 6 }}>
                    上次同步：{formatDateTime(syncStatus.lastSyncedAt)}
                  </div>
                ) : null}
                {syncStatus.lastError ? (
                  <div style={{ fontSize: 12, color: 'var(--zv-danger)', marginTop: 6 }}>
                    最近同步异常：{syncStatus.lastError}
                  </div>
                ) : null}
              </div>

              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 12 }}>
                <div>
                  <label className="zv-label">主题外观</label>
                  <select
                    className="zv-select"
                    value={theme}
                    onChange={(e) =>
                      void session.updatePreferences({
                        theme: e.target.value as ThemePreference,
                      })
                    }
                  >
                    <option value="system">跟随系统</option>
                    <option value="light">浅色模式</option>
                    <option value="dark">深色模式</option>
                  </select>
                </div>

                <div>
                  <label className="zv-label">空闲自动锁定</label>
                  <select
                    className="zv-select"
                    value={autoLockMinutes}
                    onChange={(e) =>
                      void session.updatePreferences({
                        autoLockMinutes: Number(e.target.value),
                      })
                    }
                  >
                    <option value={1}>1 分钟</option>
                    <option value={5}>5 分钟</option>
                    <option value={15}>15 分钟</option>
                    <option value={30}>30 分钟</option>
                    <option value={0}>从不自动锁定</option>
                  </select>
                </div>
              </div>

              <div>
                <label className="zv-label">剪贴板敏感内容自动清空</label>
                <select
                  className="zv-select"
                  value={clipboardClearSeconds}
                  onChange={(e) =>
                    void session.updatePreferences({
                      clipboardClearSeconds: Number(e.target.value),
                    })
                  }
                >
                  <option value={15}>15 秒后清空</option>
                  <option value={30}>30 秒后清空（推荐）</option>
                  <option value={60}>60 秒后清空</option>
                  <option value={0}>关闭自动清空</option>
                </select>
              </div>
            </div>
          ) : null}

          {tab === 'password' ? (
            <form
              onSubmit={(e) => void handleRotatePassword(e)}
              style={{ display: 'flex', flexDirection: 'column', gap: 12 }}
            >
              <div
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  gap: 8,
                  padding: '9px 11px',
                  borderRadius: 'var(--zv-radius-sm)',
                  background: 'var(--zv-accent-soft)',
                  color: 'var(--zv-accent-text)',
                  fontSize: 12.5,
                }}
              >
                <Shield size={15} style={{ flexShrink: 0 }} />
                <span>
                  修改主密码仅重新封装 VaultKey，现有密码库条目无需重加密；操作成功后除本设备外其余设备会话将立即吊销。
                </span>
              </div>

              <div>
                <label className="zv-label">当前主密码</label>
                <input
                  type="password"
                  required
                  className="zv-input"
                  value={oldPw}
                  onChange={(e) => setOldPw(e.target.value)}
                />
              </div>

              <div>
                <label className="zv-label">新主密码</label>
                <input
                  type="password"
                  required
                  className="zv-input"
                  value={newPw}
                  onChange={(e) => setNewPw(e.target.value)}
                />
              </div>

              <PasswordStrengthBar password={newPw} />

              <div>
                <label className="zv-label">确认新主密码</label>
                <input
                  type="password"
                  required
                  className="zv-input"
                  value={newPwConfirm}
                  onChange={(e) => setNewPwConfirm(e.target.value)}
                />
              </div>

              {pwError ? (
                <div
                  style={{
                    padding: '8px 10px',
                    borderRadius: 'var(--zv-radius-sm)',
                    background: 'var(--zv-danger-soft)',
                    color: 'var(--zv-danger)',
                    fontSize: 12.5,
                  }}
                >
                  {pwError}
                </div>
              ) : null}

              <div style={{ display: 'flex', justifyContent: 'flex-end' }}>
                <button
                  type="submit"
                  className="zv-btn zv-btn-primary"
                  disabled={rotating}
                >
                  <KeyRound size={14} />
                  {rotating ? '正在轮换密钥…' : '确认修改主密码'}
                </button>
              </div>
            </form>
          ) : null}

          {tab === 'devices' ? (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                <span style={{ fontSize: 12.5, color: 'var(--zv-text-secondary)' }}>
                  管理名下所有已授权设备，踢出后对方 Access / Refresh Token 立即失效
                </span>
                <button
                  type="button"
                  className="zv-btn zv-btn-sm"
                  disabled={loadingDevices}
                  onClick={() => void loadDevices()}
                >
                  <RefreshCw size={13} />
                  刷新
                </button>
              </div>

              {devicesError ? (
                <div className="zv-badge zv-badge-danger" style={{ padding: '8px 10px' }}>
                  {devicesError}
                </div>
              ) : null}

              {loadingDevices && devices.length === 0 ? (
                <div style={{ padding: 20, textAlign: 'center', color: 'var(--zv-text-muted)' }}>
                  加载设备列表中…
                </div>
              ) : (
                devices.map((dev) => (
                  <div
                    key={dev.id}
                    className="zv-card"
                    style={{
                      padding: '10px 12px',
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'space-between',
                      gap: 10,
                    }}
                  >
                    <div style={{ display: 'flex', alignItems: 'center', gap: 10, minWidth: 0 }}>
                      <Laptop size={17} style={{ color: 'var(--zv-text-secondary)', flexShrink: 0 }} />
                      <div style={{ minWidth: 0 }}>
                        <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                          <strong style={{ fontSize: 13.5 }}>{dev.device_name}</strong>
                          <span className="zv-badge">{dev.platform}</span>
                          {dev.is_current ? (
                            <span className="zv-badge zv-badge-accent">当前设备</span>
                          ) : null}
                          {dev.revoked ? (
                            <span className="zv-badge zv-badge-danger">已吊销</span>
                          ) : null}
                        </div>
                        <div style={{ fontSize: 11.5, color: 'var(--zv-text-muted)', marginTop: 2 }}>
                          最近活跃：{formatDateTime(dev.last_seen_at)}
                        </div>
                      </div>
                    </div>

                    {!dev.revoked ? (
                      <button
                        type="button"
                        className="zv-btn zv-btn-danger zv-btn-sm"
                        onClick={async () => {
                          try {
                            await session.revokeDevice(dev.id);
                            onNotify('success', `已踢出设备「${dev.device_name}」`);
                            if (!dev.is_current) {
                              await loadDevices();
                            }
                          } catch (err) {
                            onNotify('error', formatErrorMessage(err));
                          }
                        }}
                      >
                        <Trash2 size={13} />
                        {dev.is_current ? '注销并退出' : '踢出'}
                      </button>
                    ) : null}
                  </div>
                ))
              )}
            </div>
          ) : null}
        </div>
      </div>
    </div>
  );
}
