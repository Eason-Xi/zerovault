import { formatErrorMessage } from '@zerovault/client';
import { useEffect, useState, type FormEvent } from 'react';
import type { LocalUnlockAdapter, LocalUnlockMethod } from '../platform.js';

export function LocalUnlockSettings({ adapter }: { adapter: LocalUnlockAdapter }) {
  const [status, setStatus] = useState<Awaited<ReturnType<LocalUnlockAdapter['status']>>>();
  const [method, setMethod] = useState<LocalUnlockMethod | 'pin_clear' | null>(null);
  const [password, setPassword] = useState('');
  const [pin, setPin] = useState('');
  const [confirmation, setConfirmation] = useState('');
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState('');

  useEffect(() => {
    let active = true;
    void adapter.status().then((value) => {
      if (active) setStatus(value);
    }).catch(() => {
      if (active) setMessage('无法读取本机解锁状态');
    });
    return () => { active = false; };
  }, [adapter]);

  const run = async (action: () => Promise<void>, success: string) => {
    setBusy(true);
    setMessage('');
    try {
      await action();
      setMethod(null);
      setMessage(success);
    } catch (error) {
      setMessage(formatErrorMessage(error));
    } finally {
      setPassword('');
      setPin('');
      setConfirmation('');
      setBusy(false);
      void adapter.status().then(setStatus).catch(() => {});
    }
  };

  const submit = (event: FormEvent) => {
    event.preventDefault();
    if (method === 'pin_clear') {
      void run(() => adapter.disable('pin', password), '已关闭 PIN');
    } else if (method) {
      void run(() => adapter.enable(method, password, pin, confirmation), '本机解锁设置已保存');
    }
  };

  return (
    <section style={{ display: 'grid', gap: 8 }}>
      <strong>本机解锁</strong>
      <span>可用 Touch ID 或 PIN 解锁这台 Mac 上的密码库。重新登录仍需主密码。</span>
      {status ? (
        <>
          <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
            <button type="button" className="zv-btn" disabled={busy || (status.touchState !== 'ready' && status.touchState !== 'reenroll')}
              onClick={() => setMethod('touch_id')}>
              {status.touchConfigured ? '重新开启 Touch ID' : '开启 Touch ID'}
            </button>
            {status.touchConfigured ? (
              <button type="button" className="zv-btn" disabled={busy}
                onClick={() => void run(() => adapter.disable('touch_id'), '已关闭 Touch ID')}>
                关闭 Touch ID
              </button>
            ) : null}
            <button type="button" className="zv-btn" disabled={busy || !status.pinAvailable}
              onClick={() => setMethod('pin')}>
              {status.pinConfigured ? '修改或重置 PIN' : '设置 PIN'}
            </button>
            {status.pinConfigured ? (
              <button type="button" className="zv-btn" disabled={busy}
                onClick={() => setMethod('pin_clear')}>
                关闭 PIN
              </button>
            ) : null}
          </div>
          {status.touchState !== 'ready' ? (
            <span>{status.touchState === 'reenroll'
              ? '请在系统设置完成指纹录入，再重新开启 Touch ID。'
               : status.touchState === 'signing' ? null : 'Touch ID 暂不可用。'}</span>
          ) : null}
          {!status.pinAvailable ? <span>{status.touchState === 'signing'
            ? '此客户端缺少访问受保护钥匙串的签名授权，请使用主密码。'
            : '当前无法访问受保护的系统钥匙串。'}</span> : null}
        </>
      ) : null}
      {method ? (
        <form onSubmit={submit} style={{ display: 'grid', gap: 8 }}>
          <label>
            当前主密码
            <input required type="password" autoComplete="current-password" className="zv-input"
              value={password} onChange={(event) => setPassword(event.target.value)} disabled={busy} />
          </label>
          {method === 'pin' ? (
            <>
              <label>
                新 PIN（6 至 12 位数字）
                <input required type="password" inputMode="numeric" autoComplete="new-password"
                  pattern="[0-9]{6,12}" maxLength={12} className="zv-input"
                  value={pin} onChange={(event) => setPin(event.target.value)} disabled={busy} />
              </label>
              <label>
                确认 PIN
                <input required type="password" inputMode="numeric" autoComplete="off"
                  pattern="[0-9]{6,12}" maxLength={12} className="zv-input"
                  value={confirmation} onChange={(event) => setConfirmation(event.target.value)} disabled={busy} />
              </label>
            </>
          ) : null}
          <div style={{ display: 'flex', gap: 8 }}>
            <button type="submit" className="zv-btn zv-btn-primary" disabled={busy}>
              {busy ? '正在验证…' : method === 'pin' ? '保存 PIN' : method === 'pin_clear' ? '验证并关闭 PIN' : '验证并开启 Touch ID'}
            </button>
            <button type="button" className="zv-btn" disabled={busy} onClick={() => {
              setMethod(null);
              setPassword('');
              setPin('');
              setConfirmation('');
            }}>取消</button>
          </div>
        </form>
      ) : null}
      {message ? <div role="status">{message}</div> : null}
    </section>
  );
}
