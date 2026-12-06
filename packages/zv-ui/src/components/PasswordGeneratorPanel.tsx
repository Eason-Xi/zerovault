import {
  DEFAULT_PASSPHRASE_OPTIONS,
  DEFAULT_PASSWORD_OPTIONS,
  type PassphraseOptions,
  type PassphraseResult,
  type PasswordOptions,
} from '@zerovault/client';
import { Check, Copy, RefreshCw } from 'lucide-react';
import { useCallback, useEffect, useState } from 'react';
import { PasswordStrengthBar } from './PasswordStrengthBar.js';

export interface PasswordGeneratorPanelProps {
  generatePassword: (opts?: Partial<PasswordOptions>) => Promise<string>;
  generatePassphrase: (opts?: Partial<PassphraseOptions>) => Promise<PassphraseResult>;
  onCopy: (text: string, label: string) => void;
  /** 若提供此回调（如在编辑器内联打开），将展示「填入此密码」主按钮 */
  onUseValue?: (value: string) => void;
}

/**
 * 密码 & 助记词生成器（可独立用于弹窗或浏览器扩展，也可内联于密码输入框旁）
 */
export function PasswordGeneratorPanel({
  generatePassword,
  generatePassphrase,
  onCopy,
  onUseValue,
}: PasswordGeneratorPanelProps) {
  const [mode, setMode] = useState<'password' | 'passphrase'>('password');
  const [pwOpts, setPwOpts] = useState<PasswordOptions>({ ...DEFAULT_PASSWORD_OPTIONS });
  const [ppOpts, setPpOpts] = useState<PassphraseOptions>({ ...DEFAULT_PASSPHRASE_OPTIONS });
  const [value, setValue] = useState('');
  const [passphraseEntropy, setPassphraseEntropy] = useState<number | undefined>(undefined);
  const [error, setError] = useState<string | null>(null);

  const regenerate = useCallback(async () => {
    try {
      setError(null);
      if (mode === 'password') {
        const pw = await generatePassword(pwOpts);
        setValue(pw);
        setPassphraseEntropy(undefined);
      } else {
        const res = await generatePassphrase(ppOpts);
        setValue(res.passphrase);
        setPassphraseEntropy(res.entropy_bits);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : '生成失败');
    }
  }, [mode, pwOpts, ppOpts, generatePassword, generatePassphrase]);

  useEffect(() => {
    void regenerate();
  }, [regenerate]);

  const toggleCharset = (
    key: 'uppercase' | 'lowercase' | 'digits' | 'symbols',
  ) => {
    setPwOpts((prev) => {
      const next = { ...prev, [key]: !prev[key] };
      if (!next.uppercase && !next.lowercase && !next.digits && !next.symbols) {
        return prev;
      }
      return next;
    });
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
      <div className="zv-tabs" style={{ gridTemplateColumns: '1fr 1fr', marginBottom: 0 }}>
        <button
          type="button"
          className={`zv-tab ${mode === 'password' ? 'active' : ''}`}
          onClick={() => setMode('password')}
        >
          随机强密码
        </button>
        <button
          type="button"
          className={`zv-tab ${mode === 'passphrase' ? 'active' : ''}`}
          onClick={() => setMode('passphrase')}
        >
          高熵助记词
        </button>
      </div>

      {/* 结果展示区 */}
      <div
        style={{
          background: 'var(--zv-bg-subtle)',
          border: '1px solid var(--zv-border)',
          borderRadius: 'var(--zv-radius-md)',
          padding: '12px 14px',
          display: 'flex',
          flexDirection: 'column',
          gap: 10,
        }}
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
          <div
            className="zv-mono"
            style={{
              flex: 1,
              fontSize: 15,
              fontWeight: 600,
              wordBreak: 'break-all',
              lineHeight: 1.55,
            }}
          >
            {Array.from(value).map((ch, idx) => {
              const cls = /^[a-zA-Z]$/.test(ch)
                ? 'letter'
                : /^[0-9]$/.test(ch)
                  ? 'digit'
                  : 'symbol';
              return (
                <span key={idx} className={`zv-pw-char-${cls}`}>
                  {ch}
                </span>
              );
            })}
          </div>
          <button
            type="button"
            className="zv-btn zv-btn-ghost zv-btn-icon"
            title="重新生成"
            aria-label="重新生成"
            onClick={() => void regenerate()}
          >
            <RefreshCw size={15} />
          </button>
          <button
            type="button"
            className="zv-btn zv-btn-ghost zv-btn-icon"
            title="复制生成结果"
            aria-label="复制生成结果"
            onClick={() => onCopy(value, mode === 'password' ? '生成的密码' : '生成的助记词')}
          >
            <Copy size={15} />
          </button>
        </div>

        <PasswordStrengthBar
          password={value}
          entropyBitsOverride={mode === 'passphrase' ? passphraseEntropy : undefined}
        />
      </div>

      {error ? (
        <div className="zv-badge zv-badge-danger" style={{ padding: '6px 10px' }}>
          {error}
        </div>
      ) : null}

      {mode === 'password' ? (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
          <div>
            <div
              style={{
                display: 'flex',
                justifyContent: 'space-between',
                marginBottom: 4,
                fontSize: 12.5,
              }}
            >
              <span>密码长度</span>
              <span className="zv-mono" style={{ fontWeight: 600 }}>
                {pwOpts.length} 位
              </span>
            </div>
            <input
              type="range"
              min={8}
              max={64}
              value={pwOpts.length}
              onChange={(e) =>
                setPwOpts((p) => ({ ...p, length: Number(e.target.value) }))
              }
              style={{ width: '100%' }}
            />
          </div>

          <div
            style={{
              display: 'grid',
              gridTemplateColumns: 'repeat(2, minmax(0, 1fr))',
              gap: 8,
            }}
          >
            <label style={{ display: 'flex', alignItems: 'center', gap: 7, fontSize: 13 }}>
              <input
                type="checkbox"
                checked={pwOpts.uppercase}
                onChange={() => toggleCharset('uppercase')}
              />
              大写字母 (A-Z)
            </label>
            <label style={{ display: 'flex', alignItems: 'center', gap: 7, fontSize: 13 }}>
              <input
                type="checkbox"
                checked={pwOpts.lowercase}
                onChange={() => toggleCharset('lowercase')}
              />
              小写字母 (a-z)
            </label>
            <label style={{ display: 'flex', alignItems: 'center', gap: 7, fontSize: 13 }}>
              <input
                type="checkbox"
                checked={pwOpts.digits}
                onChange={() => toggleCharset('digits')}
              />
              数字 (0-9)
            </label>
            <label style={{ display: 'flex', alignItems: 'center', gap: 7, fontSize: 13 }}>
              <input
                type="checkbox"
                checked={pwOpts.symbols}
                onChange={() => toggleCharset('symbols')}
              />
              特殊符号 (!@#$)
            </label>
            <label style={{ display: 'flex', alignItems: 'center', gap: 7, fontSize: 13 }}>
              <input
                type="checkbox"
                checked={pwOpts.exclude_ambiguous}
                onChange={(e) =>
                  setPwOpts((p) => ({ ...p, exclude_ambiguous: e.target.checked }))
                }
              />
              排除易混淆 (0O1lI)
            </label>
            <label style={{ display: 'flex', alignItems: 'center', gap: 7, fontSize: 13 }}>
              <input
                type="checkbox"
                checked={pwOpts.require_each_selected}
                onChange={(e) =>
                  setPwOpts((p) => ({
                    ...p,
                    require_each_selected: e.target.checked,
                  }))
                }
              />
              必含所选各类字符
            </label>
          </div>
        </div>
      ) : (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
          <div>
            <div
              style={{
                display: 'flex',
                justifyContent: 'space-between',
                marginBottom: 4,
                fontSize: 12.5,
              }}
            >
              <span>词数</span>
              <span className="zv-mono" style={{ fontWeight: 600 }}>
                {ppOpts.words} 词
              </span>
            </div>
            <input
              type="range"
              min={3}
              max={16}
              value={ppOpts.words}
              onChange={(e) =>
                setPpOpts((p) => ({ ...p, words: Number(e.target.value) }))
              }
              style={{ width: '100%' }}
            />
          </div>

          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 10 }}>
            <div>
              <label className="zv-label">分隔符</label>
              <select
                className="zv-select"
                value={ppOpts.separator}
                onChange={(e) =>
                  setPpOpts((p) => ({ ...p, separator: e.target.value }))
                }
              >
                <option value="-">连字符 (-)</option>
                <option value="_">下划线 (_)</option>
                <option value=".">点号 (.)</option>
                <option value=" ">空格</option>
              </select>
            </div>
            <div
              style={{
                display: 'flex',
                flexDirection: 'column',
                justifyContent: 'flex-end',
                gap: 6,
              }}
            >
              <label style={{ display: 'flex', alignItems: 'center', gap: 7, fontSize: 13 }}>
                <input
                  type="checkbox"
                  checked={ppOpts.capitalize}
                  onChange={(e) =>
                    setPpOpts((p) => ({ ...p, capitalize: e.target.checked }))
                  }
                />
                首字母大写
              </label>
              <label style={{ display: 'flex', alignItems: 'center', gap: 7, fontSize: 13 }}>
                <input
                  type="checkbox"
                  checked={ppOpts.include_number}
                  onChange={(e) =>
                    setPpOpts((p) => ({ ...p, include_number: e.target.checked }))
                  }
                />
                附加随机数字
              </label>
            </div>
          </div>
        </div>
      )}

      <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8 }}>
        <button
          type="button"
          className="zv-btn"
          onClick={() => onCopy(value, mode === 'password' ? '密码' : '助记词')}
        >
          <Copy size={14} />
          复制结果
        </button>
        {onUseValue ? (
          <button
            type="button"
            className="zv-btn zv-btn-primary"
            onClick={() => onUseValue(value)}
          >
            <Check size={14} />
            填入此密码
          </button>
        ) : null}
      </div>
    </div>
  );
}
