import { Copy, Eye, EyeOff } from 'lucide-react';
import { useState } from 'react';

function classifyChar(ch: string): 'letter' | 'digit' | 'symbol' {
  if (/^[a-zA-Z]$/.test(ch)) return 'letter';
  if (/^[0-9]$/.test(ch)) return 'digit';
  return 'symbol';
}

export interface PasswordDisplayProps {
  value: string;
  defaultRevealed?: boolean;
  onCopy?: (value: string) => void;
  copyLabel?: string;
}

/**
 * 密码等宽高亮展示组件：字母 / 数字 / 符号分色显示，支持显隐切换与安全复制
 */
export function PasswordDisplay({
  value,
  defaultRevealed = false,
  onCopy,
  copyLabel = '密码',
}: PasswordDisplayProps) {
  const [revealed, setRevealed] = useState(defaultRevealed);

  if (!value) {
    return <span style={{ color: 'var(--zv-text-muted)' }}>未设置</span>;
  }

  return (
    <div style={{ display: 'flex', alignItems: 'center', gap: 8, width: '100%' }}>
      <div
        className="zv-mono"
        style={{
          flex: 1,
          minWidth: 0,
          wordBreak: 'break-all',
          fontSize: 13.5,
          letterSpacing: revealed ? '0.02em' : '0.12em',
        }}
      >
        {revealed
          ? Array.from(value).map((ch, idx) => {
              const cls = classifyChar(ch);
              return (
                <span key={idx} className={`zv-pw-char-${cls}`}>
                  {ch}
                </span>
              );
            })
          : '••••••••••••'}
      </div>
      <div className="zv-field-actions">
        <button
          type="button"
          className="zv-btn zv-btn-ghost zv-btn-icon"
          title={revealed ? `隐藏${copyLabel}` : `显示${copyLabel}`}
          aria-label={revealed ? `隐藏${copyLabel}` : `显示${copyLabel}`}
          onClick={() => setRevealed((v) => !v)}
        >
          {revealed ? <EyeOff size={15} /> : <Eye size={15} />}
        </button>
        {onCopy ? (
          <button
            type="button"
            className="zv-btn zv-btn-ghost zv-btn-icon"
            title={`复制${copyLabel}`}
            aria-label={`复制${copyLabel}`}
            onClick={() => onCopy(value)}
          >
            <Copy size={15} />
          </button>
        ) : null}
      </div>
    </div>
  );
}
