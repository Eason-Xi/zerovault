import type { TotpCode } from '@zerovault/client';
import { Copy } from 'lucide-react';
import { useEffect, useState } from 'react';

export interface TotpCodeCardProps {
  /** Base32 密钥或 otpauth://totp/... URI */
  input: string;
  generateTotp: (input: string, unixSecs?: number) => Promise<TotpCode>;
  onCopy: (code: string) => void;
}

function formatTotpDigits(code: string): string {
  if (code.length === 6) {
    return `${code.slice(0, 3)} ${code.slice(3)}`;
  }
  if (code.length === 8) {
    return `${code.slice(0, 4)} ${code.slice(4)}`;
  }
  return code;
}

/**
 * 实时 TOTP 验证码与 SVG 圆形倒计时环（最后 5 秒自动切换暖色提醒）
 */
export function TotpCodeCard({ input, generateTotp, onCopy }: TotpCodeCardProps) {
  const [totp, setTotp] = useState<TotpCode | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;

    const tick = async () => {
      try {
        const res = await generateTotp(input);
        if (!cancelled) {
          setTotp(res);
          setError(null);
        }
      } catch (err) {
        if (!cancelled) {
          setError(err instanceof Error ? err.message : 'TOTP 配置无效');
          setTotp(null);
        }
      }
    };

    void tick();
    const timer = setInterval(() => {
      void tick();
    }, 1000);

    return () => {
      cancelled = true;
      clearInterval(timer);
    };
  }, [input, generateTotp]);

  if (error) {
    return (
      <div className="zv-badge zv-badge-danger" style={{ padding: '6px 10px' }}>
        TOTP 错误：{error}
      </div>
    );
  }

  if (!totp) {
    return <span style={{ color: 'var(--zv-text-muted)' }}>计算验证码中…</span>;
  }

  const radius = 13;
  const circumference = 2 * Math.PI * radius;
  const ratio = Math.max(0, Math.min(1, totp.remaining_seconds / totp.period));
  const strokeDashoffset = circumference * (1 - ratio);
  const isUrgent = totp.remaining_seconds <= 5;
  const ringColor = isUrgent ? 'var(--zv-warn)' : 'var(--zv-accent)';

  return (
    <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
      <div
        className="zv-mono"
        style={{
          fontSize: 20,
          fontWeight: 700,
          letterSpacing: '0.06em',
          color: isUrgent ? 'var(--zv-warn)' : 'var(--zv-text-primary)',
          transition: 'color 0.2s ease',
        }}
      >
        {formatTotpDigits(totp.code)}
      </div>

      <div
        title={`剩余 ${totp.remaining_seconds} 秒刷新`}
        style={{ position: 'relative', width: 32, height: 32, flexShrink: 0 }}
      >
        <svg width="32" height="32" viewBox="0 0 32 32">
          <circle
            cx="16"
            cy="16"
            r={radius}
            fill="none"
            stroke="var(--zv-border)"
            strokeWidth="2.5"
          />
          <circle
            cx="16"
            cy="16"
            r={radius}
            fill="none"
            stroke={ringColor}
            strokeWidth="2.5"
            strokeLinecap="round"
            strokeDasharray={circumference}
            strokeDashoffset={strokeDashoffset}
            transform="rotate(-90 16 16)"
            style={{ transition: 'stroke-dashoffset 0.35s linear, stroke 0.2s ease' }}
          />
        </svg>
        <span
          className="zv-mono"
          style={{
            position: 'absolute',
            inset: 0,
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            fontSize: 10.5,
            fontWeight: 600,
            color: isUrgent ? 'var(--zv-warn)' : 'var(--zv-text-secondary)',
          }}
        >
          {totp.remaining_seconds}
        </span>
      </div>

      <button
        type="button"
        className="zv-btn zv-btn-ghost zv-btn-icon"
        title="复制动态验证码"
        aria-label="复制动态验证码"
        onClick={() => onCopy(totp.code)}
      >
        <Copy size={15} />
      </button>
    </div>
  );
}
