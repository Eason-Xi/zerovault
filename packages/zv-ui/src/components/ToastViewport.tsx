import type { ClipboardCountdownState } from '@zerovault/client';
import { CheckCircle2, ClipboardCheck, Info, XCircle } from 'lucide-react';

export interface ToastMessage {
  id: string;
  kind: 'info' | 'success' | 'error';
  text: string;
}

export function ToastViewport({
  toasts,
  clipboard,
  onClearClipboard,
  onDismissToast,
}: {
  toasts: ToastMessage[];
  clipboard: ClipboardCountdownState;
  onClearClipboard: () => void;
  onDismissToast: (id: string) => void;
}) {
  if (toasts.length === 0 && !clipboard.active) {
    return null;
  }

  return (
    <div className="zv-toast-viewport" aria-live="polite">
      {clipboard.active ? (
        <div
          className="zv-toast"
          style={{ borderColor: 'var(--zv-accent)', flexDirection: 'column', alignItems: 'stretch', gap: 6 }}
        >
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 10 }}>
            <span style={{ display: 'flex', alignItems: 'center', gap: 7, fontWeight: 500 }}>
              <ClipboardCheck size={15} style={{ color: 'var(--zv-accent)' }} />
              已复制{clipboard.label ? `「${clipboard.label}」` : ''}，{' '}
              <span className="zv-mono">{clipboard.remainingSeconds}s</span> 后清空
            </span>
            <button
              type="button"
              className="zv-btn zv-btn-sm zv-btn-ghost"
              onClick={onClearClipboard}
            >
              立即清空
            </button>
          </div>
          <div
            style={{
              height: 3,
              borderRadius: 999,
              background: 'var(--zv-bg-subtle)',
              overflow: 'hidden',
            }}
          >
            <div
              style={{
                height: '100%',
                width: `${
                  clipboard.totalSeconds > 0
                    ? (clipboard.remainingSeconds / clipboard.totalSeconds) * 100
                    : 0
                }%`,
                background: 'var(--zv-accent)',
                transition: 'width 0.9s linear',
              }}
            />
          </div>
        </div>
      ) : null}

      {toasts.map((t) => (
        <div
          key={t.id}
          className="zv-toast"
          onClick={() => onDismissToast(t.id)}
          role="status"
          style={{ cursor: 'pointer' }}
        >
          <span style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            {t.kind === 'success' ? (
              <CheckCircle2 size={16} style={{ color: 'var(--zv-success)', flexShrink: 0 }} />
            ) : t.kind === 'error' ? (
              <XCircle size={16} style={{ color: 'var(--zv-danger)', flexShrink: 0 }} />
            ) : (
              <Info size={16} style={{ color: 'var(--zv-accent)', flexShrink: 0 }} />
            )}
            <span>{t.text}</span>
          </span>
        </div>
      ))}
    </div>
  );
}
