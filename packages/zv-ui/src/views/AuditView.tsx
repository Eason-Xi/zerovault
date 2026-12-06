import type { AuditReport } from '@zerovault/client';
import {
  AlertCircle,
  ArrowRight,
  CreditCard,
  Menu,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';

export function AuditView({
  report,
  loading,
  onRerun,
  onOpenItem,
  onOpenMobileSidebar,
}: {
  report: AuditReport | null;
  loading: boolean;
  onRerun: () => void;
  onOpenItem: (itemId: string) => void;
  onOpenMobileSidebar: () => void;
}) {
  const score = report?.score ?? 100;
  const scoreColor =
    score >= 85
      ? 'var(--zv-success)'
      : score >= 60
        ? 'var(--zv-warn)'
        : 'var(--zv-danger)';

  const radius = 34;
  const circ = 2 * Math.PI * radius;
  const dashOffset = circ * (1 - Math.max(0, Math.min(100, score)) / 100);

  return (
    <div className="zv-detail-pane" style={{ gridColumn: '2 / 4' }}>
      <header className="zv-detail-header">
        <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
          <button
            type="button"
            className="zv-btn zv-btn-ghost zv-btn-icon zv-mobile-only"
            onClick={onOpenMobileSidebar}
            aria-label="打开导航菜单"
          >
            <Menu size={16} />
          </button>
          <div>
            <h1 style={{ margin: 0, fontSize: 16, fontWeight: 700 }}>
              本地零知识安全审计
            </h1>
            <div style={{ fontSize: 12, color: 'var(--zv-text-muted)' }}>
              所有熵值检测、复用分析与卡期检查均在本地 WebAssembly 中完成，不向服务端上报任何明文
            </div>
          </div>
        </div>
        <button
          type="button"
          className="zv-btn zv-btn-sm"
          disabled={loading}
          onClick={onRerun}
        >
          <RefreshCw
            size={13}
            style={{ animation: loading ? 'spin 1s linear infinite' : undefined }}
          />
          重新扫描
        </button>
      </header>

      <div className="zv-detail-scroll">
        <div className="zv-detail-container">
          <div
            className="zv-card"
            style={{ display: 'flex', alignItems: 'center', gap: 22, flexWrap: 'wrap' }}
          >
            <div style={{ position: 'relative', width: 84, height: 84, flexShrink: 0 }}>
              <svg width="84" height="84" viewBox="0 0 84 84">
                <circle
                  cx="42"
                  cy="42"
                  r={radius}
                  fill="none"
                  stroke="var(--zv-border)"
                  strokeWidth="6"
                />
                <circle
                  cx="42"
                  cy="42"
                  r={radius}
                  fill="none"
                  stroke={scoreColor}
                  strokeWidth="6"
                  strokeLinecap="round"
                  strokeDasharray={circ}
                  strokeDashoffset={dashOffset}
                  transform="rotate(-90 42 42)"
                />
              </svg>
              <div
                className="zv-mono"
                style={{
                  position: 'absolute',
                  inset: 0,
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'center',
                  fontSize: 22,
                  fontWeight: 800,
                  color: scoreColor,
                }}
              >
                {score}
              </div>
            </div>

            <div style={{ flex: 1, minWidth: 220 }}>
              <div style={{ fontSize: 16, fontWeight: 700 }}>
                {score >= 85
                  ? '密码库安全状态良好'
                  : score >= 60
                    ? '存在若干建议优化的安全风险'
                    : '发现较多高风险凭据，请尽快修复'}
              </div>
              <div
                style={{
                  display: 'flex',
                  flexWrap: 'wrap',
                  gap: 14,
                  marginTop: 8,
                  fontSize: 12.5,
                  color: 'var(--zv-text-secondary)',
                }}
              >
                <span>活跃条目：{report?.total_active_items ?? 0}</span>
                <span>登录条目：{report?.login_count ?? 0}</span>
                <span>弱密码：{report?.weak_passwords.length ?? 0}</span>
                <span>重复密码组：{report?.reused_groups.length ?? 0}</span>
                <span>
                  过期/临期卡：
                  {(report?.expired_cards.length ?? 0) +
                    (report?.expiring_soon_cards.length ?? 0)}
                </span>
              </div>
            </div>
          </div>

          {report &&
          report.weak_passwords.length === 0 &&
          report.reused_groups.length === 0 &&
          report.expired_cards.length === 0 &&
          report.expiring_soon_cards.length === 0 ? (
            <div className="zv-card" style={{ textAlign: 'center', padding: 32 }}>
              <ShieldCheck size={32} style={{ color: 'var(--zv-success)', marginBottom: 8 }} />
              <div style={{ fontSize: 15, fontWeight: 600 }}>未检测到弱密码、重复密码或过期卡片</div>
              <div style={{ fontSize: 12.5, color: 'var(--zv-text-muted)', marginTop: 4 }}>
                建议继续保持为每个重要服务使用独立的 16 位以上随机密码
              </div>
            </div>
          ) : null}

          {report && report.weak_passwords.length > 0 ? (
            <div className="zv-card">
              <h3 className="zv-card-title" style={{ color: 'var(--zv-danger)' }}>
                弱密码（{report.weak_passwords.length}）
              </h3>
              {report.weak_passwords.map((f) => (
                <div key={f.item_id} className="zv-field-row">
                  <div style={{ flex: 1, minWidth: 0 }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                      <ShieldAlert size={15} style={{ color: 'var(--zv-danger)' }} />
                      <strong>{f.item_name}</strong>
                      <span className="zv-badge zv-badge-danger zv-mono">
                        {f.entropy_bits.toFixed(1)} bits
                      </span>
                    </div>
                    <div style={{ fontSize: 12, color: 'var(--zv-text-muted)', marginTop: 3 }}>
                      {f.reason}
                    </div>
                  </div>
                  <button
                    type="button"
                    className="zv-btn zv-btn-sm"
                    onClick={() => onOpenItem(f.item_id)}
                  >
                    立即修复
                    <ArrowRight size={13} />
                  </button>
                </div>
              ))}
            </div>
          ) : null}

          {report && report.reused_groups.length > 0 ? (
            <div className="zv-card">
              <h3 className="zv-card-title" style={{ color: 'var(--zv-warn)' }}>
                重复密码分组（{report.reused_groups.length} 组）
              </h3>
              {report.reused_groups.map((grp, idx) => (
                <div key={idx} className="zv-field-row" style={{ flexDirection: 'column', alignItems: 'stretch' }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 8 }}>
                    <AlertCircle size={15} style={{ color: 'var(--zv-warn)' }} />
                    <span style={{ fontWeight: 600 }}>
                      以下 {grp.count} 个条目使用了相同密码（碰撞风险）
                    </span>
                  </div>
                  <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
                    {grp.item_ids.map((id, i) => (
                      <button
                        key={id}
                        type="button"
                        className="zv-btn zv-btn-sm"
                        onClick={() => onOpenItem(id)}
                      >
                        {grp.item_names[i] || id}
                        <ArrowRight size={12} />
                      </button>
                    ))}
                  </div>
                </div>
              ))}
            </div>
          ) : null}

          {report &&
          (report.expired_cards.length > 0 || report.expiring_soon_cards.length > 0) ? (
            <div className="zv-card">
              <h3 className="zv-card-title">银行卡有效期提醒</h3>
              {report.expired_cards.map((c) => (
                <div key={c.item_id} className="zv-field-row">
                  <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                    <CreditCard size={15} style={{ color: 'var(--zv-danger)' }} />
                    <strong>{c.item_name}</strong>
                    <span className="zv-badge zv-badge-danger zv-mono">
                      已过期 ({String(c.exp_month).padStart(2, '0')}/{c.exp_year})
                    </span>
                  </div>
                  <button
                    type="button"
                    className="zv-btn zv-btn-sm"
                    onClick={() => onOpenItem(c.item_id)}
                  >
                    更新卡片
                    <ArrowRight size={13} />
                  </button>
                </div>
              ))}
              {report.expiring_soon_cards.map((c) => (
                <div key={c.item_id} className="zv-field-row">
                  <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                    <CreditCard size={15} style={{ color: 'var(--zv-warn)' }} />
                    <strong>{c.item_name}</strong>
                    <span className="zv-badge zv-badge-warn zv-mono">
                      即将到期 ({String(c.exp_month).padStart(2, '0')}/{c.exp_year})
                    </span>
                  </div>
                  <button
                    type="button"
                    className="zv-btn zv-btn-sm"
                    onClick={() => onOpenItem(c.item_id)}
                  >
                    查看
                    <ArrowRight size={13} />
                  </button>
                </div>
              ))}
            </div>
          ) : null}
        </div>
      </div>
    </div>
  );
}
