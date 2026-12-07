import type {
  ConflictResolutionStrategy,
  DecryptedConflict,
  VaultItem,
} from '@zerovault/client';
import { AlertTriangle, CheckCircle2, Eye, EyeOff, Menu } from 'lucide-react';
import { useState } from 'react';
import { formatDateTime, ITEM_KIND_META } from '../utils/itemHelpers.js';

function summarizeItem(item?: VaultItem): Array<{ label: string; value: string; sensitive?: boolean }> {
  if (!item) return [];
  const rows: Array<{ label: string; value: string; sensitive?: boolean }> = [
    { label: '名称', value: item.name },
    { label: '类型', value: ITEM_KIND_META[item.data.type].label },
  ];
  switch (item.data.type) {
    case 'login':
      if (item.data.username) rows.push({ label: '用户名', value: item.data.username });
      if (item.data.password) rows.push({ label: '密码', value: item.data.password, sensitive: true });
      if (item.data.uris.length > 0) {
        rows.push({ label: '网址', value: item.data.uris.map((u) => u.uri).join(', ') });
      }
      if (item.data.totp) rows.push({ label: 'TOTP', value: '已配置', sensitive: true });
      break;
    case 'secure_note':
      rows.push({ label: '笔记', value: item.data.content.slice(0, 140) });
      break;
    case 'card':
      if (item.data.cardholder_name) rows.push({ label: '持卡人', value: item.data.cardholder_name });
      if (item.data.number) rows.push({ label: '卡号', value: `•••• ${item.data.number.slice(-4)}` });
      break;
    case 'identity':
      if (item.data.email) rows.push({ label: '邮箱', value: item.data.email });
      if (item.data.phone) rows.push({ label: '电话', value: item.data.phone });
      break;
    case 'ssh_key':
      rows.push({ label: '公钥', value: item.data.public_key.slice(0, 48) });
      break;
    case 'api_key':
      if (item.data.service) rows.push({ label: '服务', value: item.data.service });
      rows.push({ label: '变量数', value: String(item.data.env.length) });
      break;
  }
  if (item.notes) {
    rows.push({ label: '备注', value: item.notes });
  }
  return rows;
}

export function ConflictsView({
  conflicts,
  onResolve,
  onOpenMobileSidebar,
}: {
  conflicts: DecryptedConflict[];
  onResolve: (conflictId: string, strategy: ConflictResolutionStrategy) => Promise<void>;
  onOpenMobileSidebar: () => void;
}) {
  const [busyId, setBusyId] = useState<string | null>(null);
  const [revealedSecrets, setRevealedSecrets] = useState<Record<string, boolean>>({});

  const toggleReveal = (key: string) => {
    setRevealedSecrets((prev) => ({ ...prev, [key]: !prev[key] }));
  };

  const handleResolve = async (
    id: string,
    strategy: ConflictResolutionStrategy,
  ) => {
    setBusyId(id);
    try {
      await onResolve(id, strategy);
    } finally {
      setBusyId(null);
    }
  };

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
              同步冲突解决（{conflicts.length}）
            </h1>
            <div style={{ fontSize: 12, color: 'var(--zv-text-muted)' }}>
              检测到多设备并发修改同一记录。ZeroVault 绝不静默覆盖，请逐条确认保留策略
            </div>
          </div>
        </div>
      </header>

      <div className="zv-detail-scroll">
        <div className="zv-detail-container">
          {conflicts.length === 0 ? (
            <div className="zv-card" style={{ textAlign: 'center', padding: 36 }}>
              <CheckCircle2 size={32} style={{ color: 'var(--zv-success)', marginBottom: 8 }} />
              <div style={{ fontSize: 15, fontWeight: 600 }}>所有同步冲突均已解决</div>
            </div>
          ) : (
            conflicts.map((conflict) => {
              const title =
                conflict.localItem?.name ||
                conflict.serverItem?.name ||
                conflict.localFolder?.name ||
                conflict.serverFolder?.name ||
                conflict.id;

              const localRows =
                conflict.recordScope === 'item'
                  ? summarizeItem(conflict.localItem)
                  : [{ label: '文件夹名称', value: conflict.localFolder?.name ?? '—' }];
              const remoteRows =
                conflict.recordScope === 'item'
                  ? summarizeItem(conflict.serverItem)
                  : [{ label: '文件夹名称', value: conflict.serverFolder?.name ?? '—' }];

              const busy = busyId === conflict.id;

              return (
                <div key={conflict.id} className="zv-card" style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
                  <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 8 }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                      <AlertTriangle size={16} style={{ color: 'var(--zv-warn)' }} />
                      <strong style={{ fontSize: 15 }}>{title}</strong>
                      <span className="zv-badge zv-badge-warn">
                        本地基准 rev.{conflict.expectedRevision} vs 远端 rev.{conflict.serverRevision}
                      </span>
                    </div>
                    <span className="zv-mono" style={{ fontSize: 11.5, color: 'var(--zv-text-muted)' }}>
                      {conflict.id}
                    </span>
                  </div>

                  <div
                    style={{
                      display: 'grid',
                      gridTemplateColumns: 'repeat(auto-fit, minmax(260px, 1fr))',
                      gap: 12,
                    }}
                  >
                    {/* 本地版本 */}
                    <div
                      style={{
                        border: '1px solid var(--zv-border)',
                        borderRadius: 'var(--zv-radius-md)',
                        padding: 12,
                        background: 'var(--zv-bg-subtle)',
                      }}
                    >
                      <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 8 }}>
                        <span className="zv-badge zv-badge-accent">本地未提交版本</span>
                        {conflict.localDeleted ? (
                          <span className="zv-badge zv-badge-danger">标记删除</span>
                        ) : null}
                      </div>
                      {localRows.map((r, i) => {
                        const secretKey = `${conflict.id}:local:${i}`;
                        const isSecret = Boolean(r.sensitive && r.label === '密码');
                        const shown = !isSecret || Boolean(revealedSecrets[secretKey]);
                        return (
                          <div
                            key={i}
                            style={{
                              fontSize: 12.5,
                              padding: '4px 0',
                              display: 'flex',
                              alignItems: 'center',
                              gap: 6,
                              flexWrap: 'wrap',
                            }}
                          >
                            <span style={{ color: 'var(--zv-text-muted)' }}>{r.label}：</span>
                            <span className={r.sensitive ? 'zv-mono' : ''} style={{ wordBreak: 'break-all' }}>
                              {shown ? r.value : '••••••••••••'}
                            </span>
                            {isSecret ? (
                              <button
                                type="button"
                                className="zv-btn zv-btn-ghost zv-btn-icon"
                                style={{ width: 22, height: 22, padding: 0 }}
                                title={shown ? '隐藏密码' : '显示密码'}
                                aria-label={shown ? '隐藏密码' : '显示密码'}
                                onClick={() => toggleReveal(secretKey)}
                              >
                                {shown ? <EyeOff size={13} /> : <Eye size={13} />}
                              </button>
                            ) : null}
                          </div>
                        );
                      })}
                    </div>

                    {/* 远端版本 */}
                    <div
                      style={{
                        border: '1px solid var(--zv-border)',
                        borderRadius: 'var(--zv-radius-md)',
                        padding: 12,
                        background: 'var(--zv-bg-subtle)',
                      }}
                    >
                      <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 8 }}>
                        <span className="zv-badge">远端最新版本</span>
                        <span style={{ fontSize: 11, color: 'var(--zv-text-muted)' }}>
                          {formatDateTime(conflict.serverUpdatedAt)}
                        </span>
                      </div>
                      {conflict.serverDeleted ? (
                        <div className="zv-badge zv-badge-danger" style={{ marginBottom: 6 }}>
                          远端已删除
                        </div>
                      ) : null}
                      {remoteRows.map((r, i) => {
                        const secretKey = `${conflict.id}:remote:${i}`;
                        const isSecret = Boolean(r.sensitive && r.label === '密码');
                        const shown = !isSecret || Boolean(revealedSecrets[secretKey]);
                        return (
                          <div
                            key={i}
                            style={{
                              fontSize: 12.5,
                              padding: '4px 0',
                              display: 'flex',
                              alignItems: 'center',
                              gap: 6,
                              flexWrap: 'wrap',
                            }}
                          >
                            <span style={{ color: 'var(--zv-text-muted)' }}>{r.label}：</span>
                            <span className={r.sensitive ? 'zv-mono' : ''} style={{ wordBreak: 'break-all' }}>
                              {shown ? r.value : '••••••••••••'}
                            </span>
                            {isSecret ? (
                              <button
                                type="button"
                                className="zv-btn zv-btn-ghost zv-btn-icon"
                                style={{ width: 22, height: 22, padding: 0 }}
                                title={shown ? '隐藏密码' : '显示密码'}
                                aria-label={shown ? '隐藏密码' : '显示密码'}
                                onClick={() => toggleReveal(secretKey)}
                              >
                                {shown ? <EyeOff size={13} /> : <Eye size={13} />}
                              </button>
                            ) : null}
                          </div>
                        );
                      })}
                    </div>
                  </div>

                  <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8, flexWrap: 'wrap' }}>
                    <button
                      type="button"
                      className="zv-btn zv-btn-sm"
                      disabled={busy}
                      onClick={() => void handleResolve(conflict.id, 'keep_remote')}
                    >
                      采用远端
                    </button>
                    <button
                      type="button"
                      className="zv-btn zv-btn-sm"
                      disabled={busy}
                      onClick={() => void handleResolve(conflict.id, 'keep_local')}
                    >
                      保留本地（覆盖远端）
                    </button>
                    <button
                      type="button"
                      className="zv-btn zv-btn-primary zv-btn-sm"
                      disabled={busy}
                      onClick={() => void handleResolve(conflict.id, 'keep_both')}
                    >
                      两者都保留（本地存为副本）
                    </button>
                  </div>
                </div>
              );
            })
          )}
        </div>
      </div>
    </div>
  );
}
