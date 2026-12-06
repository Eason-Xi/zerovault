import type { TotpCode, VaultItem } from '@zerovault/client';
import {
  ITEM_KIND_META,
  ItemTypeIcon,
  PasswordDisplay,
  TotpCodeCard,
} from '@zerovault/ui';
import { ArrowLeft, Copy, ExternalLink, Eye, EyeOff, Sparkles, Trash2 } from 'lucide-react';
import { useState } from 'react';

function formatDateTime(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return date.toLocaleString('zh-CN', {
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
  });
}

function maskCardNumber(raw?: string | null): string {
  if (!raw) return '—';
  const digits = raw.replace(/\s+/g, '');
  if (digits.length <= 4) return digits;
  return `•••• •••• •••• ${digits.slice(-4)}`;
}

export interface ItemDetailSheetProps {
  item: VaultItem;
  canFillActiveTab: boolean;
  onClose: () => void;
  onFill: (itemId: string) => Promise<void>;
  onCopy: (text: string, label: string) => void;
  onDelete: (itemId: string) => Promise<void>;
  generateTotp: (input: string, unixSecs?: number) => Promise<TotpCode>;
}

export function ItemDetailSheet({
  item,
  canFillActiveTab,
  onClose,
  onFill,
  onCopy,
  onDelete,
  generateTotp,
}: ItemDetailSheetProps) {
  const [showSecret, setShowSecret] = useState(false);
  const [confirmDelete, setConfirmDelete] = useState(false);
  const meta = ITEM_KIND_META[item.data.type];
  const loginData = item.data.type === 'login' ? item.data : null;
  const cardData = item.data.type === 'card' ? item.data : null;
  const noteData = item.data.type === 'secure_note' ? item.data : null;
  const apiKeyData = item.data.type === 'api_key' ? item.data : null;

  return (
    <div className="zve-drawer">
      <div className="zve-topbar">
        <div style={{ display: 'flex', alignItems: 'center', gap: 8, minWidth: 0 }}>
          <button
            type="button"
            className="zv-btn zv-btn-ghost zv-btn-icon"
            title="返回列表"
            onClick={onClose}
          >
            <ArrowLeft size={16} />
          </button>
          <ItemTypeIcon kind={item.data.type} size={15} />
          <span
            style={{
              fontSize: 13.5,
              fontWeight: 700,
              whiteSpace: 'nowrap',
              overflow: 'hidden',
              textOverflow: 'ellipsis',
            }}
          >
            {item.name}
          </span>
        </div>

        <span className="zv-badge">{meta.shortLabel}</span>
      </div>

      <div className="zve-body">
        {item.data.type === 'login' && canFillActiveTab ? (
          <button
            type="button"
            className="zv-btn zv-btn-primary"
            onClick={() => void onFill(item.id)}
          >
            <Sparkles size={14} />
            自动填充到当前标签页
          </button>
        ) : null}

        {loginData ? (
          <div className="zve-card">
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8 }}>
              <div style={{ minWidth: 0 }}>
                <div className="zv-label" style={{ marginBottom: 2 }}>
                  用户名 / 邮箱
                </div>
                <div style={{ fontSize: 13, wordBreak: 'break-all' }}>
                  {loginData.username || '—'}
                </div>
              </div>
              {loginData.username ? (
                <button
                  type="button"
                  className="zv-btn zv-btn-ghost zv-btn-icon"
                  title="复制用户名"
                  onClick={() => onCopy(loginData.username!, '用户名')}
                >
                  <Copy size={14} />
                </button>
              ) : null}
            </div>

            <div style={{ borderTop: '1px solid var(--zv-border)', paddingTop: 8 }}>
              <div className="zv-label" style={{ marginBottom: 4 }}>
                密码
              </div>
              <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                <div style={{ flex: 1, minWidth: 0 }}>
                  {showSecret && loginData.password ? (
                    <PasswordDisplay value={loginData.password} />
                  ) : (
                    <span className="zv-mono" style={{ color: 'var(--zv-text-secondary)' }}>
                      {loginData.password ? '••••••••••••••••' : '未设置'}
                    </span>
                  )}
                </div>
                {loginData.password ? (
                  <>
                    <button
                      type="button"
                      className="zv-btn zv-btn-ghost zv-btn-icon"
                      title={showSecret ? '隐藏' : '显示'}
                      onClick={() => setShowSecret((v) => !v)}
                    >
                      {showSecret ? <EyeOff size={14} /> : <Eye size={14} />}
                    </button>
                    <button
                      type="button"
                      className="zv-btn zv-btn-ghost zv-btn-icon"
                      title="复制密码"
                      onClick={() => onCopy(loginData.password!, '密码')}
                    >
                      <Copy size={14} />
                    </button>
                  </>
                ) : null}
              </div>
            </div>

            {loginData.totp ? (
              <div style={{ borderTop: '1px solid var(--zv-border)', paddingTop: 8 }}>
                <div className="zv-label" style={{ marginBottom: 6 }}>
                  两步验证码 (TOTP)
                </div>
                <TotpCodeCard
                  input={loginData.totp}
                  generateTotp={generateTotp}
                  onCopy={(code) => onCopy(code, 'TOTP 验证码')}
                />
              </div>
            ) : null}

            {loginData.uris.length > 0 ? (
              <div style={{ borderTop: '1px solid var(--zv-border)', paddingTop: 8 }}>
                <div className="zv-label" style={{ marginBottom: 4 }}>
                  关联网址
                </div>
                <div style={{ display: 'flex', flexDirection: 'column', gap: 5 }}>
                  {loginData.uris.map((u, idx) => (
                    <div
                      key={`${u.uri}-${idx}`}
                      style={{
                        display: 'flex',
                        alignItems: 'center',
                        justifyContent: 'space-between',
                        gap: 6,
                        fontSize: 12,
                      }}
                    >
                      <span
                        className="zv-mono"
                        style={{
                          overflow: 'hidden',
                          textOverflow: 'ellipsis',
                          whiteSpace: 'nowrap',
                        }}
                      >
                        {u.uri}
                      </span>
                      {u.uri.startsWith('https://') || u.uri.startsWith('http://') ? (
                        <a
                          href={u.uri}
                          target="_blank"
                          rel="noreferrer"
                          className="zv-btn zv-btn-ghost zv-btn-icon"
                          title="在新标签页打开"
                        >
                          <ExternalLink size={13} />
                        </a>
                      ) : null}
                    </div>
                  ))}
                </div>
              </div>
            ) : null}
          </div>
        ) : null}

        {cardData ? (
          <div className="zve-card">
            <div>
              <div className="zv-label">卡号</div>
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
                <span className="zv-mono">
                  {showSecret ? cardData.number || '—' : maskCardNumber(cardData.number)}
                </span>
                <div style={{ display: 'flex', gap: 4 }}>
                  <button
                    type="button"
                    className="zv-btn zv-btn-ghost zv-btn-icon"
                    onClick={() => setShowSecret((v) => !v)}
                  >
                    {showSecret ? <EyeOff size={14} /> : <Eye size={14} />}
                  </button>
                  {cardData.number ? (
                    <button
                      type="button"
                      className="zv-btn zv-btn-ghost zv-btn-icon"
                      onClick={() => onCopy(cardData.number!, '卡号')}
                    >
                      <Copy size={14} />
                    </button>
                  ) : null}
                </div>
              </div>
            </div>
            <div style={{ fontSize: 12.5, color: 'var(--zv-text-secondary)' }}>
              持卡人：{cardData.cardholder_name || '—'} · 有效期：
              {cardData.exp_month || '--'}/{cardData.exp_year || '----'}
            </div>
          </div>
        ) : null}

        {noteData ? (
          <div className="zve-card">
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
              <span className="zv-label" style={{ marginBottom: 0 }}>
                笔记正文
              </span>
              <button
                type="button"
                className="zv-btn zv-btn-ghost zv-btn-sm"
                onClick={() => onCopy(noteData.content, '笔记内容')}
              >
                <Copy size={13} />
                复制
              </button>
            </div>
            <div style={{ fontSize: 12.5, whiteSpace: 'pre-wrap', lineHeight: 1.55 }}>
              {noteData.content || '（空）'}
            </div>
          </div>
        ) : null}

        {apiKeyData ? (
          <div className="zve-card">
            <div className="zv-label">环境变量 ({apiKeyData.env.length})</div>
            {apiKeyData.env.map((entry, idx) => (
              <div
                key={`${entry.key}-${idx}`}
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  gap: 6,
                }}
              >
                <span className="zv-mono" style={{ fontSize: 12 }}>
                  {entry.key}
                </span>
                <button
                  type="button"
                  className="zv-btn zv-btn-ghost zv-btn-sm"
                  onClick={() => onCopy(entry.value, entry.key)}
                >
                  <Copy size={13} />
                  复制值
                </button>
              </div>
            ))}
          </div>
        ) : null}

        {item.notes ? (
          <div className="zve-card">
            <div className="zv-label" style={{ marginBottom: 2 }}>
              备注
            </div>
            <div style={{ fontSize: 12.5, whiteSpace: 'pre-wrap', color: 'var(--zv-text-secondary)' }}>
              {item.notes}
            </div>
          </div>
        ) : null}

        <div
          style={{
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            fontSize: 11.5,
            color: 'var(--zv-text-muted)',
            padding: '2px 2px 6px',
          }}
        >
          <span>更新于 {formatDateTime(item.updated_at)}</span>
          {!confirmDelete ? (
            <button
              type="button"
              className="zv-btn zv-btn-ghost zv-btn-sm"
              style={{ color: 'var(--zv-danger)' }}
              onClick={() => setConfirmDelete(true)}
            >
              <Trash2 size={13} />
              删除
            </button>
          ) : (
            <div style={{ display: 'flex', gap: 6 }}>
              <button
                type="button"
                className="zv-btn zv-btn-sm"
                onClick={() => setConfirmDelete(false)}
              >
                取消
              </button>
              <button
                type="button"
                className="zv-btn zv-btn-danger zv-btn-sm"
                onClick={() => void onDelete(item.id)}
              >
                确认移入回收站
              </button>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
