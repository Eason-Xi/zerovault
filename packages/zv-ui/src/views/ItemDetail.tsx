import type { Folder, TotpCode, VaultItem } from '@zerovault/client';
import {
  ArrowLeft,
  ChevronDown,
  ChevronUp,
  Copy,
  ExternalLink,
  Folder as FolderIcon,
  History,
  Pencil,
  RotateCcw,
  Star,
  Trash2,
} from 'lucide-react';
import { useState } from 'react';
import { ItemTypeBadge, ItemTypeIcon } from '../components/ItemTypeIcon.js';
import { PasswordDisplay } from '../components/PasswordDisplay.js';
import { PasswordStrengthBar } from '../components/PasswordStrengthBar.js';
import { TotpCodeCard } from '../components/TotpCodeCard.js';
import { isSafeHttpUrl, type PlatformAdapter } from '../platform.js';
import {
  formatDateTime,
  maskCardNumber,
  URI_MATCH_MODE_LABELS,
} from '../utils/itemHelpers.js';

export interface ItemDetailProps {
  item: VaultItem;
  folders: Folder[];
  platform: PlatformAdapter;
  generateTotp: (input: string, unixSecs?: number) => Promise<TotpCode>;
  onCopy: (text: string, label: string) => void;
  onToggleFavorite: () => void;
  onEdit: () => void;
  onSoftDelete: () => void;
  onRestore: () => void;
  onPurge: () => void;
  onBackMobile: () => void;
}

function CopyableTextRow({
  label,
  value,
  mono = false,
  onCopy,
}: {
  label: string;
  value?: string | null;
  mono?: boolean;
  onCopy: (v: string, label: string) => void;
}) {
  if (!value) return null;
  return (
    <div className="zv-field-row">
      <div style={{ flex: 1, minWidth: 0 }}>
        <div className="zv-field-label">{label}</div>
        <div className={`zv-field-value ${mono ? 'zv-mono' : ''}`}>{value}</div>
      </div>
      <div className="zv-field-actions">
        <button
          type="button"
          className="zv-btn zv-btn-ghost zv-btn-icon"
          title={`复制${label}`}
          aria-label={`复制${label}`}
          onClick={() => onCopy(value, label)}
        >
          <Copy size={15} />
        </button>
      </div>
    </div>
  );
}

export function ItemDetail({
  item,
  folders,
  platform,
  generateTotp,
  onCopy,
  onToggleFavorite,
  onEdit,
  onSoftDelete,
  onRestore,
  onPurge,
  onBackMobile,
}: ItemDetailProps) {
  const [showHistory, setShowHistory] = useState(false);
  const [showCardNumber, setShowCardNumber] = useState(false);
  const [confirmPurge, setConfirmPurge] = useState(false);

  const folderName = item.folder_id
    ? folders.find((f) => f.id === item.folder_id)?.name
    : undefined;
  const isDeleted = Boolean(item.deleted_at);

  return (
    <div className="zv-detail-pane">
      <header className="zv-detail-header">
        <div style={{ display: 'flex', alignItems: 'center', gap: 10, minWidth: 0 }}>
          <button
            type="button"
            className="zv-btn zv-btn-ghost zv-btn-icon zv-mobile-only"
            onClick={onBackMobile}
            aria-label="返回列表"
          >
            <ArrowLeft size={16} />
          </button>
          <div className="zv-item-avatar">
            <ItemTypeIcon kind={item.data.type} size={18} />
          </div>
          <div style={{ minWidth: 0 }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
              <h1
                style={{
                  margin: 0,
                  fontSize: 16.5,
                  fontWeight: 700,
                  overflow: 'hidden',
                  textOverflow: 'ellipsis',
                  whiteSpace: 'nowrap',
                }}
              >
                {item.name}
              </h1>
              <ItemTypeBadge kind={item.data.type} />
              {isDeleted ? (
                <span className="zv-badge zv-badge-danger">已在回收站</span>
              ) : null}
            </div>
            {folderName ? (
              <div
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  gap: 4,
                  fontSize: 12,
                  color: 'var(--zv-text-muted)',
                  marginTop: 2,
                }}
              >
                <FolderIcon size={12} />
                <span>{folderName}</span>
              </div>
            ) : null}
          </div>
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexShrink: 0 }}>
          {!isDeleted ? (
            <>
              <button
                type="button"
                className="zv-btn zv-btn-ghost zv-btn-icon"
                title={item.favorite ? '取消收藏' : '加入收藏'}
                aria-label={item.favorite ? '取消收藏' : '加入收藏'}
                onClick={onToggleFavorite}
              >
                <Star
                  size={16}
                  fill={item.favorite ? 'var(--zv-warn)' : 'none'}
                  color={item.favorite ? 'var(--zv-warn)' : 'currentColor'}
                />
              </button>
              <button type="button" className="zv-btn zv-btn-sm" onClick={onEdit}>
                <Pencil size={13} />
                编辑
              </button>
              <button
                type="button"
                className="zv-btn zv-btn-danger zv-btn-sm"
                onClick={onSoftDelete}
              >
                <Trash2 size={13} />
                删除
              </button>
            </>
          ) : (
            <>
              <button
                type="button"
                className="zv-btn zv-btn-primary zv-btn-sm"
                onClick={onRestore}
              >
                <RotateCcw size={13} />
                恢复
              </button>
              {confirmPurge ? (
                <button
                  type="button"
                  className="zv-btn zv-btn-danger zv-btn-sm"
                  onClick={() => {
                    setConfirmPurge(false);
                    onPurge();
                  }}
                >
                  确认彻底擦除
                </button>
              ) : (
                <button
                  type="button"
                  className="zv-btn zv-btn-danger zv-btn-sm"
                  onClick={() => setConfirmPurge(true)}
                >
                  <Trash2 size={13} />
                  彻底删除
                </button>
              )}
            </>
          )}
        </div>
      </header>

      <div className="zv-detail-scroll">
        <div className="zv-detail-container">
          {/* Login 详情 */}
          {item.data.type === 'login' ? (
            <>
              <div className="zv-card">
                <h3 className="zv-card-title">登录凭据</h3>
                <CopyableTextRow
                  label="用户名 / 账号"
                  value={item.data.username}
                  mono
                  onCopy={onCopy}
                />
                <div className="zv-field-row" style={{ flexDirection: 'column', alignItems: 'stretch' }}>
                  <div className="zv-field-label">密码</div>
                  <PasswordDisplay
                    value={item.data.password ?? ''}
                    copyLabel="密码"
                    onCopy={(v) => onCopy(v, '密码')}
                  />
                  {item.data.password ? (
                    <div style={{ marginTop: 8 }}>
                      <PasswordStrengthBar password={item.data.password} />
                    </div>
                  ) : null}
                </div>
                {item.data.totp ? (
                  <div className="zv-field-row" style={{ flexDirection: 'column', alignItems: 'stretch' }}>
                    <div className="zv-field-label">双因素动态验证码（TOTP）</div>
                    <TotpCodeCard
                      input={item.data.totp}
                      generateTotp={generateTotp}
                      onCopy={(code) => onCopy(code, 'TOTP 验证码')}
                    />
                  </div>
                ) : null}
              </div>

              {item.data.uris.length > 0 ? (
                <div className="zv-card">
                  <h3 className="zv-card-title">关联网址（URI）</h3>
                  {item.data.uris.map((u, idx) => {
                    const safeUrl = isSafeHttpUrl(u.uri);
                    return (
                      <div key={idx} className="zv-field-row">
                        <div style={{ flex: 1, minWidth: 0 }}>
                          <div className="zv-field-value zv-mono">{u.uri}</div>
                          <div style={{ fontSize: 11.5, color: 'var(--zv-text-muted)', marginTop: 2 }}>
                            匹配策略：{URI_MATCH_MODE_LABELS[u.match_mode ?? 'domain']}
                          </div>
                        </div>
                        <div className="zv-field-actions">
                          {safeUrl ? (
                            <button
                              type="button"
                              className="zv-btn zv-btn-ghost zv-btn-icon"
                              title="打开网址"
                              aria-label="打开网址"
                              onClick={() => void platform.openExternalUrl(safeUrl)}
                            >
                              <ExternalLink size={15} />
                            </button>
                          ) : null}
                          <button
                            type="button"
                            className="zv-btn zv-btn-ghost zv-btn-icon"
                            title="复制网址"
                            aria-label="复制网址"
                            onClick={() => onCopy(u.uri, '网址')}
                          >
                            <Copy size={15} />
                          </button>
                        </div>
                      </div>
                    );
                  })}
                </div>
              ) : null}

              {item.data.password_history.length > 0 ? (
                <div className="zv-card">
                  <button
                    type="button"
                    className="zv-btn zv-btn-ghost"
                    style={{ width: '100%', justifyContent: 'space-between', padding: 0, height: 'auto' }}
                    onClick={() => setShowHistory((v) => !v)}
                  >
                    <span style={{ display: 'flex', alignItems: 'center', gap: 7, fontSize: 12.5, fontWeight: 600, color: 'var(--zv-text-secondary)' }}>
                      <History size={14} />
                      密码历史记录（{item.data.password_history.length}）
                    </span>
                    {showHistory ? <ChevronUp size={15} /> : <ChevronDown size={15} />}
                  </button>
                  {showHistory ? (
                    <div style={{ marginTop: 12 }}>
                      {[...item.data.password_history].reverse().map((h, idx) => (
                        <div key={idx} className="zv-field-row">
                          <div style={{ flex: 1, minWidth: 0 }}>
                            <div className="zv-field-label">{formatDateTime(h.changed_at)}</div>
                            <PasswordDisplay
                              value={h.password}
                              copyLabel="历史密码"
                              onCopy={(v) => onCopy(v, '历史密码')}
                            />
                          </div>
                        </div>
                      ))}
                    </div>
                  ) : null}
                </div>
              ) : null}
            </>
          ) : null}

          {/* SecureNote 详情 */}
          {item.data.type === 'secure_note' ? (
            <div className="zv-card">
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: 10 }}>
                <h3 className="zv-card-title" style={{ margin: 0 }}>安全笔记正文</h3>
                <button
                  type="button"
                  className="zv-btn zv-btn-sm"
                  onClick={() => onCopy(item.data.type === 'secure_note' ? item.data.content : '', '笔记正文')}
                >
                  <Copy size={13} />
                  复制全文
                </button>
              </div>
              <pre
                className="zv-mono"
                style={{
                  margin: 0,
                  whiteSpace: 'pre-wrap',
                  wordBreak: 'break-word',
                  fontSize: 13,
                  lineHeight: 1.6,
                }}
              >
                {item.data.content || '（空笔记）'}
              </pre>
            </div>
          ) : null}

          {/* Card 详情 */}
          {item.data.type === 'card' ? (
            <div className="zv-card">
              <h3 className="zv-card-title">银行卡信息</h3>
              <CopyableTextRow label="持卡人姓名" value={item.data.cardholder_name} onCopy={onCopy} />
              <CopyableTextRow label="发卡组织 / 品牌" value={item.data.brand} onCopy={onCopy} />
              <div className="zv-field-row">
                <div style={{ flex: 1, minWidth: 0 }}>
                  <div className="zv-field-label">卡号</div>
                  <div className="zv-field-value zv-mono">
                    {showCardNumber
                      ? item.data.number || '—'
                      : maskCardNumber(item.data.number)}
                  </div>
                </div>
                <div className="zv-field-actions">
                  {item.data.number ? (
                    <>
                      <button
                        type="button"
                        className="zv-btn zv-btn-sm zv-btn-ghost"
                        onClick={() => setShowCardNumber((v) => !v)}
                      >
                        {showCardNumber ? '隐藏' : '显示'}
                      </button>
                      <button
                        type="button"
                        className="zv-btn zv-btn-ghost zv-btn-icon"
                        aria-label="复制卡号"
                        onClick={() => {
                          if (item.data.type === 'card') {
                            onCopy(item.data.number ?? '', '银行卡号');
                          }
                        }}
                      >
                        <Copy size={15} />
                      </button>
                    </>
                  ) : null}
                </div>
              </div>
              <CopyableTextRow
                label="有效期（月 / 年）"
                value={
                  item.data.exp_month || item.data.exp_year
                    ? `${item.data.exp_month || '--'} / ${item.data.exp_year || '----'}`
                    : null
                }
                mono
                onCopy={onCopy}
              />
              {item.data.code ? (
                <div className="zv-field-row" style={{ flexDirection: 'column', alignItems: 'stretch' }}>
                  <div className="zv-field-label">安全码（CVV / CVC）</div>
                  <PasswordDisplay
                    value={item.data.code}
                    copyLabel="安全码"
                    onCopy={(v) => onCopy(v, '安全码')}
                  />
                </div>
              ) : null}
            </div>
          ) : null}

          {/* Identity 详情 */}
          {item.data.type === 'identity' ? (
            <div className="zv-card">
              <h3 className="zv-card-title">个人身份信息</h3>
              <CopyableTextRow label="称谓" value={item.data.title} onCopy={onCopy} />
              <CopyableTextRow
                label="姓名"
                value={[item.data.last_name, item.data.middle_name, item.data.first_name]
                  .filter(Boolean)
                  .join(' ')}
                onCopy={onCopy}
              />
              <CopyableTextRow label="用户名" value={item.data.username} mono onCopy={onCopy} />
              <CopyableTextRow label="公司 / 组织" value={item.data.company} onCopy={onCopy} />
              <CopyableTextRow label="电子邮箱" value={item.data.email} mono onCopy={onCopy} />
              <CopyableTextRow label="电话号码" value={item.data.phone} mono onCopy={onCopy} />
              <CopyableTextRow
                label="地址"
                value={[
                  item.data.country,
                  item.data.state,
                  item.data.city,
                  item.data.address1,
                  item.data.address2,
                  item.data.postal_code,
                ]
                  .filter(Boolean)
                  .join(' · ')}
                onCopy={onCopy}
              />
              <CopyableTextRow label="证件 / 税号 (SSN)" value={item.data.ssn} mono onCopy={onCopy} />
              <CopyableTextRow label="护照号" value={item.data.passport_number} mono onCopy={onCopy} />
              <CopyableTextRow label="驾照号" value={item.data.license_number} mono onCopy={onCopy} />
            </div>
          ) : null}

          {/* SshKey 详情 */}
          {item.data.type === 'ssh_key' ? (
            <div className="zv-card">
              <h3 className="zv-card-title">SSH 密钥对</h3>
              <CopyableTextRow label="指纹 (Fingerprint)" value={item.data.fingerprint} mono onCopy={onCopy} />
              <CopyableTextRow label="公钥 (Public Key)" value={item.data.public_key} mono onCopy={onCopy} />
              <div className="zv-field-row" style={{ flexDirection: 'column', alignItems: 'stretch' }}>
                <div className="zv-field-label">私钥 (Private Key)</div>
                <PasswordDisplay
                  value={item.data.private_key}
                  copyLabel="SSH 私钥"
                  onCopy={(v) => onCopy(v, 'SSH 私钥')}
                />
              </div>
              {item.data.passphrase ? (
                <div className="zv-field-row" style={{ flexDirection: 'column', alignItems: 'stretch' }}>
                  <div className="zv-field-label">密钥口令 (Passphrase)</div>
                  <PasswordDisplay
                    value={item.data.passphrase}
                    copyLabel="SSH 口令"
                    onCopy={(v) => onCopy(v, 'SSH 口令')}
                  />
                </div>
              ) : null}
            </div>
          ) : null}

          {/* ApiKey 详情 */}
          {item.data.type === 'api_key' ? (
            <div className="zv-card">
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: 10 }}>
                <h3 className="zv-card-title" style={{ margin: 0 }}>
                  API 凭据与环境变量
                </h3>
                {item.data.env.length > 0 ? (
                  <button
                    type="button"
                    className="zv-btn zv-btn-sm"
                    onClick={() => {
                      const envText =
                        item.data.type === 'api_key'
                          ? item.data.env.map((e) => `${e.key}=${e.value}`).join('\n')
                          : '';
                      onCopy(envText, '.env 环境变量');
                    }}
                  >
                    <Copy size={13} />
                    复制为 .env
                  </button>
                ) : null}
              </div>
              <CopyableTextRow label="所属服务" value={item.data.service} onCopy={onCopy} />
              {item.data.env.map((entry, idx) => (
                <div key={idx} className="zv-field-row" style={{ flexDirection: 'column', alignItems: 'stretch' }}>
                  <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
                    <span className="zv-field-label zv-mono" style={{ fontWeight: 600 }}>
                      {entry.key}
                    </span>
                    {entry.description ? (
                      <span style={{ fontSize: 11.5, color: 'var(--zv-text-muted)' }}>
                        {entry.description}
                      </span>
                    ) : null}
                  </div>
                  <PasswordDisplay
                    value={entry.value}
                    copyLabel={entry.key}
                    onCopy={(v) => onCopy(v, entry.key)}
                  />
                </div>
              ))}
            </div>
          ) : null}

          {/* 自定义字段 */}
          {item.custom_fields.length > 0 ? (
            <div className="zv-card">
              <h3 className="zv-card-title">自定义字段</h3>
              {item.custom_fields.map((cf, idx) => (
                <div key={idx} className="zv-field-row" style={{ flexDirection: 'column', alignItems: 'stretch' }}>
                  <div className="zv-field-label">{cf.name}</div>
                  {cf.field_type === 'hidden' ? (
                    <PasswordDisplay
                      value={cf.value}
                      copyLabel={cf.name}
                      onCopy={(v) => onCopy(v, cf.name)}
                    />
                  ) : cf.field_type === 'boolean' ? (
                    <div className="zv-field-value">
                      {cf.value === 'true' ? '是 (True)' : '否 (False)'}
                    </div>
                  ) : (
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                      <div className="zv-field-value">{cf.value || '—'}</div>
                      {cf.value ? (
                        <button
                          type="button"
                          className="zv-btn zv-btn-ghost zv-btn-icon"
                          onClick={() => onCopy(cf.value, cf.name)}
                          aria-label={`复制${cf.name}`}
                        >
                          <Copy size={15} />
                        </button>
                      ) : null}
                    </div>
                  )}
                </div>
              ))}
            </div>
          ) : null}

          {/* 标签与备注 */}
          {item.tags.length > 0 || item.notes ? (
            <div className="zv-card">
              <h3 className="zv-card-title">标签与备注</h3>
              {item.tags.length > 0 ? (
                <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6, marginBottom: item.notes ? 12 : 0 }}>
                  {item.tags.map((t) => (
                    <span key={t} className="zv-badge zv-badge-accent">
                      #{t}
                    </span>
                  ))}
                </div>
              ) : null}
              {item.notes ? (
                <div style={{ whiteSpace: 'pre-wrap', fontSize: 13.5, color: 'var(--zv-text-secondary)' }}>
                  {item.notes}
                </div>
              ) : null}
            </div>
          ) : null}

          {/* 元数据时间戳 */}
          <div
            style={{
              display: 'flex',
              flexWrap: 'wrap',
              gap: 16,
              fontSize: 11.5,
              color: 'var(--zv-text-muted)',
              padding: '0 4px',
            }}
          >
            <span>创建于：{formatDateTime(item.created_at)}</span>
            <span>修改于：{formatDateTime(item.updated_at)}</span>
            <span className="zv-mono">ID: {item.id}</span>
          </div>
        </div>
      </div>
    </div>
  );
}
