import type {
  CustomField,
  CustomFieldType,
  EnvEntry,
  Folder,
  ItemData,
  ItemKind,
  LoginUri,
  PassphraseOptions,
  PassphraseResult,
  PasswordOptions,
  TotpCode,
  UriMatchMode,
  VaultItem,
} from '@zerovault/client';
import { Eye, EyeOff, Plus, Save, Sparkles, Trash2, X } from 'lucide-react';
import { type FormEvent, useState } from 'react';
import { PasswordGeneratorPanel } from '../components/PasswordGeneratorPanel.js';
import { PasswordStrengthBar } from '../components/PasswordStrengthBar.js';
import { TotpCodeCard } from '../components/TotpCodeCard.js';
import {
  createEmptyItemData,
  ITEM_KIND_META,
  URI_MATCH_MODE_LABELS,
} from '../utils/itemHelpers.js';

export interface ItemEditorSubmitPayload {
  name: string;
  folder_id: string | null;
  tags: string[];
  favorite: boolean;
  custom_fields: CustomField[];
  notes: string | null;
  data: ItemData;
}

export interface ItemEditorProps {
  /** 传入现有条目为编辑模式，否则为新建模式 */
  existingItem?: VaultItem | null;
  defaultFolderId?: string | null;
  folders: Folder[];
  generatePassword: (opts?: Partial<PasswordOptions>) => Promise<string>;
  generatePassphrase: (opts?: Partial<PassphraseOptions>) => Promise<PassphraseResult>;
  generateTotp: (input: string, unixSecs?: number) => Promise<TotpCode>;
  onCopy: (text: string, label: string) => void;
  onSave: (payload: ItemEditorSubmitPayload) => Promise<void>;
  onCancel: () => void;
}

function nullableStr(raw?: string | null): string | null {
  const clean = raw?.trim() ?? '';
  return clean.length > 0 ? clean : null;
}

function normalizeItemData(data: ItemData): ItemData {
  switch (data.type) {
    case 'login':
      return {
        type: 'login',
        username: nullableStr(data.username),
        password: data.password && data.password.length > 0 ? data.password : null,
        uris: data.uris
          .map((u) => ({ uri: u.uri.trim(), match_mode: u.match_mode ?? 'domain' }))
          .filter((u) => u.uri.length > 0),
        totp: nullableStr(data.totp),
        password_history: data.password_history ?? [],
      };
    case 'secure_note':
      return { type: 'secure_note', content: data.content };
    case 'card':
      return {
        type: 'card',
        cardholder_name: nullableStr(data.cardholder_name),
        number: nullableStr(data.number),
        brand: nullableStr(data.brand),
        exp_month: nullableStr(data.exp_month),
        exp_year: nullableStr(data.exp_year),
        code: nullableStr(data.code),
      };
    case 'identity':
      return {
        type: 'identity',
        title: nullableStr(data.title),
        first_name: nullableStr(data.first_name),
        middle_name: nullableStr(data.middle_name),
        last_name: nullableStr(data.last_name),
        username: nullableStr(data.username),
        company: nullableStr(data.company),
        email: nullableStr(data.email),
        phone: nullableStr(data.phone),
        address1: nullableStr(data.address1),
        address2: nullableStr(data.address2),
        city: nullableStr(data.city),
        state: nullableStr(data.state),
        postal_code: nullableStr(data.postal_code),
        country: nullableStr(data.country),
        ssn: nullableStr(data.ssn),
        passport_number: nullableStr(data.passport_number),
        license_number: nullableStr(data.license_number),
      };
    case 'ssh_key':
      return {
        type: 'ssh_key',
        private_key: data.private_key,
        public_key: data.public_key,
        fingerprint: nullableStr(data.fingerprint),
        passphrase: nullableStr(data.passphrase),
      };
    case 'api_key':
      return {
        type: 'api_key',
        service: nullableStr(data.service),
        env: data.env
          .map((e) => ({
            key: e.key.trim(),
            value: e.value,
            description: nullableStr(e.description),
          }))
          .filter((e) => e.key.length > 0),
      };
  }
}

export function ItemEditor({
  existingItem,
  defaultFolderId = null,
  folders,
  generatePassword,
  generatePassphrase,
  generateTotp,
  onCopy,
  onSave,
  onCancel,
}: ItemEditorProps) {
  const isEditing = Boolean(existingItem);
  const [name, setName] = useState(existingItem?.name ?? '');
  const [kind, setKind] = useState<ItemKind>(existingItem?.data.type ?? 'login');
  const [data, setData] = useState<ItemData>(
    existingItem
      ? structuredClone(existingItem.data)
      : createEmptyItemData('login'),
  );
  const [folderId, setFolderId] = useState<string>(
    existingItem?.folder_id ?? defaultFolderId ?? '',
  );
  const [tagsRaw, setTagsRaw] = useState(existingItem?.tags.join(', ') ?? '');
  const [favorite, setFavorite] = useState(existingItem?.favorite ?? false);
  const [customFields, setCustomFields] = useState<CustomField[]>(
    existingItem ? structuredClone(existingItem.custom_fields) : [],
  );
  const [notes, setNotes] = useState(existingItem?.notes ?? '');

  const [showPassword, setShowPassword] = useState(false);
  const [inlineGenOpen, setInlineGenOpen] = useState(false);
  const [saving, setSaving] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const handleKindChange = (nextKind: ItemKind) => {
    if (isEditing) return;
    setKind(nextKind);
    setData(createEmptyItemData(nextKind));
    setInlineGenOpen(false);
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (!name.trim()) {
      setErrorMsg('请填写条目标题');
      return;
    }
    setSaving(true);
    setErrorMsg(null);
    try {
      const tags = tagsRaw
        .split(/[,，]/)
        .map((s) => s.trim())
        .filter(Boolean);

      await onSave({
        name: name.trim(),
        folder_id: folderId || null,
        tags,
        favorite,
        custom_fields: customFields.filter((cf) => cf.name.trim().length > 0),
        notes: nullableStr(notes),
        data: normalizeItemData(data),
      });
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : '保存失败');
      setSaving(false);
    }
  };

  return (
    <form className="zv-detail-pane" onSubmit={(e) => void handleSubmit(e)}>
      <header className="zv-detail-header">
        <div style={{ fontSize: 15.5, fontWeight: 700 }}>
          {isEditing ? `编辑：${existingItem?.name}` : '新建加密条目'}
        </div>
        <div style={{ display: 'flex', gap: 8 }}>
          <button type="button" className="zv-btn zv-btn-sm" onClick={onCancel}>
            <X size={14} />
            取消
          </button>
          <button
            type="submit"
            className="zv-btn zv-btn-primary zv-btn-sm"
            disabled={saving}
          >
            <Save size={14} />
            {saving ? '加密保存中…' : '保存'}
          </button>
        </div>
      </header>

      <div className="zv-detail-scroll">
        <div className="zv-detail-container">
          {errorMsg ? (
            <div
              style={{
                padding: '9px 12px',
                borderRadius: 'var(--zv-radius-sm)',
                background: 'var(--zv-danger-soft)',
                color: 'var(--zv-danger)',
                fontSize: 13,
              }}
            >
              {errorMsg}
            </div>
          ) : null}

          <div className="zv-card" style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
            <div style={{ display: 'grid', gridTemplateColumns: '1fr 180px', gap: 10 }}>
              <div>
                <label className="zv-label">条目名称 *</label>
                <input
                  type="text"
                  required
                  className="zv-input"
                  placeholder="例如：GitHub、招商银行信用卡"
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                />
              </div>
              <div>
                <label className="zv-label">凭据类型</label>
                <select
                  className="zv-select"
                  value={kind}
                  disabled={isEditing}
                  onChange={(e) => handleKindChange(e.target.value as ItemKind)}
                >
                  {(Object.keys(ITEM_KIND_META) as ItemKind[]).map((k) => (
                    <option key={k} value={k}>
                      {ITEM_KIND_META[k].label}
                    </option>
                  ))}
                </select>
              </div>
            </div>

            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 10 }}>
              <div>
                <label className="zv-label">所属文件夹</label>
                <select
                  className="zv-select"
                  value={folderId}
                  onChange={(e) => setFolderId(e.target.value)}
                >
                  <option value="">（无文件夹）</option>
                  {folders.map((f) => (
                    <option key={f.id} value={f.id}>
                      {f.name}
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label className="zv-label">标签（逗号分隔）</label>
                <input
                  type="text"
                  className="zv-input"
                  placeholder="工作, 开发, 金融"
                  value={tagsRaw}
                  onChange={(e) => setTagsRaw(e.target.value)}
                />
              </div>
            </div>

            <label style={{ display: 'flex', alignItems: 'center', gap: 7, fontSize: 13 }}>
              <input
                type="checkbox"
                checked={favorite}
                onChange={(e) => setFavorite(e.target.checked)}
              />
              加入收藏夹
            </label>
          </div>

          {/* Login 编辑器 */}
          {data.type === 'login' ? (
            <div className="zv-card" style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
              <h3 className="zv-card-title" style={{ marginBottom: 0 }}>登录凭据</h3>

              <div>
                <label className="zv-label">用户名 / 邮箱</label>
                <input
                  type="text"
                  className="zv-input zv-mono"
                  value={data.username ?? ''}
                  onChange={(e) => setData({ ...data, username: e.target.value })}
                />
              </div>

              <div>
                <label className="zv-label">密码</label>
                <div style={{ display: 'flex', gap: 6 }}>
                  <div style={{ position: 'relative', flex: 1 }}>
                    <input
                      type={showPassword ? 'text' : 'password'}
                      className="zv-input zv-mono"
                      style={{ paddingRight: 36 }}
                      value={data.password ?? ''}
                      onChange={(e) => setData({ ...data, password: e.target.value })}
                    />
                    <button
                      type="button"
                      className="zv-btn zv-btn-ghost zv-btn-icon"
                      style={{ position: 'absolute', right: 3, top: 2 }}
                      onClick={() => setShowPassword((v) => !v)}
                      aria-label={showPassword ? '隐藏密码' : '显示密码'}
                    >
                      {showPassword ? <EyeOff size={15} /> : <Eye size={15} />}
                    </button>
                  </div>
                  <button
                    type="button"
                    className={`zv-btn ${inlineGenOpen ? 'zv-btn-primary' : ''}`}
                    onClick={() => setInlineGenOpen((v) => !v)}
                  >
                    <Sparkles size={14} />
                    生成器
                  </button>
                </div>
                {data.password ? (
                  <div style={{ marginTop: 8 }}>
                    <PasswordStrengthBar password={data.password} />
                  </div>
                ) : null}

                {inlineGenOpen ? (
                  <div
                    style={{
                      marginTop: 10,
                      padding: 12,
                      border: '1px solid var(--zv-border-strong)',
                      borderRadius: 'var(--zv-radius-md)',
                      background: 'var(--zv-bg-canvas)',
                    }}
                  >
                    <PasswordGeneratorPanel
                      generatePassword={generatePassword}
                      generatePassphrase={generatePassphrase}
                      onCopy={onCopy}
                      onUseValue={(val) => {
                        setData({ ...data, password: val });
                        setInlineGenOpen(false);
                      }}
                    />
                  </div>
                ) : null}
              </div>

              <div>
                <label className="zv-label">TOTP 密钥或 otpauth://totp/... URI</label>
                <input
                  type="text"
                  className="zv-input zv-mono"
                  placeholder="Base32 密钥或 otpauth://totp/..."
                  value={data.totp ?? ''}
                  onChange={(e) => setData({ ...data, totp: e.target.value })}
                />
                {data.totp?.trim() ? (
                  <div style={{ marginTop: 8 }}>
                    <TotpCodeCard
                      input={data.totp}
                      generateTotp={generateTotp}
                      onCopy={(code) => onCopy(code, 'TOTP 验证码')}
                    />
                  </div>
                ) : null}
              </div>

              <div>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 6 }}>
                  <label className="zv-label" style={{ margin: 0 }}>关联网址（URI）与匹配模式</label>
                  <button
                    type="button"
                    className="zv-btn zv-btn-sm"
                    onClick={() => {
                      const nextUris: LoginUri[] = [
                        ...data.uris,
                        { uri: 'https://', match_mode: 'domain' },
                      ];
                      setData({ ...data, uris: nextUris });
                    }}
                  >
                    <Plus size={13} />
                    添加网址
                  </button>
                </div>
                <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
                  {data.uris.map((u, idx) => (
                    <div key={idx} style={{ display: 'flex', gap: 6 }}>
                      <input
                        type="text"
                        className="zv-input zv-mono"
                        placeholder="https://example.com"
                        value={u.uri}
                        onChange={(e) => {
                          const next = [...data.uris];
                          next[idx] = { ...u, uri: e.target.value };
                          setData({ ...data, uris: next });
                        }}
                      />
                      <select
                        className="zv-select"
                        style={{ width: 170 }}
                        value={u.match_mode ?? 'domain'}
                        onChange={(e) => {
                          const next = [...data.uris];
                          next[idx] = {
                            ...u,
                            match_mode: e.target.value as UriMatchMode,
                          };
                          setData({ ...data, uris: next });
                        }}
                      >
                        {(Object.keys(URI_MATCH_MODE_LABELS) as UriMatchMode[]).map(
                          (m) => (
                            <option key={m} value={m}>
                              {URI_MATCH_MODE_LABELS[m]}
                            </option>
                          ),
                        )}
                      </select>
                      <button
                        type="button"
                        className="zv-btn zv-btn-ghost zv-btn-icon"
                        aria-label="删除网址"
                        onClick={() => {
                          setData({
                            ...data,
                            uris: data.uris.filter((_, i) => i !== idx),
                          });
                        }}
                      >
                        <Trash2 size={14} />
                      </button>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          ) : null}

          {/* SecureNote 编辑器 */}
          {data.type === 'secure_note' ? (
            <div className="zv-card">
              <label className="zv-label">笔记内容</label>
              <textarea
                className="zv-textarea zv-mono"
                style={{ minHeight: 180 }}
                placeholder="输入任意机密文本…"
                value={data.content}
                onChange={(e) => setData({ type: 'secure_note', content: e.target.value })}
              />
            </div>
          ) : null}

          {/* Card 编辑器 */}
          {data.type === 'card' ? (
            <div className="zv-card" style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
              <h3 className="zv-card-title" style={{ marginBottom: 0 }}>银行卡信息</h3>
              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 10 }}>
                <div>
                  <label className="zv-label">持卡人姓名</label>
                  <input
                    type="text"
                    className="zv-input"
                    value={data.cardholder_name ?? ''}
                    onChange={(e) => setData({ ...data, cardholder_name: e.target.value })}
                  />
                </div>
                <div>
                  <label className="zv-label">发卡品牌</label>
                  <input
                    type="text"
                    className="zv-input"
                    placeholder="Visa / Mastercard / UnionPay"
                    value={data.brand ?? ''}
                    onChange={(e) => setData({ ...data, brand: e.target.value })}
                  />
                </div>
              </div>
              <div>
                <label className="zv-label">卡号</label>
                <input
                  type="text"
                  className="zv-input zv-mono"
                  value={data.number ?? ''}
                  onChange={(e) => setData({ ...data, number: e.target.value })}
                />
              </div>
              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr 1fr', gap: 10 }}>
                <div>
                  <label className="zv-label">到期月 (MM)</label>
                  <input
                    type="text"
                    className="zv-input zv-mono"
                    placeholder="08"
                    value={data.exp_month ?? ''}
                    onChange={(e) => setData({ ...data, exp_month: e.target.value })}
                  />
                </div>
                <div>
                  <label className="zv-label">到期年 (YYYY)</label>
                  <input
                    type="text"
                    className="zv-input zv-mono"
                    placeholder="2029"
                    value={data.exp_year ?? ''}
                    onChange={(e) => setData({ ...data, exp_year: e.target.value })}
                  />
                </div>
                <div>
                  <label className="zv-label">安全码 (CVV)</label>
                  <input
                    type="password"
                    className="zv-input zv-mono"
                    value={data.code ?? ''}
                    onChange={(e) => setData({ ...data, code: e.target.value })}
                  />
                </div>
              </div>
            </div>
          ) : null}

          {/* Identity 编辑器 */}
          {data.type === 'identity' ? (
            <div className="zv-card" style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
              <h3 className="zv-card-title" style={{ marginBottom: 0 }}>个人身份信息</h3>
              <div style={{ display: 'grid', gridTemplateColumns: '100px 1fr 1fr 1fr', gap: 8 }}>
                <div>
                  <label className="zv-label">称谓</label>
                  <input
                    type="text"
                    className="zv-input"
                    value={data.title ?? ''}
                    onChange={(e) => setData({ ...data, title: e.target.value })}
                  />
                </div>
                <div>
                  <label className="zv-label">姓</label>
                  <input
                    type="text"
                    className="zv-input"
                    value={data.last_name ?? ''}
                    onChange={(e) => setData({ ...data, last_name: e.target.value })}
                  />
                </div>
                <div>
                  <label className="zv-label">中间名</label>
                  <input
                    type="text"
                    className="zv-input"
                    value={data.middle_name ?? ''}
                    onChange={(e) => setData({ ...data, middle_name: e.target.value })}
                  />
                </div>
                <div>
                  <label className="zv-label">名</label>
                  <input
                    type="text"
                    className="zv-input"
                    value={data.first_name ?? ''}
                    onChange={(e) => setData({ ...data, first_name: e.target.value })}
                  />
                </div>
              </div>

              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 10 }}>
                <div>
                  <label className="zv-label">电子邮箱</label>
                  <input
                    type="email"
                    className="zv-input"
                    value={data.email ?? ''}
                    onChange={(e) => setData({ ...data, email: e.target.value })}
                  />
                </div>
                <div>
                  <label className="zv-label">电话</label>
                  <input
                    type="text"
                    className="zv-input zv-mono"
                    value={data.phone ?? ''}
                    onChange={(e) => setData({ ...data, phone: e.target.value })}
                  />
                </div>
                <div>
                  <label className="zv-label">用户名</label>
                  <input
                    type="text"
                    className="zv-input"
                    value={data.username ?? ''}
                    onChange={(e) => setData({ ...data, username: e.target.value })}
                  />
                </div>
                <div>
                  <label className="zv-label">公司 / 单位</label>
                  <input
                    type="text"
                    className="zv-input"
                    value={data.company ?? ''}
                    onChange={(e) => setData({ ...data, company: e.target.value })}
                  />
                </div>
              </div>

              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr 1fr', gap: 10 }}>
                <div>
                  <label className="zv-label">国家 / 地区</label>
                  <input
                    type="text"
                    className="zv-input"
                    value={data.country ?? ''}
                    onChange={(e) => setData({ ...data, country: e.target.value })}
                  />
                </div>
                <div>
                  <label className="zv-label">省 / 州</label>
                  <input
                    type="text"
                    className="zv-input"
                    value={data.state ?? ''}
                    onChange={(e) => setData({ ...data, state: e.target.value })}
                  />
                </div>
                <div>
                  <label className="zv-label">城市</label>
                  <input
                    type="text"
                    className="zv-input"
                    value={data.city ?? ''}
                    onChange={(e) => setData({ ...data, city: e.target.value })}
                  />
                </div>
              </div>

              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr 140px', gap: 10 }}>
                <div>
                  <label className="zv-label">地址行 1</label>
                  <input
                    type="text"
                    className="zv-input"
                    value={data.address1 ?? ''}
                    onChange={(e) => setData({ ...data, address1: e.target.value })}
                  />
                </div>
                <div>
                  <label className="zv-label">地址行 2</label>
                  <input
                    type="text"
                    className="zv-input"
                    value={data.address2 ?? ''}
                    onChange={(e) => setData({ ...data, address2: e.target.value })}
                  />
                </div>
                <div>
                  <label className="zv-label">邮编</label>
                  <input
                    type="text"
                    className="zv-input zv-mono"
                    value={data.postal_code ?? ''}
                    onChange={(e) => setData({ ...data, postal_code: e.target.value })}
                  />
                </div>
              </div>

              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr 1fr', gap: 10 }}>
                <div>
                  <label className="zv-label">身份证 / SSN</label>
                  <input
                    type="text"
                    className="zv-input zv-mono"
                    value={data.ssn ?? ''}
                    onChange={(e) => setData({ ...data, ssn: e.target.value })}
                  />
                </div>
                <div>
                  <label className="zv-label">护照号</label>
                  <input
                    type="text"
                    className="zv-input zv-mono"
                    value={data.passport_number ?? ''}
                    onChange={(e) => setData({ ...data, passport_number: e.target.value })}
                  />
                </div>
                <div>
                  <label className="zv-label">驾照号</label>
                  <input
                    type="text"
                    className="zv-input zv-mono"
                    value={data.license_number ?? ''}
                    onChange={(e) => setData({ ...data, license_number: e.target.value })}
                  />
                </div>
              </div>
            </div>
          ) : null}

          {/* SshKey 编辑器 */}
          {data.type === 'ssh_key' ? (
            <div className="zv-card" style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
              <h3 className="zv-card-title" style={{ marginBottom: 0 }}>SSH 密钥</h3>
              <div>
                <label className="zv-label">公钥 (Public Key)</label>
                <textarea
                  className="zv-textarea zv-mono"
                  style={{ minHeight: 70 }}
                  placeholder="ssh-ed25519 AAAAC3..."
                  value={data.public_key}
                  onChange={(e) => setData({ ...data, public_key: e.target.value })}
                />
              </div>
              <div>
                <label className="zv-label">私钥 (Private Key)</label>
                <textarea
                  className="zv-textarea zv-mono"
                  style={{ minHeight: 130 }}
                  placeholder="-----BEGIN OPENSSH PRIVATE KEY-----"
                  value={data.private_key}
                  onChange={(e) => setData({ ...data, private_key: e.target.value })}
                />
              </div>
              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 10 }}>
                <div>
                  <label className="zv-label">指纹</label>
                  <input
                    type="text"
                    className="zv-input zv-mono"
                    placeholder="SHA256:..."
                    value={data.fingerprint ?? ''}
                    onChange={(e) => setData({ ...data, fingerprint: e.target.value })}
                  />
                </div>
                <div>
                  <label className="zv-label">私钥口令 (Passphrase)</label>
                  <input
                    type="password"
                    className="zv-input zv-mono"
                    value={data.passphrase ?? ''}
                    onChange={(e) => setData({ ...data, passphrase: e.target.value })}
                  />
                </div>
              </div>
            </div>
          ) : null}

          {/* ApiKey 编辑器 */}
          {data.type === 'api_key' ? (
            <div className="zv-card" style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
              <h3 className="zv-card-title" style={{ marginBottom: 0 }}>API 密钥与环境变量</h3>
              <div>
                <label className="zv-label">服务名称</label>
                <input
                  type="text"
                  className="zv-input"
                  placeholder="OpenAI / AWS / Cloudflare"
                  value={data.service ?? ''}
                  onChange={(e) => setData({ ...data, service: e.target.value })}
                />
              </div>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                <label className="zv-label" style={{ margin: 0 }}>环境变量列表</label>
                <button
                  type="button"
                  className="zv-btn zv-btn-sm"
                  onClick={() => {
                    const next: EnvEntry[] = [
                      ...data.env,
                      { key: '', value: '', description: '' },
                    ];
                    setData({ ...data, env: next });
                  }}
                >
                  <Plus size={13} />
                  添加变量
                </button>
              </div>
              {data.env.map((entry, idx) => (
                <div
                  key={idx}
                  style={{ display: 'grid', gridTemplateColumns: '1fr 1.2fr 1fr 32px', gap: 6 }}
                >
                  <input
                    type="text"
                    className="zv-input zv-mono"
                    placeholder="KEY_NAME"
                    value={entry.key}
                    onChange={(e) => {
                      const next = [...data.env];
                      next[idx] = { ...entry, key: e.target.value };
                      setData({ ...data, env: next });
                    }}
                  />
                  <input
                    type="text"
                    className="zv-input zv-mono"
                    placeholder="变量值"
                    value={entry.value}
                    onChange={(e) => {
                      const next = [...data.env];
                      next[idx] = { ...entry, value: e.target.value };
                      setData({ ...data, env: next });
                    }}
                  />
                  <input
                    type="text"
                    className="zv-input"
                    placeholder="说明（可选）"
                    value={entry.description ?? ''}
                    onChange={(e) => {
                      const next = [...data.env];
                      next[idx] = { ...entry, description: e.target.value };
                      setData({ ...data, env: next });
                    }}
                  />
                  <button
                    type="button"
                    className="zv-btn zv-btn-ghost zv-btn-icon"
                    aria-label="删除变量"
                    onClick={() =>
                      setData({
                        ...data,
                        env: data.env.filter((_, i) => i !== idx),
                      })
                    }
                  >
                    <Trash2 size={14} />
                  </button>
                </div>
              ))}
            </div>
          ) : null}

          {/* 自定义字段编辑器 */}
          <div className="zv-card" style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
              <h3 className="zv-card-title" style={{ margin: 0 }}>自定义字段</h3>
              <button
                type="button"
                className="zv-btn zv-btn-sm"
                onClick={() =>
                  setCustomFields((prev) => [
                    ...prev,
                    { name: '', value: '', field_type: 'text' },
                  ])
                }
              >
                <Plus size={13} />
                添加字段
              </button>
            </div>
            {customFields.map((cf, idx) => (
              <div
                key={idx}
                style={{ display: 'grid', gridTemplateColumns: '1fr 120px 1.2fr 32px', gap: 6 }}
              >
                <input
                  type="text"
                  className="zv-input"
                  placeholder="字段名"
                  value={cf.name}
                  onChange={(e) => {
                    const next = [...customFields];
                    next[idx] = { ...cf, name: e.target.value };
                    setCustomFields(next);
                  }}
                />
                <select
                  className="zv-select"
                  value={cf.field_type}
                  onChange={(e) => {
                    const nextType = e.target.value as CustomFieldType;
                    const next = [...customFields];
                    next[idx] = {
                      ...cf,
                      field_type: nextType,
                      value: nextType === 'boolean' ? (cf.value === 'true' ? 'true' : 'false') : cf.value,
                    };
                    setCustomFields(next);
                  }}
                >
                  <option value="text">文本</option>
                  <option value="hidden">隐藏掩码</option>
                  <option value="boolean">布尔开关</option>
                </select>
                {cf.field_type === 'boolean' ? (
                  <select
                    className="zv-select"
                    value={cf.value === 'true' ? 'true' : 'false'}
                    onChange={(e) => {
                      const next = [...customFields];
                      next[idx] = { ...cf, value: e.target.value };
                      setCustomFields(next);
                    }}
                  >
                    <option value="true">是 (True)</option>
                    <option value="false">否 (False)</option>
                  </select>
                ) : (
                  <input
                    type={cf.field_type === 'hidden' ? 'password' : 'text'}
                    className="zv-input"
                    placeholder="字段值"
                    value={cf.value}
                    onChange={(e) => {
                      const next = [...customFields];
                      next[idx] = { ...cf, value: e.target.value };
                      setCustomFields(next);
                    }}
                  />
                )}
                <button
                  type="button"
                  className="zv-btn zv-btn-ghost zv-btn-icon"
                  aria-label="删除自定义字段"
                  onClick={() =>
                    setCustomFields((prev) => prev.filter((_, i) => i !== idx))
                  }
                >
                  <Trash2 size={14} />
                </button>
              </div>
            ))}
          </div>

          <div className="zv-card">
            <label className="zv-label">备注</label>
            <textarea
              className="zv-textarea"
              placeholder="可选补充说明…"
              value={notes}
              onChange={(e) => setNotes(e.target.value)}
            />
          </div>
        </div>
      </div>
    </form>
  );
}
