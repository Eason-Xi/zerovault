import type { TotpCode, VaultItem } from '@zerovault/client';
import {
  getItemSubtitle,
  ItemTypeIcon,
  matchesItemSearch,
  TotpCodeCard,
} from '@zerovault/ui';
import {
  Copy,
  Globe,
  Plus,
  Search,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  User,
} from 'lucide-react';
import { useMemo, useState } from 'react';
import type { ActiveTabContext } from '../../types/messages.js';

export interface VaultTabProps {
  activeTab: ActiveTabContext;
  matchingItems: VaultItem[];
  items: VaultItem[];
  onFillItem: (itemId: string) => Promise<void>;
  onCopy: (text: string, label: string) => void;
  onSelectItem: (item: VaultItem) => void;
  onOpenQuickAdd: () => void;
  generateTotp: (input: string, unixSecs?: number) => Promise<TotpCode>;
}

export function VaultTab({
  activeTab,
  matchingItems,
  items,
  onFillItem,
  onCopy,
  onSelectItem,
  onOpenQuickAdd,
  generateTotp,
}: VaultTabProps) {
  const [query, setQuery] = useState('');

  const filteredItems = useMemo(() => {
    const matchedIds = new Set(matchingItems.map((m) => m.id));
    const list = items.filter((it) => {
      if (!query.trim() && matchedIds.has(it.id)) {
        return false;
      }
      return matchesItemSearch(it, query);
    });
    return list.sort((a, b) => {
      if (a.favorite !== b.favorite) return a.favorite ? -1 : 1;
      return b.updated_at.localeCompare(a.updated_at);
    });
  }, [items, matchingItems, query]);

  const isHttps = activeTab.scheme === 'https:';

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
      {/* 搜索与快捷新增 */}
      <div style={{ display: 'flex', gap: 8 }}>
        <div style={{ position: 'relative', flex: 1 }}>
          <Search
            size={14}
            style={{
              position: 'absolute',
              left: 10,
              top: '50%',
              transform: 'translateY(-50%)',
              color: 'var(--zv-text-muted)',
              pointerEvents: 'none',
            }}
          />
          <input
            className="zv-input"
            style={{ paddingLeft: 30 }}
            placeholder="搜索全部凭据、账号、标签…"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
          />
        </div>
        <button
          type="button"
          className="zv-btn zv-btn-primary"
          title="为当前网站新增登录凭据"
          onClick={onOpenQuickAdd}
        >
          <Plus size={14} />
          新增
        </button>
      </div>

      {/* 当前标签页匹配区 */}
      {!query.trim() ? (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
          <div className="zve-section-head">
            <span style={{ display: 'inline-flex', alignItems: 'center', gap: 5 }}>
              <Globe size={13} />
              当前标签页匹配
            </span>
            {activeTab.host ? (
              <span
                className={`zv-badge ${isHttps ? 'zv-badge-success' : 'zv-badge-warn'}`}
                title={activeTab.url}
              >
                {isHttps ? <ShieldCheck size={11} /> : <ShieldAlert size={11} />}
                {activeTab.host}
              </span>
            ) : null}
          </div>

          {activeTab.excluded ? (
            <div className="zve-card" style={{ fontSize: 12, color: 'var(--zv-text-secondary)' }}>
              当前域名「{activeTab.host}」位于排除黑名单中，已禁用自动填充与匹配提示。如需恢复，请在设置页移除。
            </div>
          ) : !activeTab.fillable ? (
            <div className="zve-card" style={{ fontSize: 12, color: 'var(--zv-text-muted)' }}>
              当前页面（{activeTab.scheme || '浏览器内置页'}）不支持网页自动填充。
            </div>
          ) : matchingItems.length === 0 ? (
            <div className="zve-card" style={{ gap: 8 }}>
              <div style={{ fontSize: 12.5, color: 'var(--zv-text-secondary)' }}>
                未找到与 <strong>{activeTab.host}</strong> 匹配的登录凭据。
              </div>
              <button
                type="button"
                className="zv-btn zv-btn-sm"
                onClick={onOpenQuickAdd}
              >
                <Plus size={13} />
                为 {activeTab.host} 新增登录
              </button>
            </div>
          ) : (
            matchingItems.map((item) => {
              const login = item.data.type === 'login' ? item.data : null;
              return (
                <div
                  key={item.id}
                  className="zve-match-card zve-match-card-highlight"
                >
                  <div
                    style={{
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'space-between',
                      gap: 8,
                    }}
                  >
                    <button
                      type="button"
                      style={{
                        flex: 1,
                        minWidth: 0,
                        border: 'none',
                        background: 'transparent',
                        padding: 0,
                        textAlign: 'left',
                        cursor: 'pointer',
                        display: 'flex',
                        alignItems: 'center',
                        gap: 9,
                      }}
                      onClick={() => onSelectItem(item)}
                    >
                      <ItemTypeIcon kind={item.data.type} size={15} />
                      <div style={{ minWidth: 0 }}>
                        <div className="zve-item-title">{item.name}</div>
                        <div className="zve-item-sub">
                          {login?.username || '无用户名'}
                        </div>
                      </div>
                    </button>

                    <button
                      type="button"
                      className="zv-btn zv-btn-primary zv-btn-sm"
                      onClick={() => void onFillItem(item.id)}
                    >
                      <Sparkles size={13} />
                      填充
                    </button>
                  </div>

                  <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
                    {login?.username ? (
                      <button
                        type="button"
                        className="zv-btn zv-btn-sm"
                        onClick={() => onCopy(login.username!, '用户名')}
                      >
                        <User size={12} />
                        复制账号
                      </button>
                    ) : null}
                    {login?.password ? (
                      <button
                        type="button"
                        className="zv-btn zv-btn-sm"
                        onClick={() => onCopy(login.password!, '密码')}
                      >
                        <Copy size={12} />
                        复制密码
                      </button>
                    ) : null}
                  </div>

                  {login?.totp ? (
                    <div
                      style={{
                        borderTop: '1px solid var(--zv-border)',
                        paddingTop: 8,
                      }}
                    >
                      <TotpCodeCard
                        input={login.totp}
                        generateTotp={generateTotp}
                        onCopy={(code) => onCopy(code, 'TOTP 验证码')}
                      />
                    </div>
                  ) : null}
                </div>
              );
            })
          )}
        </div>
      ) : null}

      {/* 全库列表 */}
      <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
        <div className="zve-section-head">
          <span>{query.trim() ? '搜索结果' : '全部密码库条目'}</span>
          <span className="zv-mono">{filteredItems.length}</span>
        </div>

        {filteredItems.length === 0 ? (
          <div
            style={{
              padding: '18px 10px',
              textAlign: 'center',
              fontSize: 12,
              color: 'var(--zv-text-muted)',
            }}
          >
            {query.trim() ? '未搜索到匹配条目' : '密码库暂无其他条目'}
          </div>
        ) : (
          filteredItems.map((item) => (
            <button
              key={item.id}
              type="button"
              className="zve-item-row"
              onClick={() => onSelectItem(item)}
            >
              <ItemTypeIcon kind={item.data.type} size={15} />
              <div className="zve-item-meta">
                <div className="zve-item-title">{item.name}</div>
                <div className="zve-item-sub">{getItemSubtitle(item)}</div>
              </div>
              {item.data.type === 'login' && item.data.password ? (
                <span
                  role="button"
                  tabIndex={0}
                  className="zv-btn zv-btn-ghost zv-btn-icon"
                  title="复制密码"
                  onClick={(e) => {
                    e.stopPropagation();
                    if (item.data.type === 'login' && item.data.password) {
                      onCopy(item.data.password, '密码');
                    }
                  }}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter' || e.key === ' ') {
                      e.stopPropagation();
                      if (item.data.type === 'login' && item.data.password) {
                        onCopy(item.data.password, '密码');
                      }
                    }
                  }}
                >
                  <Copy size={13} />
                </span>
              ) : null}
            </button>
          ))
        )}
      </div>
    </div>
  );
}
