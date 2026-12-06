import type { VaultItem } from '@zerovault/client';
import { Menu, Plus, Search, Star, Trash2 } from 'lucide-react';
import type { RefObject } from 'react';
import { ItemTypeIcon } from '../components/ItemTypeIcon.js';
import { getItemSubtitle } from '../utils/itemHelpers.js';

export interface ItemListProps {
  title: string;
  items: VaultItem[];
  selectedItemId: string | null;
  searchQuery: string;
  searchInputRef: RefObject<HTMLInputElement>;
  isTrashView: boolean;
  mobileHidden: boolean;
  onOpenMobileSidebar: () => void;
  onSearchChange: (value: string) => void;
  onSelectItem: (id: string) => void;
  onNewItem: () => void;
  onEmptyTrash: () => void;
}

export function ItemList({
  title,
  items,
  selectedItemId,
  searchQuery,
  searchInputRef,
  isTrashView,
  mobileHidden,
  onOpenMobileSidebar,
  onSearchChange,
  onSelectItem,
  onNewItem,
  onEmptyTrash,
}: ItemListProps) {
  return (
    <section
      className="zv-list-pane"
      data-mobile-hidden={mobileHidden ? 'true' : 'false'}
    >
      <div className="zv-list-toolbar">
        <div
          style={{
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            gap: 8,
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: 8, minWidth: 0 }}>
            <button
              type="button"
              className="zv-btn zv-btn-ghost zv-btn-icon zv-mobile-only"
              onClick={onOpenMobileSidebar}
              aria-label="打开导航菜单"
            >
              <Menu size={16} />
            </button>
            <h2
              style={{
                margin: 0,
                fontSize: 14.5,
                fontWeight: 700,
                overflow: 'hidden',
                textOverflow: 'ellipsis',
                whiteSpace: 'nowrap',
              }}
            >
              {title}
            </h2>
            <span className="zv-badge">{items.length}</span>
          </div>

          {isTrashView ? (
            items.length > 0 ? (
              <button
                type="button"
                className="zv-btn zv-btn-danger zv-btn-sm"
                onClick={onEmptyTrash}
              >
                <Trash2 size={13} />
                清空回收站
              </button>
            ) : null
          ) : (
            <button
              type="button"
              className="zv-btn zv-btn-primary zv-btn-sm"
              title="新建条目 (⌘N)"
              onClick={onNewItem}
            >
              <Plus size={14} />
              新建
            </button>
          )}
        </div>

        <div className="zv-search-wrap">
          <Search size={14} className="zv-search-icon" />
          <input
            ref={searchInputRef}
            type="search"
            className="zv-input zv-search-input"
            placeholder="搜索名称、账号、域名、标签…"
            value={searchQuery}
            onChange={(e) => onSearchChange(e.target.value)}
          />
          <span className="zv-kbd-hint">⌘K</span>
        </div>
      </div>

      <div className="zv-list-scroll">
        {items.length === 0 ? (
          <div className="zv-empty-state" style={{ padding: '48px 16px' }}>
            <div style={{ fontSize: 13.5, fontWeight: 600, color: 'var(--zv-text-secondary)' }}>
              {searchQuery ? '未找到匹配条目' : isTrashView ? '回收站为空' : '暂无条目'}
            </div>
            <div style={{ fontSize: 12, marginTop: 4 }}>
              {searchQuery
                ? '尝试更换关键词或清除筛选'
                : isTrashView
                  ? '软删除的条目会暂时保留于此'
                  : '点击右上角「新建」或 ⌘N 添加第一条加密凭据'}
            </div>
          </div>
        ) : (
          items.map((item) => {
            const active = item.id === selectedItemId;
            return (
              <button
                key={item.id}
                type="button"
                className={`zv-item-row ${active ? 'active' : ''}`}
                onClick={() => onSelectItem(item.id)}
              >
                <div className="zv-item-avatar">
                  <ItemTypeIcon kind={item.data.type} size={17} />
                </div>
                <div className="zv-item-meta">
                  <div
                    style={{
                      display: 'flex',
                      alignItems: 'center',
                      gap: 5,
                    }}
                  >
                    <span className="zv-item-title">{item.name}</span>
                    {item.favorite ? (
                      <Star
                        size={12}
                        fill="var(--zv-warn)"
                        color="var(--zv-warn)"
                        style={{ flexShrink: 0 }}
                      />
                    ) : null}
                  </div>
                  <div className="zv-item-sub">{getItemSubtitle(item)}</div>
                </div>
              </button>
            );
          })
        )}
      </div>
    </section>
  );
}
