import type { Folder, ItemKind, SyncStatus, ThemePreference, VaultItem } from '@zerovault/client';
import {
  AlertTriangle,
  ArrowLeftRight,
  Check,
  Folder as FolderIcon,
  FolderPlus,
  Layers,
  Lock,
  Monitor,
  Moon,
  Pencil,
  RefreshCw,
  Settings,
  Shield,
  ShieldAlert,
  Sparkles,
  Star,
  Sun,
  Tag,
  Trash2,
  X,
} from 'lucide-react';
import { useState } from 'react';
import { ItemTypeIcon } from '../components/ItemTypeIcon.js';
import { ITEM_KIND_META } from '../utils/itemHelpers.js';

export type VaultFilter =
  | { kind: 'all' }
  | { kind: 'favorites' }
  | { kind: 'type'; itemKind: ItemKind }
  | { kind: 'folder'; folderId: string }
  | { kind: 'tag'; tag: string }
  | { kind: 'trash' }
  | { kind: 'audit' }
  | { kind: 'conflicts' };

const ITEM_KINDS: ItemKind[] = [
  'login',
  'secure_note',
  'card',
  'identity',
  'ssh_key',
  'api_key',
];

export interface SidebarProps {
  open: boolean;
  onCloseMobile: () => void;
  email: string;
  filter: VaultFilter;
  onSelectFilter: (next: VaultFilter) => void;
  items: VaultItem[];
  folders: Folder[];
  conflictCount: number;
  auditIssueCount: number | null;
  syncStatus: SyncStatus;
  theme: ThemePreference;
  onCycleTheme: () => void;
  onSyncNow: () => void;
  onLock: () => void;
  onOpenGenerator: () => void;
  onOpenTransfer: () => void;
  onOpenSettings: () => void;
  onCreateFolder: (name: string) => Promise<void>;
  onRenameFolder: (id: string, name: string) => Promise<void>;
  onDeleteFolder: (id: string) => Promise<void>;
}

function isSameFilter(a: VaultFilter, b: VaultFilter): boolean {
  if (a.kind !== b.kind) return false;
  if (a.kind === 'type' && b.kind === 'type') return a.itemKind === b.itemKind;
  if (a.kind === 'folder' && b.kind === 'folder') return a.folderId === b.folderId;
  if (a.kind === 'tag' && b.kind === 'tag') return a.tag === b.tag;
  return true;
}

export function Sidebar({
  open,
  onCloseMobile,
  email,
  filter,
  onSelectFilter,
  items,
  folders,
  conflictCount,
  auditIssueCount,
  syncStatus,
  theme,
  onCycleTheme,
  onSyncNow,
  onLock,
  onOpenGenerator,
  onOpenTransfer,
  onOpenSettings,
  onCreateFolder,
  onRenameFolder,
  onDeleteFolder,
}: SidebarProps) {
  const [creatingFolder, setCreatingFolder] = useState(false);
  const [newFolderName, setNewFolderName] = useState('');
  const [editingFolderId, setEditingFolderId] = useState<string | null>(null);
  const [editingFolderName, setEditingFolderName] = useState('');
  const [confirmDeleteFolderId, setConfirmDeleteFolderId] = useState<string | null>(null);

  const activeItems = items.filter((it) => !it.deleted_at);
  const trashItems = items.filter((it) => Boolean(it.deleted_at));
  const favoriteCount = activeItems.filter((it) => it.favorite).length;

  const tagCounts = new Map<string, number>();
  for (const item of activeItems) {
    for (const t of item.tags) {
      if (t) tagCounts.set(t, (tagCounts.get(t) ?? 0) + 1);
    }
  }
  const sortedTags = Array.from(tagCounts.entries()).sort((a, b) =>
    a[0].localeCompare(b[0]),
  );

  const handleSelect = (next: VaultFilter) => {
    onSelectFilter(next);
    onCloseMobile();
  };

  const submitCreateFolder = async () => {
    const clean = newFolderName.trim();
    if (!clean) return;
    await onCreateFolder(clean);
    setNewFolderName('');
    setCreatingFolder(false);
  };

  const submitRenameFolder = async () => {
    if (!editingFolderId) return;
    const clean = editingFolderName.trim();
    if (!clean) return;
    await onRenameFolder(editingFolderId, clean);
    setEditingFolderId(null);
    setEditingFolderName('');
  };

  const wsBadgeText = !syncStatus.isOnline
    ? '离线'
    : syncStatus.wsStatus === 'connected'
      ? '实时同步'
      : syncStatus.wsStatus === 'reconnecting'
        ? '重连中'
        : '在线';

  const wsDotColor = !syncStatus.isOnline
    ? 'var(--zv-warn)'
    : syncStatus.wsStatus === 'connected'
      ? 'var(--zv-success)'
      : 'var(--zv-text-muted)';

  return (
    <>
      {open ? (
        <div
          className="zv-sidebar-backdrop zv-mobile-only"
          onClick={onCloseMobile}
        />
      ) : null}
      <aside className={`zv-sidebar ${open ? 'open' : ''}`}>
        <div className="zv-sidebar-header">
          <div style={{ display: 'flex', alignItems: 'center', gap: 9, minWidth: 0 }}>
            <div
              className="zv-brand-mark"
              style={{ width: 30, height: 30, borderRadius: 8 }}
            >
              <Shield size={16} />
            </div>
            <div style={{ minWidth: 0 }}>
              <div style={{ fontSize: 13.5, fontWeight: 700, lineHeight: 1.2 }}>
                ZeroVault
              </div>
              <div
                className="zv-mono"
                style={{
                  fontSize: 11,
                  color: 'var(--zv-text-muted)',
                  overflow: 'hidden',
                  textOverflow: 'ellipsis',
                  whiteSpace: 'nowrap',
                }}
                title={email}
              >
                {email}
              </div>
            </div>
          </div>
          <button
            type="button"
            className="zv-btn zv-btn-ghost zv-btn-icon"
            title="立即锁定密码库 (⌘L)"
            aria-label="立即锁定密码库"
            onClick={onLock}
          >
            <Lock size={15} />
          </button>
        </div>

        <div className="zv-sidebar-scroll">
          <button
            type="button"
            className={`zv-nav-item ${isSameFilter(filter, { kind: 'all' }) ? 'active' : ''}`}
            onClick={() => handleSelect({ kind: 'all' })}
          >
            <span className="zv-nav-item-main">
              <Layers size={15} />
              <span>全部条目</span>
            </span>
            <span className="zv-nav-count">{activeItems.length}</span>
          </button>

          <button
            type="button"
            className={`zv-nav-item ${isSameFilter(filter, { kind: 'favorites' }) ? 'active' : ''}`}
            onClick={() => handleSelect({ kind: 'favorites' })}
          >
            <span className="zv-nav-item-main">
              <Star size={15} />
              <span>收藏夹</span>
            </span>
            <span className="zv-nav-count">{favoriteCount}</span>
          </button>

          <button
            type="button"
            className={`zv-nav-item ${isSameFilter(filter, { kind: 'audit' }) ? 'active' : ''}`}
            onClick={() => handleSelect({ kind: 'audit' })}
          >
            <span className="zv-nav-item-main">
              <ShieldAlert size={15} />
              <span>安全审计</span>
            </span>
            {auditIssueCount !== null && auditIssueCount > 0 ? (
              <span className="zv-badge zv-badge-warn">{auditIssueCount}</span>
            ) : (
              <span className="zv-nav-count">本地</span>
            )}
          </button>

          {conflictCount > 0 ? (
            <button
              type="button"
              className={`zv-nav-item ${isSameFilter(filter, { kind: 'conflicts' }) ? 'active' : ''}`}
              style={{ color: 'var(--zv-warn)' }}
              onClick={() => handleSelect({ kind: 'conflicts' })}
            >
              <span className="zv-nav-item-main">
                <AlertTriangle size={15} />
                <span>同步冲突</span>
              </span>
              <span className="zv-badge zv-badge-warn">{conflictCount}</span>
            </button>
          ) : null}

          <div className="zv-nav-section-title">
            <span>凭据类型</span>
          </div>
          {ITEM_KINDS.map((k) => {
            const count = activeItems.filter((it) => it.data.type === k).length;
            return (
              <button
                key={k}
                type="button"
                className={`zv-nav-item ${isSameFilter(filter, { kind: 'type', itemKind: k }) ? 'active' : ''}`}
                onClick={() => handleSelect({ kind: 'type', itemKind: k })}
              >
                <span className="zv-nav-item-main">
                  <ItemTypeIcon kind={k} size={15} />
                  <span>{ITEM_KIND_META[k].label}</span>
                </span>
                <span className="zv-nav-count">{count}</span>
              </button>
            );
          })}

          <div className="zv-nav-section-title">
            <span>加密文件夹</span>
            <button
              type="button"
              className="zv-btn zv-btn-ghost zv-btn-icon"
              style={{ width: 22, height: 22 }}
              title="新建文件夹"
              aria-label="新建文件夹"
              onClick={() => {
                setCreatingFolder(true);
                setNewFolderName('');
              }}
            >
              <FolderPlus size={13} />
            </button>
          </div>

          {creatingFolder ? (
            <div style={{ display: 'flex', gap: 4, padding: '4px 6px' }}>
              <input
                type="text"
                className="zv-input"
                style={{ height: 28, padding: '3px 8px', fontSize: 12.5 }}
                placeholder="文件夹名称"
                autoFocus
                value={newFolderName}
                onChange={(e) => setNewFolderName(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter') void submitCreateFolder();
                  if (e.key === 'Escape') setCreatingFolder(false);
                }}
              />
              <button
                type="button"
                className="zv-btn zv-btn-primary zv-btn-icon"
                style={{ width: 28, height: 28 }}
                onClick={() => void submitCreateFolder()}
                aria-label="确认创建文件夹"
              >
                <Check size={13} />
              </button>
              <button
                type="button"
                className="zv-btn zv-btn-ghost zv-btn-icon"
                style={{ width: 28, height: 28 }}
                onClick={() => setCreatingFolder(false)}
                aria-label="取消创建"
              >
                <X size={13} />
              </button>
            </div>
          ) : null}

          {folders.map((folder) => {
            const count = activeItems.filter((it) => it.folder_id === folder.id).length;
            const isEditing = editingFolderId === folder.id;
            const isConfirmDelete = confirmDeleteFolderId === folder.id;

            if (isEditing) {
              return (
                <div key={folder.id} style={{ display: 'flex', gap: 4, padding: '4px 6px' }}>
                  <input
                    type="text"
                    className="zv-input"
                    style={{ height: 28, padding: '3px 8px', fontSize: 12.5 }}
                    autoFocus
                    value={editingFolderName}
                    onChange={(e) => setEditingFolderName(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter') void submitRenameFolder();
                      if (e.key === 'Escape') setEditingFolderId(null);
                    }}
                  />
                  <button
                    type="button"
                    className="zv-btn zv-btn-primary zv-btn-icon"
                    style={{ width: 28, height: 28 }}
                    onClick={() => void submitRenameFolder()}
                    aria-label="确认重命名"
                  >
                    <Check size={13} />
                  </button>
                </div>
              );
            }

            return (
              <div
                key={folder.id}
                style={{ display: 'flex', alignItems: 'center', gap: 2 }}
              >
                <button
                  type="button"
                  className={`zv-nav-item ${isSameFilter(filter, { kind: 'folder', folderId: folder.id }) ? 'active' : ''}`}
                  style={{ flex: 1, minWidth: 0 }}
                  onClick={() => handleSelect({ kind: 'folder', folderId: folder.id })}
                >
                  <span className="zv-nav-item-main">
                    <FolderIcon size={15} />
                    <span style={{ overflow: 'hidden', textOverflow: 'ellipsis' }}>
                      {folder.name}
                    </span>
                  </span>
                  <span className="zv-nav-count">{count}</span>
                </button>
                {isConfirmDelete ? (
                  <button
                    type="button"
                    className="zv-btn zv-btn-danger zv-btn-sm"
                    style={{ height: 24, padding: '0 6px', fontSize: 11 }}
                    onClick={async () => {
                      await onDeleteFolder(folder.id);
                      setConfirmDeleteFolderId(null);
                      if (
                        filter.kind === 'folder' &&
                        filter.folderId === folder.id
                      ) {
                        onSelectFilter({ kind: 'all' });
                      }
                    }}
                  >
                    删?
                  </button>
                ) : (
                  <>
                    <button
                      type="button"
                      className="zv-btn zv-btn-ghost zv-btn-icon"
                      style={{ width: 22, height: 24 }}
                      title="重命名文件夹"
                      aria-label={`重命名 ${folder.name}`}
                      onClick={() => {
                        setEditingFolderId(folder.id);
                        setEditingFolderName(folder.name);
                        setConfirmDeleteFolderId(null);
                      }}
                    >
                      <Pencil size={12} />
                    </button>
                    <button
                      type="button"
                      className="zv-btn zv-btn-ghost zv-btn-icon"
                      style={{ width: 22, height: 24 }}
                      title="删除文件夹"
                      aria-label={`删除 ${folder.name}`}
                      onClick={() => setConfirmDeleteFolderId(folder.id)}
                    >
                      <Trash2 size={12} />
                    </button>
                  </>
                )}
              </div>
            );
          })}

          {sortedTags.length > 0 ? (
            <>
              <div className="zv-nav-section-title">
                <span>标签</span>
              </div>
              {sortedTags.map(([tag, count]) => (
                <button
                  key={tag}
                  type="button"
                  className={`zv-nav-item ${isSameFilter(filter, { kind: 'tag', tag }) ? 'active' : ''}`}
                  onClick={() => handleSelect({ kind: 'tag', tag })}
                >
                  <span className="zv-nav-item-main">
                    <Tag size={14} />
                    <span>{tag}</span>
                  </span>
                  <span className="zv-nav-count">{count}</span>
                </button>
              ))}
            </>
          ) : null}

          <div className="zv-nav-section-title">
            <span>管理</span>
          </div>
          <button
            type="button"
            className={`zv-nav-item ${isSameFilter(filter, { kind: 'trash' }) ? 'active' : ''}`}
            onClick={() => handleSelect({ kind: 'trash' })}
          >
            <span className="zv-nav-item-main">
              <Trash2 size={15} />
              <span>回收站</span>
            </span>
            <span className="zv-nav-count">{trashItems.length}</span>
          </button>
        </div>

        <div className="zv-sidebar-footer">
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', fontSize: 11.5 }}>
            <span style={{ display: 'flex', alignItems: 'center', gap: 6, color: 'var(--zv-text-secondary)' }}>
              <span
                style={{
                  width: 7,
                  height: 7,
                  borderRadius: '50%',
                  background: wsDotColor,
                  display: 'inline-block',
                }}
              />
              <span>{wsBadgeText}</span>
              {syncStatus.pendingCount > 0 ? (
                <span className="zv-badge zv-badge-warn">
                  待推送 {syncStatus.pendingCount}
                </span>
              ) : null}
            </span>
            <button
              type="button"
              className="zv-btn zv-btn-ghost zv-btn-icon"
              style={{ width: 24, height: 24 }}
              title="立即同步"
              aria-label="立即同步"
              disabled={syncStatus.isSyncing}
              onClick={onSyncNow}
            >
              <RefreshCw
                size={13}
                style={{
                  animation: syncStatus.isSyncing ? 'spin 1s linear infinite' : undefined,
                }}
              />
            </button>
          </div>

          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(4, 1fr)', gap: 4 }}>
            <button
              type="button"
              className="zv-btn zv-btn-sm"
              title="密码与助记词生成器"
              onClick={onOpenGenerator}
            >
              <Sparkles size={13} />
            </button>
            <button
              type="button"
              className="zv-btn zv-btn-sm"
              title="导入与导出"
              onClick={onOpenTransfer}
            >
              <ArrowLeftRight size={13} />
            </button>
            <button
              type="button"
              className="zv-btn zv-btn-sm"
              title={`切换主题（当前：${theme === 'system' ? '跟随系统' : theme === 'light' ? '浅色' : '深色'}）`}
              onClick={onCycleTheme}
            >
              {theme === 'light' ? (
                <Sun size={13} />
              ) : theme === 'dark' ? (
                <Moon size={13} />
              ) : (
                <Monitor size={13} />
              )}
            </button>
            <button
              type="button"
              className="zv-btn zv-btn-sm"
              title="安全与设置"
              onClick={onOpenSettings}
            >
              <Settings size={13} />
            </button>
          </div>
        </div>
      </aside>
    </>
  );
}
