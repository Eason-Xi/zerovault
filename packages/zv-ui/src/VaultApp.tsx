import {
  type AuditReport,
  type CryptoProvider,
  formatErrorMessage,
  type StorageProvider,
  type ThemePreference,
  type VaultItem,
  VaultSession,
} from '@zerovault/client';
import {
  AlertTriangle,
  KeyRound,
  Plus,
  Shield,
  WifiOff,
  X,
} from 'lucide-react';
import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  useSyncExternalStore,
} from 'react';
import { PasswordGeneratorPanel } from './components/PasswordGeneratorPanel.js';
import { type ToastMessage, ToastViewport } from './components/ToastViewport.js';
import { createWebPlatformAdapter, type PlatformAdapter } from './platform.js';
import { ITEM_KIND_META, matchesItemSearch } from './utils/itemHelpers.js';
import { AuditView } from './views/AuditView.js';
import { AuthView, RecoveryKeyOnboarding } from './views/AuthView.js';
import { ConflictsView } from './views/ConflictsView.js';
import { ItemDetail } from './views/ItemDetail.js';
import { ItemEditor, type ItemEditorSubmitPayload } from './views/ItemEditor.js';
import { ItemList } from './views/ItemList.js';
import { LockScreen } from './views/LockScreen.js';
import { SettingsModal } from './views/SettingsModal.js';
import { Sidebar, type VaultFilter } from './views/Sidebar.js';
import { TransferModal } from './views/TransferModal.js';

export interface VaultAppProps {
  invitationServerUrl?: string;
  session: VaultSession;
  platform?: PlatformAdapter;
}

export interface ZeroVaultAppProps {
  invitationServerUrl?: string;
  crypto: CryptoProvider;
  storage: StorageProvider;
  defaultServerUrl?: string;
  platform?: PlatformAdapter;
}

function getFilterTitle(
  filter: VaultFilter,
  folders: Array<{ id: string; name: string }>,
): string {
  switch (filter.kind) {
    case 'all':
      return '全部条目';
    case 'favorites':
      return '收藏夹';
    case 'type':
      return ITEM_KIND_META[filter.itemKind].label;
    case 'folder':
      return folders.find((f) => f.id === filter.folderId)?.name ?? '文件夹';
    case 'tag':
      return `#${filter.tag}`;
    case 'trash':
      return '回收站';
    case 'audit':
      return '安全审计';
    case 'conflicts':
      return '同步冲突';
  }
}

/**
 * ZeroVault 核心密码库完整工作台组件（Web PWA 与 Tauri 桌面端共享）
 */
export function VaultApp({ session, invitationServerUrl, platform: platformProp }: VaultAppProps) {
  const platform = useMemo(
    () => platformProp ?? createWebPlatformAdapter(),
    [platformProp],
  );
  const snapshot = useSyncExternalStore(session.subscribe, session.getSnapshot);

  // 注册完成一次性恢复码展示门控
  const [onboardingRecovery, setOnboardingRecovery] = useState<{
    recoveryKey: string;
    email: string;
  } | null>(null);

  // 工作台交互状态
  const [filter, setFilter] = useState<VaultFilter>({ kind: 'all' });
  const [searchQuery, setSearchQuery] = useState('');
  const [selectedItemId, setSelectedItemId] = useState<string | null>(null);
  const [editorMode, setEditorMode] = useState<'none' | 'create' | 'edit'>('none');
  const [mobileSidebarOpen, setMobileSidebarOpen] = useState(false);
  const [mobilePane, setMobilePane] = useState<'list' | 'detail'>('list');

  // 弹窗状态
  const [activeModal, setActiveModal] = useState<
    'none' | 'generator' | 'transfer' | 'settings' | 'empty_trash'
  >('none');

  // 安全审计结果
  const [auditReport, setAuditReport] = useState<AuditReport | null>(null);
  const [auditLoading, setAuditLoading] = useState(false);

  // Toast 通知
  const [toasts, setToasts] = useState<ToastMessage[]>([]);
  const searchInputRef = useRef<HTMLInputElement>(null);

  const notify = useCallback(
    (kind: ToastMessage['kind'], text: string) => {
      const id = `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`;
      setToasts((prev) => [...prev.slice(-3), { id, kind, text }]);
      setTimeout(() => {
        setToasts((prev) => prev.filter((t) => t.id !== id));
      }, 3600);
    },
    [],
  );

  const handleCopy = useCallback(
    async (text: string, label: string) => {
      try {
        await session.copySecret(text, label);
      } catch (err) {
        notify('error', `复制失败：${formatErrorMessage(err)}`);
      }
    },
    [session, notify],
  );

  // 主题同步到根节点 data-zv-theme
  useEffect(() => {
    if (typeof document === 'undefined') return;
    const theme = snapshot.preferences.theme;
    if (theme === 'system') {
      document.documentElement.removeAttribute('data-zv-theme');
    } else {
      document.documentElement.setAttribute('data-zv-theme', theme);
    }
  }, [snapshot.preferences.theme]);

  // 自动执行本地安全审计计算以刷新侧栏风险角标
  const refreshAudit = useCallback(async () => {
    if (snapshot.status !== 'unlocked') {
      setAuditReport(null);
      return;
    }
    setAuditLoading(true);
    try {
      const report = await session.runSecurityAudit();
      setAuditReport(report);
    } catch {
      // 忽略异常
    } finally {
      setAuditLoading(false);
    }
  }, [session, snapshot.status]);

  useEffect(() => {
    if (snapshot.status === 'unlocked') {
      void refreshAudit();
    } else {
      setAuditReport(null);
      setEditorMode('none');
      setSelectedItemId(null);
      setActiveModal('none');
    }
  }, [snapshot.status, snapshot.items, refreshAudit]);

  // 用户活动重置空闲自动锁定时器
  useEffect(() => {
    if (snapshot.status !== 'unlocked' || typeof window === 'undefined') {
      return;
    }
    let lastPing = 0;
    const onActivity = () => {
      const now = Date.now();
      if (now - lastPing > 5000) {
        lastPing = now;
        session.recordUserActivity();
      }
    };
    window.addEventListener('pointerdown', onActivity, { passive: true });
    window.addEventListener('keydown', onActivity, { passive: true });
    return () => {
      window.removeEventListener('pointerdown', onActivity);
      window.removeEventListener('keydown', onActivity);
    };
  }, [session, snapshot.status]);

  const startNewItem = useCallback(() => {
    if (filter.kind === 'trash' || filter.kind === 'audit' || filter.kind === 'conflicts') {
      setFilter({ kind: 'all' });
    }
    setSelectedItemId(null);
    setEditorMode('create');
    setMobilePane('detail');
  }, [filter.kind]);

  // 全局快捷键：⌘K 搜索、⌘L 锁定、⌘N 新建、Esc 关闭弹窗
  useEffect(() => {
    if (snapshot.status !== 'unlocked' || onboardingRecovery || typeof window === 'undefined') {
      return;
    }
    const onKeyDown = (e: KeyboardEvent) => {
      const mod = e.metaKey || e.ctrlKey;
      if (mod && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        searchInputRef.current?.focus();
      } else if (mod && e.key.toLowerCase() === 'l') {
        e.preventDefault();
        void session.lock();
      } else if (mod && e.key.toLowerCase() === 'n') {
        e.preventDefault();
        startNewItem();
      } else if (e.key === 'Escape') {
        if (activeModal !== 'none') {
          setActiveModal('none');
        } else if (editorMode !== 'none') {
          setEditorMode('none');
        }
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [snapshot.status, onboardingRecovery, session, startNewItem, activeModal, editorMode]);

  // 根据筛选与搜索词过滤列表
  const filteredItems = useMemo(() => {
    const isTrash = filter.kind === 'trash';
    return snapshot.items
      .filter((it) => (isTrash ? Boolean(it.deleted_at) : !it.deleted_at))
      .filter((it) => {
        switch (filter.kind) {
          case 'favorites':
            return it.favorite;
          case 'type':
            return it.data.type === filter.itemKind;
          case 'folder':
            return it.folder_id === filter.folderId;
          case 'tag':
            return it.tags.includes(filter.tag);
          default:
            return true;
        }
      })
      .filter((it) => matchesItemSearch(it, searchQuery))
      .sort((a, b) => {
        if (a.favorite !== b.favorite) return a.favorite ? -1 : 1;
        return b.updated_at.localeCompare(a.updated_at);
      });
  }, [snapshot.items, filter, searchQuery]);

  const selectedItem: VaultItem | null = useMemo(
    () => snapshot.items.find((it) => it.id === selectedItemId) ?? null,
    [snapshot.items, selectedItemId],
  );

  const auditIssueCount = useMemo(() => {
    if (!auditReport) return null;
    return (
      auditReport.weak_passwords.length +
      auditReport.reused_groups.length +
      auditReport.expired_cards.length +
      auditReport.expiring_soon_cards.length
    );
  }, [auditReport]);

  const handleSaveEditor = async (payload: ItemEditorSubmitPayload) => {
    try {
      if (editorMode === 'edit' && selectedItem) {
        const updated = await session.updateItem(selectedItem.id, payload);
        setSelectedItemId(updated.id);
        setEditorMode('none');
        notify('success', `已更新「${updated.name}」`);
      } else {
        const created = await session.createItem(payload);
        setSelectedItemId(created.id);
        setEditorMode('none');
        notify('success', `已创建「${created.name}」`);
      }
    } catch (err) {
      notify('error', formatErrorMessage(err));
      throw err;
    }
  };

  const handleCycleTheme = () => {
    const order: ThemePreference[] = ['system', 'light', 'dark'];
    const idx = order.indexOf(snapshot.preferences.theme);
    const next = order[(idx + 1) % order.length] ?? 'system';
    void session.updatePreferences({ theme: next });
  };

  // ==================== 状态分支渲染 ====================

  let content: React.ReactNode;

  if (onboardingRecovery) {
    content = (
      <RecoveryKeyOnboarding
        email={onboardingRecovery.email}
        recoveryKeyFormatted={onboardingRecovery.recoveryKey}
        platform={platform}
        onCopy={(text) => void handleCopy(text, '账户恢复码')}
        onConfirmed={() => {
          setOnboardingRecovery(null);
          notify('success', '欢迎使用 ZeroVault！');
        }}
      />
    );
  } else if (snapshot.status === 'unauthenticated') {
    content = (
      <AuthView
        session={session}
        platform={platform}
        initialServerUrl={snapshot.serverUrl}
        invitationServerUrl={invitationServerUrl}
        sessionNotice={snapshot.sessionNotice}
        onDismissNotice={() => session.clearSessionNotice()}
        onRegisteredWithRecoveryKey={(recoveryKey, email) =>
          setOnboardingRecovery({ recoveryKey, email })
        }
        onNotify={notify}
      />
    );
  } else if (snapshot.status === 'locked') {
    content = (
      <LockScreen
        session={session}
        email={snapshot.account?.email ?? ''}
        serverUrl={snapshot.serverUrl}
        platform={platform}
        onUnlocked={() => notify('success', '密码库已解锁')}
      />
    );
  } else {
    const isSpecialWideView =
      filter.kind === 'audit' || filter.kind === 'conflicts';

    content = (
      <div className="zv-workspace">
        {!snapshot.syncStatus.isOnline ? (
          <div className="zv-banner zv-banner-warn">
            <span style={{ display: 'flex', alignItems: 'center', gap: 7 }}>
              <WifiOff size={14} />
              当前处于离线模式：您的修改已本地加密暂存，恢复联网后将自动推送同步。
            </span>
          </div>
        ) : null}

        {snapshot.conflicts.length > 0 && filter.kind !== 'conflicts' ? (
          <div className="zv-banner zv-banner-warn">
            <span style={{ display: 'flex', alignItems: 'center', gap: 7 }}>
              <AlertTriangle size={14} />
              检测到 {snapshot.conflicts.length} 条多设备同步冲突，请核对保留本地或远端版本。
            </span>
            <button
              type="button"
              className="zv-btn zv-btn-sm"
              onClick={() => {
                setFilter({ kind: 'conflicts' });
                setEditorMode('none');
              }}
            >
              立即处理
            </button>
          </div>
        ) : null}

        <div className="zv-shell-body">
          <Sidebar
            open={mobileSidebarOpen}
            onCloseMobile={() => setMobileSidebarOpen(false)}
            email={snapshot.account?.email ?? ''}
            filter={filter}
            onSelectFilter={(next) => {
              setFilter(next);
              setEditorMode('none');
              setMobilePane('list');
            }}
            items={snapshot.items}
            folders={snapshot.folders}
            conflictCount={snapshot.conflicts.length}
            auditIssueCount={auditIssueCount}
            syncStatus={snapshot.syncStatus}
            theme={snapshot.preferences.theme}
            onCycleTheme={handleCycleTheme}
            onSyncNow={() =>
              void session
                .syncNow()
                .then((r) =>
                  notify(
                    'success',
                    `同步完成：推送 ${r.pushed}，拉取 ${r.pulled}（rev.${r.latestRevision}）`,
                  ),
                )
                .catch((err) => notify('error', formatErrorMessage(err)))
            }
            onLock={() => void session.lock()}
            onOpenGenerator={() => setActiveModal('generator')}
            onOpenTransfer={() => setActiveModal('transfer')}
            onOpenSettings={() => setActiveModal('settings')}
            onCreateFolder={async (name) => {
              await session.createFolder(name);
              notify('success', `已新建文件夹「${name}」`);
            }}
            onRenameFolder={async (id, name) => {
              await session.renameFolder(id, name);
              notify('success', `已重命名文件夹为「${name}」`);
            }}
            onDeleteFolder={async (id) => {
              await session.deleteFolder(id);
              notify('info', '已删除文件夹');
            }}
          />

          {filter.kind === 'audit' ? (
            <AuditView
              report={auditReport}
              loading={auditLoading}
              onRerun={() => void refreshAudit()}
              onOpenMobileSidebar={() => setMobileSidebarOpen(true)}
              onOpenItem={(itemId) => {
                setFilter({ kind: 'all' });
                setSelectedItemId(itemId);
                setEditorMode('edit');
                setMobilePane('detail');
              }}
            />
          ) : filter.kind === 'conflicts' ? (
            <ConflictsView
              conflicts={snapshot.conflicts}
              onOpenMobileSidebar={() => setMobileSidebarOpen(true)}
              onResolve={async (id, strategy) => {
                try {
                  await session.resolveConflict(id, strategy);
                  notify('success', '已按所选策略解决同步冲突');
                } catch (err) {
                  notify('error', formatErrorMessage(err));
                }
              }}
            />
          ) : (
            <>
              <ItemList
                title={getFilterTitle(filter, snapshot.folders)}
                items={filteredItems}
                selectedItemId={selectedItemId}
                searchQuery={searchQuery}
                searchInputRef={searchInputRef}
                isTrashView={filter.kind === 'trash'}
                mobileHidden={isSpecialWideView ? false : mobilePane === 'detail'}
                onOpenMobileSidebar={() => setMobileSidebarOpen(true)}
                onSearchChange={setSearchQuery}
                onSelectItem={(id) => {
                  setSelectedItemId(id);
                  setEditorMode('none');
                  setMobilePane('detail');
                }}
                onNewItem={startNewItem}
                onEmptyTrash={() => setActiveModal('empty_trash')}
              />

              <section
                className="zv-detail-pane"
                data-mobile-hidden={mobilePane === 'list' ? 'true' : 'false'}
              >
                {editorMode === 'create' || (editorMode === 'edit' && selectedItem) ? (
                  <ItemEditor
                    key={editorMode === 'edit' ? selectedItem?.id : 'create'}
                    existingItem={editorMode === 'edit' ? selectedItem : null}
                    defaultFolderId={
                      filter.kind === 'folder' ? filter.folderId : null
                    }
                    folders={snapshot.folders}
                    generatePassword={(opts) => session.generatePassword(opts)}
                    generatePassphrase={(opts) => session.generatePassphrase(opts)}
                    generateTotp={(input, ts) => session.generateTotp(input, ts)}
                    onCopy={(text, label) => void handleCopy(text, label)}
                    onSave={handleSaveEditor}
                    onCancel={() => {
                      setEditorMode('none');
                      if (!selectedItem) setMobilePane('list');
                    }}
                  />
                ) : selectedItem ? (
                  <ItemDetail
                    item={selectedItem}
                    folders={snapshot.folders}
                    platform={platform}
                    generateTotp={(input, ts) => session.generateTotp(input, ts)}
                    onCopy={(text, label) => void handleCopy(text, label)}
                    onToggleFavorite={() =>
                      void session.toggleFavorite(selectedItem.id)
                    }
                    onEdit={() => setEditorMode('edit')}
                    onSoftDelete={async () => {
                      await session.softDeleteItem(selectedItem.id);
                      notify('info', `已将「${selectedItem.name}」移入回收站`);
                      setSelectedItemId(null);
                      setMobilePane('list');
                    }}
                    onRestore={async () => {
                      await session.restoreItem(selectedItem.id);
                      notify('success', `已恢复「${selectedItem.name}」`);
                    }}
                    onPurge={async () => {
                      const name = selectedItem.name;
                      await session.purgeItem(selectedItem.id);
                      notify('info', `已彻底擦除「${name}」`);
                      setSelectedItemId(null);
                      setMobilePane('list');
                    }}
                    onBackMobile={() => setMobilePane('list')}
                  />
                ) : (
                  <div className="zv-empty-state">
                    <div
                      className="zv-brand-mark"
                      style={{ width: 52, height: 52, borderRadius: 14, marginBottom: 14 }}
                    >
                      <Shield size={26} />
                    </div>
                    <div style={{ fontSize: 16, fontWeight: 700, color: 'var(--zv-text-primary)' }}>
                      ZeroVault 零知识密码库
                    </div>
                    <div style={{ fontSize: 13, maxWidth: 340, marginTop: 6 }}>
                      选择左侧任意凭据查看加密详情，或按 <span className="zv-mono">⌘N</span> 创建新条目。
                    </div>
                    <div style={{ display: 'flex', gap: 10, marginTop: 18 }}>
                      <button
                        type="button"
                        className="zv-btn zv-btn-primary"
                        onClick={startNewItem}
                      >
                        <Plus size={14} />
                        新建条目
                      </button>
                      <button
                        type="button"
                        className="zv-btn"
                        onClick={() => setActiveModal('generator')}
                      >
                        <KeyRound size={14} />
                        密码生成器
                      </button>
                    </div>
                  </div>
                )}
              </section>
            </>
          )}
        </div>

        {/* 独立密码生成器弹窗 */}
        {activeModal === 'generator' ? (
          <div className="zv-modal-backdrop" onClick={() => setActiveModal('none')}>
            <div className="zv-modal" style={{ maxWidth: 500 }} onClick={(e) => e.stopPropagation()}>
              <div className="zv-modal-header">
                <strong style={{ fontSize: 15 }}>密码与助记词生成器</strong>
                <button
                  type="button"
                  className="zv-btn zv-btn-ghost zv-btn-icon"
                  onClick={() => setActiveModal('none')}
                  aria-label="关闭生成器"
                >
                  <X size={16} />
                </button>
              </div>
              <div className="zv-modal-body">
                <PasswordGeneratorPanel
                  generatePassword={(opts) => session.generatePassword(opts)}
                  generatePassphrase={(opts) => session.generatePassphrase(opts)}
                  onCopy={(text, label) => void handleCopy(text, label)}
                />
              </div>
            </div>
          </div>
        ) : null}

        {/* 导入 / 导出中心 */}
        {activeModal === 'transfer' ? (
          <TransferModal
            session={session}
            platform={platform}
            onClose={() => setActiveModal('none')}
            onNotify={notify}
          />
        ) : null}

        {/* 安全与设置中心 */}
        {activeModal === 'settings' ? (
          <SettingsModal
            session={session}
            localUnlock={platform.localUnlock}
            email={snapshot.account?.email ?? ''}
            serverUrl={snapshot.serverUrl}
            autoLockMinutes={snapshot.preferences.autoLockMinutes}
            clipboardClearSeconds={snapshot.preferences.clipboardClearSeconds}
            theme={snapshot.preferences.theme}
            syncStatus={snapshot.syncStatus}
            onClose={() => setActiveModal('none')}
            onNotify={notify}
          />
        ) : null}

        {/* 清空回收站确认弹窗 */}
        {activeModal === 'empty_trash' ? (
          <div className="zv-modal-backdrop" onClick={() => setActiveModal('none')}>
            <div className="zv-modal" style={{ maxWidth: 420 }} onClick={(e) => e.stopPropagation()}>
              <div className="zv-modal-header">
                <strong style={{ fontSize: 15 }}>清空回收站</strong>
                <button
                  type="button"
                  className="zv-btn zv-btn-ghost zv-btn-icon"
                  onClick={() => setActiveModal('none')}
                >
                  <X size={16} />
                </button>
              </div>
              <div className="zv-modal-body">
                <p style={{ marginTop: 0, fontSize: 13.5, color: 'var(--zv-text-secondary)' }}>
                  此操作将彻底擦除回收站内全部条目的加密内容并同步到服务端，擦除后无法恢复。确认继续吗？
                </p>
                <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8 }}>
                  <button
                    type="button"
                    className="zv-btn"
                    onClick={() => setActiveModal('none')}
                  >
                    取消
                  </button>
                  <button
                    type="button"
                    className="zv-btn zv-btn-danger"
                    onClick={async () => {
                      const count = await session.emptyTrash();
                      setActiveModal('none');
                      setSelectedItemId(null);
                      notify('info', `已彻底清空 ${count} 条回收站条目`);
                    }}
                  >
                    确认彻底清空
                  </button>
                </div>
              </div>
            </div>
          </div>
        ) : null}
      </div>
    );
  }

  return (
    <>
      {content}
      <ToastViewport
        toasts={toasts}
        clipboard={snapshot.clipboard}
        onClearClipboard={() => void session.clipboard.clearNow()}
        onDismissToast={(id) =>
          setToasts((prev) => prev.filter((t) => t.id !== id))
        }
      />
    </>
  );
}

/**
 * 声明式入口封装：自动完成会话初始化并渲染 VaultApp
 */
export function ZeroVaultApp({
  crypto,
  storage,
  defaultServerUrl,
  invitationServerUrl,
  platform: platformProp,
}: ZeroVaultAppProps) {
  const platform = useMemo(
    () => platformProp ?? createWebPlatformAdapter(),
    [platformProp],
  );
  const [session] = useState(
    () =>
      new VaultSession({
        crypto,
        storage,
        defaultServerUrl,
        clipboardWriter: {
          writeText: (text) => platform.clipboardWrite(text),
        },
      }),
  );
  const [ready, setReady] = useState(false);
  const [initError, setInitError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    session
      .initialize()
      .then(() => {
        if (active) setReady(true);
      })
      .catch((err) => {
        if (active) setInitError(formatErrorMessage(err));
      });
    return () => {
      active = false;
    };
  }, [session]);

  if (initError) {
    return (
      <div className="zv-auth-shell">
        <div className="zv-auth-card">
          <h2 style={{ marginTop: 0, color: 'var(--zv-danger)' }}>
            密码学引擎初始化失败
          </h2>
          <p style={{ fontSize: 13, color: 'var(--zv-text-secondary)' }}>{initError}</p>
        </div>
      </div>
    );
  }

  if (!ready) {
    return (
      <div className="zv-auth-shell">
        <div style={{ display: 'flex', alignItems: 'center', gap: 10, color: 'var(--zv-text-secondary)' }}>
          <Shield size={20} style={{ color: 'var(--zv-accent)' }} />
          <span>正在加载 ZeroVault 加密引擎…</span>
        </div>
      </div>
    );
  }

  return <VaultApp session={session} platform={platform} invitationServerUrl={invitationServerUrl} />;
}
