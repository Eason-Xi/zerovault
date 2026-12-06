import {
  formatErrorMessage,
  type ImportSummary,
  type VaultExportData,
  type VaultSession,
} from '@zerovault/client';
import {
  AlertTriangle,
  CheckCircle2,
  Download,
  FileUp,
  Lock,
  Upload,
  X,
} from 'lucide-react';
import { useState } from 'react';
import type { PlatformAdapter } from '../platform.js';
import { ITEM_KIND_META } from '../utils/itemHelpers.js';

export function TransferModal({
  session,
  platform,
  onClose,
  onNotify,
}: {
  session: VaultSession;
  platform: PlatformAdapter;
  onClose: () => void;
  onNotify: (kind: 'info' | 'success' | 'error', text: string) => void;
}) {
  const [tab, setTab] = useState<'export' | 'import'>('export');

  // 导出状态
  const [exportFormat, setExportFormat] = useState<'zvbak' | 'bitwarden'>('zvbak');
  const [backupPw, setBackupPw] = useState('');
  const [backupPwConfirm, setBackupPwConfirm] = useState('');
  const [exporting, setExporting] = useState(false);

  // 导入状态
  const [importFormat, setImportFormat] = useState<'zvbak' | 'bitwarden' | 'csv'>('zvbak');
  const [importText, setImportText] = useState('');
  const [importFileName, setImportFileName] = useState<string | null>(null);
  const [importBackupPw, setImportBackupPw] = useState('');
  const [previewData, setPreviewData] = useState<VaultExportData | null>(null);
  const [importSummary, setImportSummary] = useState<ImportSummary | null>(null);
  const [parsing, setParsing] = useState(false);
  const [importing, setImporting] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const handleExport = async () => {
    setErrorMsg(null);
    if (exportFormat === 'zvbak') {
      if (!backupPw) {
        setErrorMsg('请输入用于加密 .zvbak 备份的独立口令');
        return;
      }
      if (backupPw !== backupPwConfirm) {
        setErrorMsg('两次输入的备份口令不一致');
        return;
      }
    }

    setExporting(true);
    try {
      const dateTag = new Date().toISOString().slice(0, 10);
      if (exportFormat === 'zvbak') {
        const content = await session.exportZvbak(backupPw);
        await platform.saveTextFile({
          filename: `zerovault-backup-${dateTag}.zvbak`,
          content,
          mimeType: 'application/json;charset=utf-8',
        });
        setBackupPw('');
        setBackupPwConfirm('');
        onNotify('success', '已导出 ZeroVault 加密备份 (.zvbak)');
      } else {
        const content = await session.exportBitwardenJson();
        await platform.saveTextFile({
          filename: `zerovault-bitwarden-export-${dateTag}.json`,
          content,
          mimeType: 'application/json;charset=utf-8',
        });
        onNotify('success', '已导出 Bitwarden JSON 文件（明文，请妥善保管）');
      }
    } catch (err) {
      setErrorMsg(formatErrorMessage(err));
    } finally {
      setExporting(false);
    }
  };

  const handlePickFile = async () => {
    setErrorMsg(null);
    setPreviewData(null);
    setImportSummary(null);
    const accept =
      importFormat === 'csv'
        ? '.csv,text/csv'
        : importFormat === 'zvbak'
          ? '.zvbak,.json,application/json'
          : '.json,application/json';
    const picked = await platform.pickTextFile({ accept });
    if (picked) {
      setImportFileName(picked.name);
      setImportText(picked.content);
    }
  };

  const handleParsePreview = async () => {
    setErrorMsg(null);
    setImportSummary(null);
    if (!importText.trim()) {
      setErrorMsg('请先选择文件或粘贴导入内容');
      return;
    }
    setParsing(true);
    try {
      let data: VaultExportData;
      if (importFormat === 'zvbak') {
        if (!importBackupPw) {
          setErrorMsg('请输入该 .zvbak 备份文件的解密口令');
          setParsing(false);
          return;
        }
        data = await session.previewImportZvbak(importText, importBackupPw);
      } else if (importFormat === 'bitwarden') {
        data = await session.previewImportBitwardenJson(importText);
      } else {
        data = await session.previewImportCsv(importText);
      }
      setPreviewData(data);
    } catch (err) {
      setErrorMsg(formatErrorMessage(err));
      setPreviewData(null);
    } finally {
      setParsing(false);
    }
  };

  const handleConfirmImport = async () => {
    if (!previewData) return;
    setErrorMsg(null);
    setImporting(true);
    try {
      const summary = await session.commitImportedData(previewData);
      setImportSummary(summary);
      setPreviewData(null);
      setImportText('');
      setImportBackupPw('');
      setImportFileName(null);
      onNotify(
        'success',
        `导入完成：${summary.itemsImported} 条条目、${summary.foldersImported} 个文件夹`,
      );
    } catch (err) {
      setErrorMsg(formatErrorMessage(err));
    } finally {
      setImporting(false);
    }
  };

  return (
    <div className="zv-modal-backdrop" onClick={onClose}>
      <div className="zv-modal" onClick={(e) => e.stopPropagation()}>
        <div className="zv-modal-header">
          <strong style={{ fontSize: 15 }}>密码库导入与导出</strong>
          <button
            type="button"
            className="zv-btn zv-btn-ghost zv-btn-icon"
            onClick={onClose}
            aria-label="关闭导入导出弹窗"
          >
            <X size={16} />
          </button>
        </div>

        <div className="zv-modal-body" style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
          <div className="zv-tabs" style={{ gridTemplateColumns: '1fr 1fr', marginBottom: 0 }}>
            <button
              type="button"
              className={`zv-tab ${tab === 'export' ? 'active' : ''}`}
              onClick={() => {
                setTab('export');
                setErrorMsg(null);
              }}
            >
              导出备份
            </button>
            <button
              type="button"
              className={`zv-tab ${tab === 'import' ? 'active' : ''}`}
              onClick={() => {
                setTab('import');
                setErrorMsg(null);
              }}
            >
              导入数据
            </button>
          </div>

          {errorMsg ? (
            <div
              style={{
                padding: '9px 11px',
                borderRadius: 'var(--zv-radius-sm)',
                background: 'var(--zv-danger-soft)',
                color: 'var(--zv-danger)',
                fontSize: 12.5,
              }}
            >
              {errorMsg}
            </div>
          ) : null}

          {tab === 'export' ? (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
              <div>
                <label className="zv-label">导出格式</label>
                <select
                  className="zv-select"
                  value={exportFormat}
                  onChange={(e) => {
                    setExportFormat(e.target.value as 'zvbak' | 'bitwarden');
                    setErrorMsg(null);
                  }}
                >
                  <option value="zvbak">ZeroVault 加密备份（.zvbak，强推荐）</option>
                  <option value="bitwarden">Bitwarden 未加密 JSON（用于迁移）</option>
                </select>
              </div>

              {exportFormat === 'zvbak' ? (
                <>
                  <div
                    style={{
                      display: 'flex',
                      alignItems: 'center',
                      gap: 8,
                      fontSize: 12.5,
                      padding: '8px 10px',
                      borderRadius: 'var(--zv-radius-sm)',
                      background: 'var(--zv-accent-soft)',
                      color: 'var(--zv-accent-text)',
                    }}
                  >
                    <Lock size={14} style={{ flexShrink: 0 }} />
                    <span>
                      .zvbak 使用独立的 Argon2id + XChaCha20-Poly1305 口令加密，安全可离线归档。
                    </span>
                  </div>
                  <div>
                    <label className="zv-label">设置备份加密口令</label>
                    <input
                      type="password"
                      className="zv-input"
                      placeholder="输入独立的备份保护口令"
                      value={backupPw}
                      onChange={(e) => setBackupPw(e.target.value)}
                    />
                  </div>
                  <div>
                    <label className="zv-label">确认备份口令</label>
                    <input
                      type="password"
                      className="zv-input"
                      placeholder="再次输入备份保护口令"
                      value={backupPwConfirm}
                      onChange={(e) => setBackupPwConfirm(e.target.value)}
                    />
                  </div>
                </>
              ) : (
                <div
                  style={{
                    display: 'flex',
                    alignItems: 'flex-start',
                    gap: 8,
                    fontSize: 12.5,
                    padding: '9px 11px',
                    borderRadius: 'var(--zv-radius-sm)',
                    background: 'var(--zv-warn-soft)',
                    color: 'var(--zv-warn)',
                  }}
                >
                  <AlertTriangle size={15} style={{ flexShrink: 0, marginTop: 1 }} />
                  <span>
                    Bitwarden JSON 导出包含全部明文密码与私钥！导出后请及时清理明文文件，切勿留在公共目录或云盘。
                  </span>
                </div>
              )}

              <div style={{ display: 'flex', justifyContent: 'flex-end' }}>
                <button
                  type="button"
                  className="zv-btn zv-btn-primary"
                  disabled={exporting}
                  onClick={() => void handleExport()}
                >
                  <Download size={14} />
                  {exporting ? '正在生成导出文件…' : '导出并保存文件'}
                </button>
              </div>
            </div>
          ) : (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
              <div>
                <label className="zv-label">源数据格式</label>
                <select
                  className="zv-select"
                  value={importFormat}
                  onChange={(e) => {
                    setImportFormat(e.target.value as 'zvbak' | 'bitwarden' | 'csv');
                    setPreviewData(null);
                    setImportSummary(null);
                    setErrorMsg(null);
                  }}
                >
                  <option value="zvbak">ZeroVault 加密备份 (.zvbak)</option>
                  <option value="bitwarden">Bitwarden JSON</option>
                  <option value="csv">通用 / Chrome / Bitwarden CSV</option>
                </select>
              </div>

              <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                <button type="button" className="zv-btn" onClick={() => void handlePickFile()}>
                  <FileUp size={14} />
                  选择本地文件
                </button>
                {importFileName ? (
                  <span className="zv-badge zv-badge-accent">{importFileName}</span>
                ) : (
                  <span style={{ fontSize: 12, color: 'var(--zv-text-muted)' }}>
                    也可直接在下方粘贴文件文本
                  </span>
                )}
              </div>

              <textarea
                className="zv-textarea zv-mono"
                style={{ minHeight: 110 }}
                placeholder={
                  importFormat === 'csv'
                    ? 'name,url,username,password,note\nGitHub,https://github.com,alice,secret,'
                    : '粘贴 JSON / .zvbak 内容或点击上方选择文件…'
                }
                value={importText}
                onChange={(e) => {
                  setImportText(e.target.value);
                  setPreviewData(null);
                }}
              />

              {importFormat === 'zvbak' ? (
                <div>
                  <label className="zv-label">备份文件解密口令</label>
                  <input
                    type="password"
                    className="zv-input"
                    placeholder="输入 .zvbak 备份口令"
                    value={importBackupPw}
                    onChange={(e) => setImportBackupPw(e.target.value)}
                  />
                </div>
              ) : null}

              {previewData ? (
                <div
                  style={{
                    border: '1px solid var(--zv-border-strong)',
                    borderRadius: 'var(--zv-radius-md)',
                    padding: 12,
                    background: 'var(--zv-bg-subtle)',
                  }}
                >
                  <div style={{ fontWeight: 600, marginBottom: 6 }}>
                    解析预览：共 {previewData.items.length} 条条目，{previewData.folders.length} 个文件夹
                  </div>
                  <div style={{ fontSize: 12, color: 'var(--zv-text-secondary)', marginBottom: 8 }}>
                    所有导入记录将在本地重新分配唯一 UUID 并以您的 VaultKey 端到端加密。
                  </div>
                  <div style={{ maxHeight: 120, overflowY: 'auto', display: 'flex', flexDirection: 'column', gap: 4 }}>
                    {previewData.items.slice(0, 8).map((it, idx) => (
                      <div key={idx} style={{ display: 'flex', justifyContent: 'space-between', fontSize: 12.5 }}>
                        <span>{it.name}</span>
                        <span className="zv-badge">{ITEM_KIND_META[it.data.type].shortLabel}</span>
                      </div>
                    ))}
                    {previewData.items.length > 8 ? (
                      <div style={{ fontSize: 11.5, color: 'var(--zv-text-muted)' }}>
                        …其余 {previewData.items.length - 8} 条已略
                      </div>
                    ) : null}
                  </div>
                  <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8, marginTop: 12 }}>
                    <button
                      type="button"
                      className="zv-btn zv-btn-sm"
                      onClick={() => setPreviewData(null)}
                    >
                      取消
                    </button>
                    <button
                      type="button"
                      className="zv-btn zv-btn-primary zv-btn-sm"
                      disabled={importing}
                      onClick={() => void handleConfirmImport()}
                    >
                      <Upload size={13} />
                      {importing ? '正在加密导入…' : `确认导入 ${previewData.items.length} 条记录`}
                    </button>
                  </div>
                </div>
              ) : (
                <div style={{ display: 'flex', justifyContent: 'flex-end' }}>
                  <button
                    type="button"
                    className="zv-btn zv-btn-primary"
                    disabled={parsing}
                    onClick={() => void handleParsePreview()}
                  >
                    {parsing ? '正在解析校验…' : '解析并预览'}
                  </button>
                </div>
              )}

              {importSummary ? (
                <div
                  style={{
                    display: 'flex',
                    alignItems: 'center',
                    gap: 8,
                    padding: '10px 12px',
                    borderRadius: 'var(--zv-radius-sm)',
                    background: 'var(--zv-success-soft)',
                    color: 'var(--zv-success)',
                    fontSize: 13,
                  }}
                >
                  <CheckCircle2 size={16} />
                  <span>
                    已成功导入 {importSummary.itemsImported} 条条目与{' '}
                    {importSummary.foldersImported} 个新文件夹，正在后台加密同步。
                  </span>
                </div>
              ) : null}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
