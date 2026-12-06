import type { CipherEnvelope } from './crypto.js';

/** URI 自动填充与匹配模式 */
export type UriMatchMode =
  | 'domain'
  | 'host'
  | 'starts_with'
  | 'exact'
  | 'regex'
  | 'never';

/** 登录条目关联的单个 URI 规则 */
export interface LoginUri {
  uri: string;
  match_mode?: UriMatchMode | null;
}

/** 密码历史记录 */
export interface PasswordHistoryEntry {
  password: string;
  changed_at: string;
}

/** API Key 环境变量键值对 */
export interface EnvEntry {
  key: string;
  value: string;
  description?: string | null;
}

/** 自定义字段展示类型 */
export type CustomFieldType = 'text' | 'hidden' | 'boolean';

/** 条目扩展自定义字段 */
export interface CustomField {
  name: string;
  value: string;
  field_type: CustomFieldType;
}

export interface LoginItemData {
  type: 'login';
  username?: string | null;
  password?: string | null;
  uris: LoginUri[];
  totp?: string | null;
  password_history: PasswordHistoryEntry[];
}

export interface SecureNoteItemData {
  type: 'secure_note';
  content: string;
}

export interface CardItemData {
  type: 'card';
  cardholder_name?: string | null;
  number?: string | null;
  brand?: string | null;
  exp_month?: string | null;
  exp_year?: string | null;
  code?: string | null;
}

export interface IdentityItemData {
  type: 'identity';
  title?: string | null;
  first_name?: string | null;
  middle_name?: string | null;
  last_name?: string | null;
  username?: string | null;
  company?: string | null;
  email?: string | null;
  phone?: string | null;
  address1?: string | null;
  address2?: string | null;
  city?: string | null;
  state?: string | null;
  postal_code?: string | null;
  country?: string | null;
  ssn?: string | null;
  passport_number?: string | null;
  license_number?: string | null;
}

export interface SshKeyItemData {
  type: 'ssh_key';
  private_key: string;
  public_key: string;
  fingerprint?: string | null;
  passphrase?: string | null;
}

export interface ApiKeyItemData {
  type: 'api_key';
  service?: string | null;
  env: EnvEntry[];
}

/** 6 类密码库凭据联合类型 */
export type ItemData =
  | LoginItemData
  | SecureNoteItemData
  | CardItemData
  | IdentityItemData
  | SshKeyItemData
  | ApiKeyItemData;

export type ItemKind = ItemData['type'];

/** 彻底删除（清空回收站）时的墓碑标记标签，保持合法 VaultItem 格式以便跨端兼容 */
export const PURGED_ITEM_TAG = '__zv_purged__';

/** 密码库明文条目完整模型（仅驻留客户端内存或信封加密存储） */
export interface VaultItem {
  id: string;
  name: string;
  folder_id?: string | null;
  tags: string[];
  favorite: boolean;
  custom_fields: CustomField[];
  notes?: string | null;
  data: ItemData;
  created_at: string;
  updated_at: string;
  deleted_at?: string | null;
}

/** 密码库文件夹模型（名称端到端加密） */
export interface Folder {
  id: string;
  name: string;
  created_at: string;
  updated_at: string;
  deleted_at?: string | null;
}

/** 同步记录作用域 */
export type RecordScope = 'item' | 'folder';

/** 服务端保存与下发的加密记录信封 */
export interface EncryptedRecord {
  id: string;
  record_scope: RecordScope;
  revision: number;
  deleted: boolean;
  updated_at: string;
  envelope: CipherEnvelope;
}

/** 客户端增量推送单条变更请求 */
export interface SyncPushChange {
  id: string;
  record_scope: RecordScope;
  expected_revision: number;
  deleted: boolean;
  envelope: CipherEnvelope;
}

/** 服务端接受的同步回执 */
export interface SyncAccepted {
  id: string;
  record_scope: RecordScope;
  revision: number;
  updated_at: string;
}

/** 乐观并发冲突详情 */
export interface SyncConflict {
  id: string;
  record_scope: RecordScope;
  expected_revision: number;
  server_record: EncryptedRecord;
}

/** 判定 VaultItem 是否为已彻底擦除内容的墓碑记录 */
export function isPurgedItem(item: VaultItem): boolean {
  return Boolean(item.deleted_at) && item.tags.includes(PURGED_ITEM_TAG);
}
