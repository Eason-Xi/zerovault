import type { ItemData, ItemKind, UriMatchMode, VaultItem } from '@zerovault/client';

export const ITEM_KIND_META: Record<
  ItemKind,
  { label: string; shortLabel: string; description: string }
> = {
  login: {
    label: '登录凭据',
    shortLabel: '登录',
    description: '网站/应用账号、密码、网址规则与 TOTP 动态码',
  },
  secure_note: {
    label: '安全笔记',
    shortLabel: '笔记',
    description: '端到端加密纯文本备忘录与敏感记录',
  },
  card: {
    label: '银行卡',
    shortLabel: '卡片',
    description: '借记卡/信用卡号、有效期与安全码',
  },
  identity: {
    label: '身份信息',
    shortLabel: '身份',
    description: '个人姓名、证件号、联系方式与地址',
  },
  ssh_key: {
    label: 'SSH 密钥',
    shortLabel: 'SSH',
    description: '公私钥对、指纹与密钥口令',
  },
  api_key: {
    label: 'API 密钥',
    shortLabel: 'API',
    description: '服务凭据与 .env 环境变量键值对',
  },
};

export const URI_MATCH_MODE_LABELS: Record<UriMatchMode, string> = {
  domain: '主域匹配（推荐）',
  host: '精确主机与端口',
  starts_with: '前缀匹配',
  exact: '完全一致',
  regex: '正则表达式',
  never: '永不自动匹配',
};

export function createEmptyItemData(kind: ItemKind): ItemData {
  switch (kind) {
    case 'login':
      return {
        type: 'login',
        username: '',
        password: '',
        uris: [],
        totp: null,
        password_history: [],
      };
    case 'secure_note':
      return {
        type: 'secure_note',
        content: '',
      };
    case 'card':
      return {
        type: 'card',
        cardholder_name: '',
        number: '',
        brand: '',
        exp_month: '',
        exp_year: '',
        code: '',
      };
    case 'identity':
      return {
        type: 'identity',
        title: '',
        first_name: '',
        middle_name: '',
        last_name: '',
        username: '',
        company: '',
        email: '',
        phone: '',
        address1: '',
        address2: '',
        city: '',
        state: '',
        postal_code: '',
        country: '',
        ssn: '',
        passport_number: '',
        license_number: '',
      };
    case 'ssh_key':
      return {
        type: 'ssh_key',
        private_key: '',
        public_key: '',
        fingerprint: '',
        passphrase: '',
      };
    case 'api_key':
      return {
        type: 'api_key',
        service: '',
        env: [{ key: 'API_KEY', value: '', description: '' }],
      };
  }
}

export function getItemSubtitle(item: VaultItem): string {
  switch (item.data.type) {
    case 'login':
      return item.data.username || item.data.uris[0]?.uri || '登录凭据';
    case 'secure_note':
      return (
        item.data.content.split('\n')[0]?.trim().slice(0, 48) || '安全笔记'
      );
    case 'card': {
      const num = item.data.number?.replace(/\s+/g, '') ?? '';
      const last4 = num.length >= 4 ? `•••• ${num.slice(-4)}` : '';
      return [item.data.brand, last4].filter(Boolean).join(' ') || '银行卡';
    }
    case 'identity': {
      const fullName = [item.data.last_name, item.data.first_name]
        .filter(Boolean)
        .join('');
      return item.data.email || fullName || item.data.username || '身份信息';
    }
    case 'ssh_key':
      return item.data.fingerprint || item.data.public_key.slice(0, 32) || 'SSH 密钥';
    case 'api_key':
      return (
        item.data.service ||
        (item.data.env.length > 0 ? `${item.data.env.length} 个环境变量` : 'API 密钥')
      );
  }
}

export function matchesItemSearch(item: VaultItem, query: string): boolean {
  const q = query.trim().toLowerCase();
  if (!q) return true;
  if (item.name.toLowerCase().includes(q)) return true;
  if (item.tags.some((t) => t.toLowerCase().includes(q))) return true;
  if (item.notes?.toLowerCase().includes(q)) return true;

  switch (item.data.type) {
    case 'login':
      return (
        Boolean(item.data.username?.toLowerCase().includes(q)) ||
        item.data.uris.some((u) => u.uri.toLowerCase().includes(q))
      );
    case 'secure_note':
      return item.data.content.toLowerCase().includes(q);
    case 'card':
      return (
        Boolean(item.data.cardholder_name?.toLowerCase().includes(q)) ||
        Boolean(item.data.brand?.toLowerCase().includes(q))
      );
    case 'identity':
      return [
        item.data.first_name,
        item.data.last_name,
        item.data.email,
        item.data.username,
        item.data.company,
        item.data.phone,
      ].some((v) => Boolean(v?.toLowerCase().includes(q)));
    case 'ssh_key':
      return (
        Boolean(item.data.fingerprint?.toLowerCase().includes(q)) ||
        item.data.public_key.toLowerCase().includes(q)
      );
    case 'api_key':
      return (
        Boolean(item.data.service?.toLowerCase().includes(q)) ||
        item.data.env.some((e) => e.key.toLowerCase().includes(q))
      );
  }
}

export function formatDateTime(iso: string): string {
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

export function maskCardNumber(raw?: string | null): string {
  if (!raw) return '—';
  const digits = raw.replace(/\s+/g, '');
  if (digits.length <= 4) return digits;
  return `•••• •••• •••• ${digits.slice(-4)}`;
}
