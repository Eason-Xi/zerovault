import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { type VaultItem, WasmCryptoProvider } from '@zerovault/client';
import type {
  SessionStorageAreaLike,
  StorageAreaLike,
} from '../src/background/storage.js';
import type { AlarmsAdapter } from '../src/background/vault-engine.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const wasmPath = path.resolve(__dirname, '../../../packages/zv-wasm-pkg/zv_wasm_bg.wasm');

export function createRealWasmCrypto(): WasmCryptoProvider {
  const bytes = fs.readFileSync(wasmPath);
  return new WasmCryptoProvider({ wasmSource: bytes });
}

export function createMemoryStorageArea(): StorageAreaLike & {
  dump: () => Record<string, unknown>;
} {
  const store = new Map<string, unknown>();
  return {
    async get(keys) {
      if (keys === null || keys === undefined) {
        return Object.fromEntries(store.entries());
      }
      if (typeof keys === 'string') {
        return store.has(keys) ? { [keys]: structuredClone(store.get(keys)) } : {};
      }
      if (Array.isArray(keys)) {
        const out: Record<string, unknown> = {};
        for (const k of keys) {
          if (store.has(k)) out[k] = structuredClone(store.get(k));
        }
        return out;
      }
      const out: Record<string, unknown> = {};
      for (const [k, defVal] of Object.entries(keys)) {
        out[k] = store.has(k) ? structuredClone(store.get(k)) : defVal;
      }
      return out;
    },
    async set(items) {
      for (const [k, v] of Object.entries(items)) {
        store.set(k, structuredClone(v));
      }
    },
    async remove(keys) {
      const list = Array.isArray(keys) ? keys : [keys];
      for (const k of list) {
        store.delete(k);
      }
    },
    async clear() {
      store.clear();
    },
    dump() {
      return Object.fromEntries(store.entries());
    },
  };
}

export function createMemorySessionArea(): SessionStorageAreaLike & {
  accessLevels: string[];
  dump: () => Record<string, unknown>;
} {
  const base = createMemoryStorageArea();
  const accessLevels: string[] = [];
  return {
    ...base,
    accessLevels,
    async setAccessLevel(options) {
      accessLevels.push(options.accessLevel);
    },
  };
}

export function createMockAlarms(): AlarmsAdapter & {
  alarms: Map<string, chrome.alarms.AlarmCreateInfo>;
  cleared: string[];
} {
  const alarms = new Map<string, chrome.alarms.AlarmCreateInfo>();
  const cleared: string[] = [];
  return {
    alarms,
    cleared,
    create(name, info) {
      alarms.set(name, info);
    },
    clear(name) {
      cleared.push(name);
      return alarms.delete(name);
    },
  };
}

export function makeLoginItem(overrides: {
  id: string;
  name: string;
  username?: string;
  password?: string;
  uris: Array<{ uri: string; match_mode?: 'domain' | 'host' | 'starts_with' | 'exact' | 'regex' | 'never' }>;
  totp?: string | null;
  favorite?: boolean;
  deleted_at?: string | null;
}): VaultItem {
  const now = '2026-12-06T00:00:00Z';
  return {
    id: overrides.id,
    name: overrides.name,
    folder_id: null,
    tags: [],
    favorite: overrides.favorite ?? false,
    custom_fields: [],
    notes: null,
    data: {
      type: 'login',
      username: overrides.username ?? 'alice@example.com',
      password: overrides.password ?? 'S3cret!Pass',
      uris: overrides.uris,
      totp: overrides.totp ?? null,
      password_history: [],
    },
    created_at: now,
    updated_at: now,
    deleted_at: overrides.deleted_at ?? null,
  };
}
