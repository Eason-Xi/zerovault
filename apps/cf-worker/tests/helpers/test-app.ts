import { createApp } from '../../src/app.js';
import type { WorkerEnv } from '../../src/config.js';
import { encodeBase64Url, randomBytes } from '../../src/crypto/encoding.js';
import { defaultProductionKdf } from '../../src/crypto/validation.js';
import type { CipherEnvelope, KdfParams } from '../../src/types.js';
import { createMockD1, type MockD1Database } from './mock-d1.js';
import { MockVaultHubNamespace } from './mock-vault-hub.js';

export const TEST_JWT_SECRET = 'test-jwt-secret-key-at-least-32-bytes-long-012345';
export const TEST_PRELOGIN_PEPPER = 'test-prelogin-pepper-at-least-32-bytes-long-67890';

export interface TestHarness {
  app: ReturnType<typeof createApp>;
  env: WorkerEnv;
  db: MockD1Database;
  hubs: MockVaultHubNamespace;
  request: (path: string, init?: RequestInit) => Promise<Response>;
  jsonRequest: (
    path: string,
    body: unknown,
    options?: { method?: string; token?: string; headers?: Record<string, string> },
  ) => Promise<Response>;
  cleanup: () => void;
}

export function createTestHarness(overrides: Partial<WorkerEnv> = {}): TestHarness {
  const { db, raw } = createMockD1();
  const hubs = new MockVaultHubNamespace(db);
  const app = createApp();

  const env: WorkerEnv = {
    DB: db,
    VAULT_HUB: hubs,
    ZV_JWT_SECRET: TEST_JWT_SECRET,
    ZV_PRELOGIN_PEPPER: TEST_PRELOGIN_PEPPER,
    ZV_ALLOW_REGISTRATION: 'true',
    ZV_CORS_ORIGINS: '',
    ZV_RATE_LIMIT_PER_MIN: '100',
    ZV_ACCESS_TOKEN_TTL_SECS: '900',
    ZV_REFRESH_TOKEN_TTL_DAYS: '30',
    ...overrides,
  };

  const request = (path: string, init?: RequestInit): Promise<Response> => {
    const url = path.startsWith('http://') || path.startsWith('https://')
      ? path
      : `https://zerovault.test${path}`;
    return Promise.resolve(app.fetch(new Request(url, init), env));
  };

  const jsonRequest = (
    path: string,
    body: unknown,
    options?: { method?: string; token?: string; headers?: Record<string, string> },
  ): Promise<Response> => {
    const headers: Record<string, string> = {
      'Content-Type': 'application/json',
      ...(options?.headers ?? {}),
    };
    if (options?.token) {
      headers.Authorization = `Bearer ${options.token}`;
    }
    return request(path, {
      method: options?.method ?? 'POST',
      headers,
      body: JSON.stringify(body),
    });
  };

  return {
    app,
    env,
    db: raw,
    hubs,
    request,
    jsonRequest,
    cleanup: () => raw.close(),
  };
}

export function makeVerifierB64(fillByte?: number): string {
  const bytes = fillByte === undefined ? randomBytes(32) : new Uint8Array(32).fill(fillByte);
  return encodeBase64Url(bytes);
}

export function makeSaltB64(len = 32): string {
  return encodeBase64Url(randomBytes(len));
}

export function makeWrappedKeyEnvelope(): CipherEnvelope {
  return {
    v: 1,
    alg: 'xchacha20poly1305',
    nonce: encodeBase64Url(randomBytes(24)),
    ct: encodeBase64Url(randomBytes(48)),
  };
}

export function makeRecordEnvelope(ctLen = 64): CipherEnvelope {
  return {
    v: 1,
    alg: 'xchacha20poly1305',
    nonce: encodeBase64Url(randomBytes(24)),
    ct: encodeBase64Url(randomBytes(ctLen)),
  };
}

export function makeRegisterPayload(overrides: Record<string, unknown> = {}): {
  user_id: string;
  email: string;
  kdf: KdfParams;
  kdf_salt: string;
  auth_verifier: string;
  recovery_auth_verifier: string;
  master_wrapped_vault_key: CipherEnvelope;
  recovery_wrapped_vault_key: CipherEnvelope;
  device_name: string;
  platform: string;
  registration_code?: string;
} {
  return {
    user_id: crypto.randomUUID(),
    email: `alice-${crypto.randomUUID().slice(0, 8)}@example.com`,
    kdf: defaultProductionKdf(),
    kdf_salt: makeSaltB64(32),
    auth_verifier: makeVerifierB64(),
    recovery_auth_verifier: makeVerifierB64(),
    master_wrapped_vault_key: makeWrappedKeyEnvelope(),
    recovery_wrapped_vault_key: makeWrappedKeyEnvelope(),
    device_name: 'Test Browser',
    platform: 'web',
    ...overrides,
  };
}
