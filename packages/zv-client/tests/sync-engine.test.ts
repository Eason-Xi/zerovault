import { describe, expect, test } from 'bun:test';
import {
  ApiClient,
  type EncryptedRecord,
  MemoryStorage,
  type SyncPushChange,
  SyncEngine,
  type VaultItem,
  WasmCryptoProvider,
  generateUuid,
} from '../src/index.js';

function jsonRes(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

describe('SyncEngine 离线队列、增量同步与冲突解决策略', () => {
  test('离线失败保留 pendingOps，恢复在线后推送并捕获冲突，三种解决策略均正确生效', async () => {
    const crypto = await WasmCryptoProvider.create();
    const storage = new MemoryStorage();

    // 生成真实用户与 VaultKey
    const reg = await crypto.prepareRegister({
      email: 'sync@example.com',
      masterPassword: 'sync-master-password-123',
    });
    const userId = reg.bundle.user_id;
    const vaultKeyB64 = reg.vault_key_b64;

    await storage.setAccount({
      serverUrl: 'http://mock-server',
      userId,
      email: 'sync@example.com',
      deviceId: generateUuid(),
      accessToken: 'tok-1',
      accessExpiresAt: new Date(Date.now() + 3600_000).toISOString(),
      refreshToken: 'ref-1',
      refreshExpiresAt: new Date(Date.now() + 86400_000).toISOString(),
      kdf: reg.bundle.kdf,
      kdfSalt: reg.bundle.kdf_salt,
      masterWrappedVaultKey: reg.bundle.master_wrapped_vault_key,
      lastSyncedRevision: 0,
    });

    // 模拟内存服务端账本
    let serverRevision = 0;
    const serverRecords = new Map<string, EncryptedRecord>();
    let networkDown = true;

    const api = new ApiClient({
      serverUrl: 'http://mock-server',
      getAuthTokens: () => ({
        accessToken: 'tok-1',
        accessExpiresAt: new Date(Date.now() + 3600_000).toISOString(),
        refreshToken: 'ref-1',
      }),
      fetchFn: async (input, init) => {
        if (networkDown) {
          throw new Error('offline');
        }
        const url = typeof input === 'string' ? input : input.toString();
        if (url.includes('/api/v1/vault/sync') && init?.method === 'POST') {
          const body = JSON.parse(String(init.body)) as { changes: SyncPushChange[] };
          const accepted = [];
          const conflicts = [];
          const nowIso = new Date().toISOString();
          for (const ch of body.changes) {
            const existing = serverRecords.get(ch.id);
            const currentRev = existing?.revision ?? 0;
            if (currentRev === ch.expected_revision) {
              serverRevision += 1;
              serverRecords.set(ch.id, {
                id: ch.id,
                record_scope: ch.record_scope,
                revision: serverRevision,
                deleted: ch.deleted,
                updated_at: nowIso,
                envelope: ch.envelope,
              });
              accepted.push({
                id: ch.id,
                record_scope: ch.record_scope,
                revision: serverRevision,
                updated_at: nowIso,
              });
            } else if (existing) {
              conflicts.push({
                id: ch.id,
                record_scope: ch.record_scope,
                expected_revision: ch.expected_revision,
                server_record: existing,
              });
            }
          }
          return jsonRes(200, {
            new_revision: serverRevision,
            accepted,
            conflicts,
          });
        }

        if (url.includes('/api/v1/vault/sync') && init?.method === 'GET') {
          const parsed = new URL(url);
          const since = Number(parsed.searchParams.get('since_revision') ?? '0');
          const records = Array.from(serverRecords.values())
            .filter((r) => r.revision > since)
            .sort((a, b) => a.revision - b.revision);
          return jsonRes(200, {
            latest_revision: serverRevision,
            records,
          });
        }
        throw new Error(`unexpected ${url}`);
      },
    });

    const engine = new SyncEngine({
      api,
      storage,
      crypto,
      getVaultKeyB64: () => vaultKeyB64,
    });

    // 1. 构造 3 个本地新条目并在离线状态入队
    const mkItem = async (id: string, name: string, pw: string): Promise<VaultItem> => ({
      id,
      name,
      folder_id: null,
      tags: [],
      favorite: false,
      custom_fields: [],
      notes: null,
      data: {
        type: 'login',
        username: 'u',
        password: pw,
        uris: [],
        totp: null,
        password_history: [],
      },
      created_at: '2026-12-06T00:00:00Z',
      updated_at: '2026-12-06T00:00:00Z',
      deleted_at: null,
    });

    const idA = generateUuid();
    const idB = generateUuid();
    const idC = generateUuid();

    for (const [id, name, pw] of [
      [idA, 'SiteA', 'pwA-1'],
      [idB, 'SiteB', 'pwB-1'],
      [idC, 'SiteC', 'pwC-1'],
    ] as const) {
      const item = await mkItem(id, name, pw);
      const env = await crypto.encryptRecord({
        vault_key_b64: vaultKeyB64,
        user_id: userId,
        record_id: id,
        record_scope: 'item',
        data: item,
      });
      await engine.enqueueLocalMutation({
        id,
        recordScope: 'item',
        deleted: false,
        updatedAt: item.updated_at,
        envelope: env,
      });
    }

    // 离线同步失败不应丢失 pendingOps
    await expect(engine.syncNow()).rejects.toThrow();
    expect((await storage.listPendingOps()).length).toBe(3);

    // 2. 恢复联网，首轮同步全部推送成功
    networkDown = false;
    const firstSync = await engine.syncNow();
    expect(firstSync.pushed).toBe(3);
    expect(firstSync.conflicts).toBe(0);
    expect(firstSync.latestRevision).toBe(3);
    expect((await storage.listPendingOps()).length).toBe(0);

    // 3. 模拟另一台设备在服务端同时推进了 idA, idB, idC 到更高修订号
    for (const [id, name, remotePw] of [
      [idA, 'SiteA-Remote', 'pwA-remote'],
      [idB, 'SiteB-Remote', 'pwB-remote'],
      [idC, 'SiteC-Remote', 'pwC-remote'],
    ] as const) {
      serverRevision += 1;
      const remoteItem = await mkItem(id, name, remotePw);
      const env = await crypto.encryptRecord({
        vault_key_b64: vaultKeyB64,
        user_id: userId,
        record_id: id,
        record_scope: 'item',
        data: remoteItem,
      });
      serverRecords.set(id, {
        id,
        record_scope: 'item',
        revision: serverRevision,
        deleted: false,
        updated_at: '2026-12-06T01:00:00Z',
        envelope: env,
      });
    }

    // 4. 本地未拉取远端就修改 idA, idB, idC（expectedRevision 仍停留在旧值），触发冲突
    for (const [id, name, localPw] of [
      [idA, 'SiteA-Local', 'pwA-local'],
      [idB, 'SiteB-Local', 'pwB-local'],
      [idC, 'SiteC-Local', 'pwC-local'],
    ] as const) {
      const localItem = await mkItem(id, name, localPw);
      const env = await crypto.encryptRecord({
        vault_key_b64: vaultKeyB64,
        user_id: userId,
        record_id: id,
        record_scope: 'item',
        data: localItem,
      });
      await engine.enqueueLocalMutation({
        id,
        recordScope: 'item',
        deleted: false,
        updatedAt: '2026-12-06T01:05:00Z',
        envelope: env,
      });
    }

    const conflictSync = await engine.syncNow();
    expect(conflictSync.conflicts).toBe(3);
    expect((await storage.listConflicts()).length).toBe(3);
    expect((await storage.listPendingOps()).length).toBe(0);

    // 5. 分别测试三种冲突解决策略：
    // 5a. idA -> keep_remote
    await engine.resolveConflict(idA, 'keep_remote');
    const recA = await storage.getRecord(idA);
    const decA = await crypto.decryptRecord<VaultItem>({
      vault_key_b64: vaultKeyB64,
      user_id: userId,
      record_id: idA,
      record_scope: 'item',
      envelope: recA!.envelope,
    });
    expect(decA.name).toBe('SiteA-Remote');

    // 5b. idB -> keep_local（自动以服务端新 revision 重推成功）
    await engine.resolveConflict(idB, 'keep_local');
    const decBServer = await crypto.decryptRecord<VaultItem>({
      vault_key_b64: vaultKeyB64,
      user_id: userId,
      record_id: idB,
      record_scope: 'item',
      envelope: serverRecords.get(idB)!.envelope,
    });
    expect(decBServer.name).toBe('SiteB-Local');

    // 5c. idC -> keep_both（原 ID 保留远端，本地另存为新 UUID 副本并正确绑定新 record_id AAD）
    await engine.resolveConflict(idC, 'keep_both');
    expect((await storage.listConflicts()).length).toBe(0);
    const allRecs = await storage.listRecords();
    expect(allRecs.length).toBe(4); // idA, idB, idC + 冲突副本
    const copyRec = allRecs.find((r) => ![idA, idB, idC].includes(r.id));
    expect(copyRec).toBeDefined();
    const decCopy = await crypto.decryptRecord<VaultItem>({
      vault_key_b64: vaultKeyB64,
      user_id: userId,
      record_id: copyRec!.id,
      record_scope: 'item',
      envelope: copyRec!.envelope,
    });
    expect(decCopy.name.startsWith('SiteC-Local（冲突副本')).toBe(true);
    expect(serverRecords.has(copyRec!.id)).toBe(true);
  });
});
