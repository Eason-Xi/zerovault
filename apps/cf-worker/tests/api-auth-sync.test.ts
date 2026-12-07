import { describe, expect, test } from 'bun:test';
import { MAX_RECORD_CT_LEN } from '../src/crypto/validation.js';
import { MAX_BODY_BYTES } from '../src/middleware/security.js';
import {
  createTestHarness,
  makeRecordEnvelope,
  makeRegisterPayload,
  makeSaltB64,
  makeVerifierB64,
  makeWrappedKeyEnvelope,
} from './helpers/test-app.js';

describe('HTTP REST API 全量契约与安全回归测试', () => {
  test('GET /health 返回标准结构与安全响应头', async () => {
    const h = createTestHarness();
    try {
      const res = await h.request('/health');
      expect(res.status).toBe(200);
      expect(await res.json()).toEqual({
        status: 'ok',
        version: '0.1.0',
        runtime: 'cloudflare-workers',
      });
      expect(res.headers.get('X-Content-Type-Options')).toBe('nosniff');
      expect(res.headers.get('X-Frame-Options')).toBe('DENY');
      expect(res.headers.get('Cache-Control')).toBe('no-store');
      expect(res.headers.get('Referrer-Policy')).toBe('no-referrer');
    } finally {
      h.cleanup();
    }
  });

  test('prelogin 防枚举（未知邮箱确定性伪 Salt + HTTP 200，已注册返回真实 Salt）', async () => {
    const h = createTestHarness();
    try {
      const r1 = await h.jsonRequest('/api/v1/auth/prelogin', { email: 'Unknown@Example.com' });
      const r2 = await h.jsonRequest('/api/v1/auth/prelogin', { email: '  unknown@example.com ' });
      expect(r1.status).toBe(200);
      expect(r2.status).toBe(200);
      const b1 = (await r1.json()) as { kdf: { m_cost_kib: number }; kdf_salt: string };
      const b2 = (await r2.json()) as { kdf: { m_cost_kib: number }; kdf_salt: string };
      expect(b1.kdf.m_cost_kib).toBe(65_536);
      expect(b1.kdf_salt).toBe(b2.kdf_salt);
      expect(b1.kdf_salt.length).toBe(43);

      const reg = makeRegisterPayload({ email: 'registered@example.com' });
      const regRes = await h.jsonRequest('/api/v1/auth/register', reg);
      expect(regRes.status).toBe(201);

      const r3 = await h.jsonRequest('/api/v1/auth/prelogin', { email: 'REGISTERED@example.com' });
      expect(r3.status).toBe(200);
      const b3 = (await r3.json()) as { kdf_salt: string };
      expect(b3.kdf_salt).toBe(reg.kdf_salt);
    } finally {
      h.cleanup();
    }
  });

  test('register 支持开放注册、关闭注册与受邀注册码（常量时间校验）', async () => {
    // 1. 关闭注册
    const hDisabled = createTestHarness({ ZV_ALLOW_REGISTRATION: 'false' });
    try {
      const res = await hDisabled.jsonRequest('/api/v1/auth/register', makeRegisterPayload());
      expect(res.status).toBe(403);
      expect(await res.json()).toMatchObject({ error: { code: 'REGISTRATION_DISABLED' } });
    } finally {
      hDisabled.cleanup();
    }

    // 2. 开启受邀注册码
    const inviteCode = 'invite-code-secret-for-zerovault-32bytes';
    const hInvite = createTestHarness({ ZV_REGISTRATION_CODE: inviteCode });
    try {
      // 缺失邀请码 -> 403
      const missingRes = await hInvite.jsonRequest('/api/v1/auth/register', makeRegisterPayload());
      expect(missingRes.status).toBe(403);
      expect(await missingRes.json()).toMatchObject({
        error: { code: 'INVALID_REGISTRATION_CODE' },
      });

      // 错误邀请码 -> 403
      const wrongRes = await hInvite.jsonRequest(
        '/api/v1/auth/register',
        makeRegisterPayload({ registration_code: 'wrong-code' }),
      );
      expect(wrongRes.status).toBe(403);
      expect(await wrongRes.json()).toMatchObject({
        error: { code: 'INVALID_REGISTRATION_CODE' },
      });

      // 正确邀请码 -> 201
      const okPayload = makeRegisterPayload({ registration_code: inviteCode });
      const okRes = await hInvite.jsonRequest('/api/v1/auth/register', okPayload);
      expect(okRes.status).toBe(201);

      // 重复邮箱 -> 409 EMAIL_OR_USER_EXISTS
      const dupRes = await hInvite.jsonRequest(
        '/api/v1/auth/register',
        makeRegisterPayload({ email: okPayload.email, registration_code: inviteCode }),
      );
      expect(dupRes.status).toBe(409);
      expect(await dupRes.json()).toMatchObject({ error: { code: 'EMAIL_OR_USER_EXISTS' } });
    } finally {
      hInvite.cleanup();
    }
  });

  test('login 消除 400 vs 401 账号枚举 Oracle 并正确校验凭证', async () => {
    const h = createTestHarness();
    try {
      const reg = makeRegisterPayload({ email: 'alice@example.com' });
      expect((await h.jsonRequest('/api/v1/auth/register', reg)).status).toBe(201);

      // 已存在与不存在账号提交畸形 verifier 均在查库前统一返回 400 INVALID_VERIFIER
      const badExisting = await h.jsonRequest('/api/v1/auth/login', {
        email: 'alice@example.com',
        auth_verifier: 'too-short',
      });
      const badGhost = await h.jsonRequest('/api/v1/auth/login', {
        email: 'ghost@example.com',
        auth_verifier: 'too-short',
      });
      expect(badExisting.status).toBe(400);
      expect(badGhost.status).toBe(400);
      expect(await badExisting.json()).toMatchObject({ error: { code: 'INVALID_VERIFIER' } });
      expect(await badGhost.json()).toMatchObject({ error: { code: 'INVALID_VERIFIER' } });

      // 错密与未知邮箱均返回 401 INVALID_CREDENTIALS
      const wrongPass = await h.jsonRequest('/api/v1/auth/login', {
        email: 'alice@example.com',
        auth_verifier: makeVerifierB64(0x99),
      });
      const ghostPass = await h.jsonRequest('/api/v1/auth/login', {
        email: 'ghost@example.com',
        auth_verifier: makeVerifierB64(0x99),
      });
      expect(wrongPass.status).toBe(401);
      expect(ghostPass.status).toBe(401);
      expect(await wrongPass.json()).toMatchObject({ error: { code: 'INVALID_CREDENTIALS' } });
      expect(await ghostPass.json()).toMatchObject({ error: { code: 'INVALID_CREDENTIALS' } });

      // 正确登录
      const okRes = await h.jsonRequest('/api/v1/auth/login', {
        email: 'ALICE@example.com',
        auth_verifier: reg.auth_verifier,
        device_name: 'MacBook Pro',
        platform: 'desktop',
      });
      expect(okRes.status).toBe(200);
      const loginBody = (await okRes.json()) as {
        user_id: string;
        access_token: string;
        master_wrapped_vault_key: unknown;
      };
      expect(loginBody.user_id).toBe(reg.user_id);
      expect(loginBody.master_wrapped_vault_key).toEqual(reg.master_wrapped_vault_key);
    } finally {
      h.cleanup();
    }
  });

  test('refresh 轮换与重放检测：吊销整台设备并触发 VaultHub DO Close 4003', async () => {
    const h = createTestHarness();
    try {
      const reg = makeRegisterPayload();
      const regRes = await h.jsonRequest('/api/v1/auth/register', reg);
      const session1 = (await regRes.json()) as {
        user_id: string;
        device_id: string;
        access_token: string;
        refresh_token: string;
      };

      // 第一次合法轮换
      const ref1Res = await h.jsonRequest('/api/v1/auth/refresh', {
        refresh_token: session1.refresh_token,
      });
      expect(ref1Res.status).toBe(200);
      const session2 = (await ref1Res.json()) as {
        access_token: string;
        refresh_token: string;
      };
      expect(session2.refresh_token).not.toBe(session1.refresh_token);

      // 重放旧 refresh_token -> 401 REFRESH_TOKEN_REUSED + 吊销设备 + DO Close 4003
      const replayRes = await h.jsonRequest('/api/v1/auth/refresh', {
        refresh_token: session1.refresh_token,
      });
      expect(replayRes.status).toBe(401);
      expect(await replayRes.json()).toMatchObject({ error: { code: 'REFRESH_TOKEN_REUSED' } });

      // 验证 DO 收到 Close 4003 指令
      expect(h.hubs.disconnects).toContainEqual({
        userId: session1.user_id,
        scope: 'device',
        deviceId: session1.device_id,
        code: 4003,
        reason: 'session_revoked',
      });

      // 新签发的 access_token 与 refresh_token 均应立即失效
      const devRes = await h.request('/api/v1/devices', {
        headers: { Authorization: `Bearer ${session2.access_token}` },
      });
      expect(devRes.status).toBe(401);
      expect(await devRes.json()).toMatchObject({ error: { code: 'SESSION_REVOKED' } });

      const ref2Res = await h.jsonRequest('/api/v1/auth/refresh', {
        refresh_token: session2.refresh_token,
      });
      expect(ref2Res.status).toBe(401);
      expect(await ref2Res.json()).toMatchObject({ error: { code: 'INVALID_REFRESH_TOKEN' } });
    } finally {
      h.cleanup();
    }
  });

  test('sync 增量分页 has_more、并发串行 revision、乐观并发冲突保护与跨用户 IDOR 隔离', async () => {
    const h = createTestHarness();
    try {
      // 注册 Alice 与 Bob 两个独立用户
      const aliceReg = makeRegisterPayload({ email: 'alice-sync@example.com' });
      const bobReg = makeRegisterPayload({ email: 'bob-sync@example.com' });
      const aliceSession = (await (await h.jsonRequest('/api/v1/auth/register', aliceReg)).json()) as {
        user_id: string;
        device_id: string;
        access_token: string;
      };
      const bobSession = (await (await h.jsonRequest('/api/v1/auth/register', bobReg)).json()) as {
        user_id: string;
        access_token: string;
      };

      const item1 = crypto.randomUUID();
      const item2 = crypto.randomUUID();
      const item3 = crypto.randomUUID();
      const folder1 = crypto.randomUUID();

      // 并发推两批变更，验证 VaultHub DO 串行化后 revision 严格单调无乱序
      const [pushA, pushB] = await Promise.all([
        h.jsonRequest(
          '/api/v1/vault/sync',
          {
            changes: [
              { id: item1, record_scope: 'item', expected_revision: 0, deleted: false, envelope: makeRecordEnvelope() },
              { id: item2, record_scope: 'item', expected_revision: 0, deleted: false, envelope: makeRecordEnvelope() },
            ],
          },
          { token: aliceSession.access_token },
        ),
        h.jsonRequest(
          '/api/v1/vault/sync',
          {
            changes: [
              { id: item3, record_scope: 'item', expected_revision: 0, deleted: false, envelope: makeRecordEnvelope() },
              { id: folder1, record_scope: 'folder', expected_revision: 0, deleted: false, envelope: makeRecordEnvelope() },
            ],
          },
          { token: aliceSession.access_token },
        ),
      ]);
      expect(pushA.status).toBe(200);
      expect(pushB.status).toBe(200);

      // 验证 DO 广播事件已触发
      expect(h.hubs.broadcasts.filter((b) => b.userId === aliceSession.user_id).length).toBe(2);

      // 分页拉取 limit=2（共 4 条记录 -> 2 页）
      const page1Res = await h.request('/api/v1/vault/sync?since_revision=0&limit=2', {
        headers: { Authorization: `Bearer ${aliceSession.access_token}` },
      });
      expect(page1Res.status).toBe(200);
      const page1 = (await page1Res.json()) as {
        latest_revision: number;
        has_more: boolean;
        records: Array<{ id: string; revision: number }>;
      };
      expect(page1.latest_revision).toBe(4);
      expect(page1.has_more).toBe(true);
      expect(page1.records).toHaveLength(2);
      expect(page1.records.map((r) => r.revision)).toEqual([1, 2]);

      const cursor = page1.records[1]!.revision;
      const page2Res = await h.request(`/api/v1/vault/sync?since_revision=${cursor}&limit=2`, {
        headers: { Authorization: `Bearer ${aliceSession.access_token}` },
      });
      const page2 = (await page2Res.json()) as {
        latest_revision: number;
        has_more: boolean;
        records: Array<{ id: string; revision: number }>;
      };
      expect(page2.latest_revision).toBe(4);
      expect(page2.has_more).toBe(false);
      expect(page2.records.map((r) => r.revision)).toEqual([3, 4]);

      // 乐观并发冲突：对 item1 用过期的 expected_revision=0 提交更新 -> 返回 conflicts 含 server_record 且不覆写
      const conflictRes = await h.jsonRequest(
        '/api/v1/vault/sync',
        {
          changes: [
            {
              id: item1,
              record_scope: 'item',
              expected_revision: 0,
              deleted: false,
              envelope: makeRecordEnvelope(96),
            },
          ],
        },
        { token: aliceSession.access_token },
      );
      expect(conflictRes.status).toBe(200);
      const conflictBody = (await conflictRes.json()) as {
        new_revision: number;
        accepted: unknown[];
        conflicts: Array<{ id: string; expected_revision: number; server_record: { revision: number } }>;
      };
      expect(conflictBody.new_revision).toBe(4); // 无 accepted，revision 不递增
      expect(conflictBody.accepted).toHaveLength(0);
      expect(conflictBody.conflicts).toHaveLength(1);
      expect(conflictBody.conflicts[0]!.server_record.revision).toBeGreaterThanOrEqual(1);

      // 禁止修改既有记录的 record_scope -> 400 SCOPE_MISMATCH
      const scopeMismatchRes = await h.jsonRequest(
        '/api/v1/vault/sync',
        {
          changes: [
            {
              id: item1,
              record_scope: 'folder',
              expected_revision: conflictBody.conflicts[0]!.server_record.revision,
              deleted: false,
              envelope: makeRecordEnvelope(),
            },
          ],
        },
        { token: aliceSession.access_token },
      );
      expect(scopeMismatchRes.status).toBe(400);
      expect(await scopeMismatchRes.json()).toMatchObject({ error: { code: 'SCOPE_MISMATCH' } });

      // 单条密文超 256 KiB -> 400 ENVELOPE_TOO_LARGE
      const tooLargeRes = await h.jsonRequest(
        '/api/v1/vault/sync',
        {
          changes: [
            {
              id: crypto.randomUUID(),
              record_scope: 'item',
              expected_revision: 0,
              deleted: false,
              envelope: makeRecordEnvelope(MAX_RECORD_CT_LEN + 1),
            },
          ],
        },
        { token: aliceSession.access_token },
      );
      expect(tooLargeRes.status).toBe(400);
      expect(await tooLargeRes.json()).toMatchObject({ error: { code: 'ENVELOPE_TOO_LARGE' } });

      // 跨用户 IDOR 隔离：Bob 拉取为空，且 Bob 使用与 Alice 相同的 item1 UUID 写入不会覆盖 Alice 数据
      const bobPull = (await (
        await h.request('/api/v1/vault/sync?since_revision=0', {
          headers: { Authorization: `Bearer ${bobSession.access_token}` },
        })
      ).json()) as { latest_revision: number; records: unknown[] };
      expect(bobPull.latest_revision).toBe(0);
      expect(bobPull.records).toHaveLength(0);

      const bobPushSameId = await h.jsonRequest(
        '/api/v1/vault/sync',
        {
          changes: [
            {
              id: item1,
              record_scope: 'item',
              expected_revision: 0,
              deleted: false,
              envelope: makeRecordEnvelope(128),
            },
          ],
        },
        { token: bobSession.access_token },
      );
      expect(bobPushSameId.status).toBe(200);
      expect((await bobPushSameId.json()).accepted).toHaveLength(1);
    } finally {
      h.cleanup();
    }
  });

  test('rotate-password、rotate-recovery、recover 完整生命周期与设备踢出（均触发 DO Close 4003）', async () => {
    const h = createTestHarness();
    try {
      const reg = makeRegisterPayload({ email: 'lifecycle@example.com' });
      const dev1 = (await (await h.jsonRequest('/api/v1/auth/register', reg)).json()) as {
        user_id: string;
        device_id: string;
        access_token: string;
      };
      const dev2 = (await (
        await h.jsonRequest('/api/v1/auth/login', {
          email: reg.email,
          auth_verifier: reg.auth_verifier,
          device_name: 'Phone',
          platform: 'ios',
        })
      ).json()) as { device_id: string; access_token: string };

      // 1. 设备列表脱敏检查 + 踢出 dev2
      const listRes = await h.request('/api/v1/devices', {
        headers: { Authorization: `Bearer ${dev1.access_token}` },
      });
      expect(listRes.status).toBe(200);
      const listBody = (await listRes.json()) as { devices: Array<Record<string, unknown>> };
      expect(listBody.devices).toHaveLength(2);
      expect(listBody.devices[0]!.refresh_token_hash).toBeUndefined();

      const kickRes = await h.request(`/api/v1/devices/${dev2.device_id}`, {
        method: 'DELETE',
        headers: { Authorization: `Bearer ${dev1.access_token}` },
      });
      expect(kickRes.status).toBe(200);
      expect(h.hubs.disconnects.some((d) => d.deviceId === dev2.device_id && d.code === 4003)).toBe(true);

      // 非法路径参数 -> 400 INVALID_PATH
      const badKick = await h.request('/api/v1/devices/not-a-uuid', {
        method: 'DELETE',
        headers: { Authorization: `Bearer ${dev1.access_token}` },
      });
      expect(badKick.status).toBe(400);
      expect(await badKick.json()).toMatchObject({ error: { code: 'INVALID_PATH' } });

      // 2. 登录第三台设备 dev3 后执行 rotate-password -> 保留 dev1、撤销 dev3 并触发 DO disconnectOtherDevices(4003)
      const dev3 = (await (
        await h.jsonRequest('/api/v1/auth/login', {
          email: reg.email,
          auth_verifier: reg.auth_verifier,
        })
      ).json()) as { device_id: string; access_token: string };

      const newAuthVerifier = makeVerifierB64(0x33);
      const rotRes = await h.jsonRequest(
        '/api/v1/auth/rotate-password',
        {
          old_auth_verifier: reg.auth_verifier,
          new_kdf: reg.kdf,
          new_kdf_salt: makeSaltB64(32),
          new_auth_verifier: newAuthVerifier,
          new_master_wrapped_vault_key: makeWrappedKeyEnvelope(),
        },
        { token: dev1.access_token },
      );
      expect(rotRes.status).toBe(200);
      expect(await rotRes.json()).toEqual({ rotated: true });
      expect(
        h.hubs.disconnects.some((d) => d.scope === 'others' && d.deviceId === dev1.device_id && d.code === 4003),
      ).toBe(true);

      // dev3 已被撤销，dev1 依然可用
      expect(
        (await h.request('/api/v1/devices', { headers: { Authorization: `Bearer ${dev3.access_token}` } })).status,
      ).toBe(401);
      expect(
        (await h.request('/api/v1/devices', { headers: { Authorization: `Bearer ${dev1.access_token}` } })).status,
      ).toBe(200);

      // 3. rotate-recovery 轮换恢复码
      const recVerifier2 = makeVerifierB64(0x44);
      const recWrap2 = makeWrappedKeyEnvelope();
      const rotRecRes = await h.jsonRequest(
        '/api/v1/auth/rotate-recovery',
        {
          auth_verifier: newAuthVerifier,
          new_recovery_auth_verifier: recVerifier2,
          new_recovery_wrapped_vault_key: recWrap2,
        },
        { token: dev1.access_token },
      );
      expect(rotRecRes.status).toBe(200);
      expect(await rotRecRes.json()).toEqual({ recovery_rotated: true });

      // 旧恢复码失效，新恢复码通过 recover/challenge
      const oldRecCh = await h.jsonRequest('/api/v1/auth/recover/challenge', {
        email: reg.email,
        recovery_auth_verifier: reg.recovery_auth_verifier,
      });
      expect(oldRecCh.status).toBe(401);

      const newRecCh = await h.jsonRequest('/api/v1/auth/recover/challenge', {
        email: reg.email,
        recovery_auth_verifier: recVerifier2,
      });
      expect(newRecCh.status).toBe(200);
      expect((await newRecCh.json()).recovery_wrapped_vault_key).toEqual(recWrap2);

      // 4. recover/complete 重置主密码并撤销全部设备 + DO disconnectAll(4003)
      const finalAuthVerifier = makeVerifierB64(0x55);
      const recComplete = await h.jsonRequest('/api/v1/auth/recover/complete', {
        email: reg.email,
        recovery_auth_verifier: recVerifier2,
        new_kdf: reg.kdf,
        new_kdf_salt: makeSaltB64(32),
        new_auth_verifier: finalAuthVerifier,
        new_master_wrapped_vault_key: makeWrappedKeyEnvelope(),
      });
      expect(recComplete.status).toBe(200);
      expect(await recComplete.json()).toEqual({ recovered: true });
      expect(
        h.hubs.disconnects.some((d) => d.scope === 'all' && d.userId === dev1.user_id && d.code === 4003),
      ).toBe(true);

      // dev1 也被撤销
      expect(
        (await h.request('/api/v1/devices', { headers: { Authorization: `Bearer ${dev1.access_token}` } })).status,
      ).toBe(401);

      // 用最终主密码可重新登录并登出
      const reloginRes = await h.jsonRequest('/api/v1/auth/login', {
        email: reg.email,
        auth_verifier: finalAuthVerifier,
      });
      expect(reloginRes.status).toBe(200);
      const relogin = (await reloginRes.json()) as { access_token: string; device_id: string };

      const logoutRes = await h.request('/api/v1/auth/logout', {
        method: 'POST',
        headers: { Authorization: `Bearer ${relogin.access_token}` },
      });
      expect(logoutRes.status).toBe(200);
      expect(await logoutRes.json()).toEqual({ revoked: true });
      expect(h.hubs.disconnects.some((d) => d.deviceId === relogin.device_id && d.code === 4003)).toBe(true);
    } finally {
      h.cleanup();
    }
  });

  test('统一 JSON 错误（404 / 405 / 非法 JSON / 413 / 429 / 缺强密钥 500）与严格 CORS 白名单', async () => {
    const h = createTestHarness({
      ZV_CORS_ORIGINS: 'https://app.zerovault.test',
      ZV_RATE_LIMIT_PER_MIN: '2',
    });
    try {
      // 404 NOT_FOUND
      const r404 = await h.request('/api/v1/non-existent');
      expect(r404.status).toBe(404);
      expect(r404.headers.get('Content-Type')).toContain('application/json');
      expect(await r404.json()).toMatchObject({ error: { code: 'NOT_FOUND' } });

      // 405 METHOD_NOT_ALLOWED
      const r405 = await h.request('/api/v1/auth/login', { method: 'GET' });
      expect(r405.status).toBe(405);
      expect(await r405.json()).toMatchObject({ error: { code: 'METHOD_NOT_ALLOWED' } });

      // 非法 JSON -> 400 INVALID_JSON
      const badJson = await h.request('/api/v1/auth/prelogin', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: '{not valid json',
      });
      expect(badJson.status).toBe(400);
      expect(await badJson.json()).toMatchObject({ error: { code: 'INVALID_JSON' } });

      // 缺失 Content-Type -> 400 INVALID_CONTENT_TYPE
      const noCt = await h.request('/api/v1/auth/prelogin', {
        method: 'POST',
        body: JSON.stringify({ email: 'a@b.com' }),
      });
      expect(noCt.status).toBe(400);
      expect(await noCt.json()).toMatchObject({ error: { code: 'INVALID_CONTENT_TYPE' } });

      // 超过 4 MiB -> 413 PAYLOAD_TOO_LARGE
      const hugeBody = 'x'.repeat(MAX_BODY_BYTES + 64);
      const r413 = await h.request('/api/v1/auth/prelogin', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: hugeBody,
      });
      expect(r413.status).toBe(413);
      expect(await r413.json()).toMatchObject({ error: { code: 'PAYLOAD_TOO_LARGE' } });

      // CORS 白名单放行与拒绝
      const corsOk = await h.request('/health', {
        headers: { Origin: 'https://app.zerovault.test' },
      });
      expect(corsOk.headers.get('Access-Control-Allow-Origin')).toBe('https://app.zerovault.test');
      expect(corsOk.headers.get('Access-Control-Allow-Credentials')).toBeNull();

      const corsDenied = await h.request('/health', {
        headers: { Origin: 'https://evil.attacker.com' },
      });
      expect(corsDenied.headers.get('Access-Control-Allow-Origin')).toBeNull();

      // 速率限制 429 + Retry-After
      const rlHeaders = { 'CF-Connecting-IP': '198.51.100.10' };
      expect((await h.jsonRequest('/api/v1/auth/prelogin', { email: 'a@example.com' }, { headers: rlHeaders })).status).toBe(200);
      expect((await h.jsonRequest('/api/v1/auth/prelogin', { email: 'b@example.com' }, { headers: rlHeaders })).status).toBe(200);
      const r429 = await h.jsonRequest('/api/v1/auth/prelogin', { email: 'c@example.com' }, { headers: rlHeaders });
      expect(r429.status).toBe(429);
      expect(Number(r429.headers.get('Retry-After'))).toBeGreaterThanOrEqual(1);
      expect(await r429.json()).toMatchObject({ error: { code: 'RATE_LIMITED' } });
    } finally {
      h.cleanup();
    }

    // 密钥不足 32 字节时拒绝启动请求并返回脱敏 500 INTERNAL_ERROR
    const hWeakSecret = createTestHarness({ ZV_JWT_SECRET: 'too-short' });
    try {
      const r500 = await hWeakSecret.jsonRequest('/api/v1/auth/prelogin', { email: 'a@example.com' });
      expect(r500.status).toBe(500);
      const body = (await r500.json()) as { error: { code: string; message: string } };
      expect(body.error.code).toBe('INTERNAL_ERROR');
      expect(body.error.message).not.toContain('too-short');
    } finally {
      hWeakSecret.cleanup();
    }
  });
});
