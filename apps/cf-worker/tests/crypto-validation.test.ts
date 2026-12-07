import { describe, expect, test } from 'bun:test';
import {
  constantTimeSecretEqual,
  decodeBase64Url,
  encodeBase64Url,
  randomBytes,
} from '../src/crypto/encoding.js';
import { issueAccessJwt, verifyAccessJwt } from '../src/crypto/jwt.js';
import { computePseudoSalt } from '../src/crypto/prelogin.js';
import {
  MAX_RECORD_CT_LEN,
  canonicalizeEmail,
  decodeVerifierBytes,
  defaultProductionKdf,
  validateKdfParams,
  validateKdfSalt,
  validateRecordEnvelope,
  validateWrappedKeyEnvelope,
} from '../src/crypto/validation.js';
import {
  hashServerVerifier,
  verifyDummyVerifier,
  verifyServerVerifier,
} from '../src/crypto/verifier.js';
import { ApiError } from '../src/errors.js';
import { extractClientIp, normalizeRateLimitIp } from '../src/middleware/ratelimit.js';
import { makeRecordEnvelope, makeVerifierB64, makeWrappedKeyEnvelope } from './helpers/test-app.js';

describe('密码学原语与输入强校验', () => {
  test('邮箱规范化严格对齐 CRYPTO_SPEC §1', () => {
    expect(canonicalizeEmail('  Alice.Dev+1@Example.COM  ')).toBe('alice.dev+1@example.com');
    expect(canonicalizeEmail('\u0085Üser@Example.COM\u0085')).toBe('üser@example.com');

    const badEmails = [
      '',
      '   ',
      'no-at-symbol.com',
      'a@b@c.com',
      '@example.com',
      'alice@',
      'alice@localhost',
      'alice@.example.com',
      'alice@example.com.',
      'alice@ex..ample.com',
      'al ice@example.com',
      'alice\n@example.com',
      `${'a'.repeat(65)}@example.com`,
      `${'a'.repeat(50)}@${'b'.repeat(210)}.com`,
      `${'é'.repeat(33)}@example.com`,
      `a@${'é'.repeat(125)}.com`,
      'al\u0085ice@example.com',
    ];

    for (const raw of badEmails) {
      expect(() => canonicalizeEmail(raw)).toThrow(ApiError);
      try {
        canonicalizeEmail(raw);
      } catch (e) {
        expect((e as ApiError).code).toBe('INVALID_EMAIL');
        expect((e as ApiError).status).toBe(400);
      }
    }
  });

  test('KdfPolicy::Production 参数上下限与乘积上限校验', () => {
    const valid = defaultProductionKdf();
    expect(validateKdfParams(valid)).toEqual(valid);
    expect(
      validateKdfParams({
        algorithm: 'argon2id',
        version: 19,
        m_cost_kib: 262_144,
        t_cost: 4,
        p_cost: 4,
      }),
    ).toBeDefined();

    const invalidCases = [
      { ...valid, algorithm: 'argon2i' },
      { ...valid, version: 16 },
      { ...valid, m_cost_kib: 65_535 }, // 低于 64 MiB
      { ...valid, m_cost_kib: 262_145 }, // 超 256 MiB
      { ...valid, t_cost: 2 },
      { ...valid, t_cost: 11 },
      { ...valid, p_cost: 0 },
      { ...valid, p_cost: 5 },
      { ...valid, m_cost_kib: 262_144, t_cost: 5 }, // m*t = 1,310,720 > 1,048,576
    ];

    for (const bad of invalidCases) {
      expect(() => validateKdfParams(bad)).toThrow(ApiError);
      try {
        validateKdfParams(bad);
      } catch (e) {
        expect((e as ApiError).code).toBe('INVALID_KDF_PARAMS');
      }
    }
  });

  test('kdf_salt 与 verifier Base64url 严格校验', () => {
    expect(validateKdfSalt(encodeBase64Url(randomBytes(16)))).toBeTruthy();
    expect(validateKdfSalt(encodeBase64Url(randomBytes(64)))).toBeTruthy();

    expect(() => validateKdfSalt(encodeBase64Url(randomBytes(15)))).toThrow(ApiError);
    expect(() => validateKdfSalt(encodeBase64Url(randomBytes(65)))).toThrow(ApiError);
    expect(() => validateKdfSalt('invalid+padding===')).toThrow(ApiError);

    expect(decodeVerifierBytes(makeVerifierB64()).byteLength).toBe(32);
    expect(() => decodeVerifierBytes(encodeBase64Url(randomBytes(31)))).toThrow(ApiError);
    expect(() => decodeVerifierBytes(encodeBase64Url(randomBytes(33)))).toThrow(ApiError);
    expect(decodeBase64Url('abc=')).toBeNull();
  });

  test('信封格式与大小边界校验（WrappedKey=48B, Record<=256KiB）', () => {
    expect(validateWrappedKeyEnvelope(makeWrappedKeyEnvelope()).v).toBe(1);

    const wrongWrapped = { ...makeWrappedKeyEnvelope(), ct: encodeBase64Url(randomBytes(47)) };
    expect(() => validateWrappedKeyEnvelope(wrongWrapped)).toThrow(ApiError);

    const wrongNonce = { ...makeRecordEnvelope(32), nonce: encodeBase64Url(randomBytes(12)) };
    expect(() => validateRecordEnvelope(wrongNonce)).toThrow(ApiError);

    const maxOk = makeRecordEnvelope(MAX_RECORD_CT_LEN);
    expect(validateRecordEnvelope(maxOk).alg).toBe('xchacha20poly1305');

    const tooBig = makeRecordEnvelope(MAX_RECORD_CT_LEN + 1);
    try {
      validateRecordEnvelope(tooBig);
      throw new Error('should have thrown');
    } catch (e) {
      expect((e as ApiError).code).toBe('ENVELOPE_TOO_LARGE');
      expect((e as ApiError).status).toBe(400);
    }
  });

  test('生产级 100,000 次迭代 WebCrypto PBKDF2-SHA256 哈希、校验与恒时假校验', async () => {
    const verifierA = makeVerifierB64(0x11);
    const verifierB = makeVerifierB64(0x22);

    const stored = await hashServerVerifier(verifierA, 100_000);
    expect(stored.startsWith('pbkdf2-sha256$100000$')).toBe(true);
    expect(stored.split('$')).toHaveLength(4);

    // 同一 verifier 两次哈希因随机 32B 盐完全不同
    const stored2 = await hashServerVerifier(verifierA, 100_000);
    expect(stored2).not.toBe(stored);

    expect(await verifyServerVerifier(verifierA, stored)).toBe(true);
    expect(await verifyServerVerifier(verifierB, stored)).toBe(false);

    // 恒时假校验应正常完成不抛异常
    await verifyDummyVerifier(verifierB, 100_000);
  });

  test('HS256 Access JWT 签发、验签、过期与 alg:none 拒绝', async () => {
    const secret = new TextEncoder().encode('super-secret-jwt-key-at-least-32-bytes-long');
    const userId = crypto.randomUUID();
    const deviceId = crypto.randomUUID();

    const now = 1_765_000_000;
    const issued = await issueAccessJwt(secret, userId, deviceId, 900, now);
    const verified = await verifyAccessJwt(secret, issued.token, now + 100);
    expect(verified).toEqual({ userId, deviceId, exp: now + 900 });

    // 超过 leeway (15s) 拒绝
    await expect(verifyAccessJwt(secret, issued.token, now + 916)).rejects.toMatchObject({
      status: 401,
      code: 'INVALID_TOKEN',
    });

    // 伪造 alg: none 拒绝
    const headerNone = encodeBase64Url(new TextEncoder().encode(JSON.stringify({ alg: 'none', typ: 'JWT' })));
    const payload = issued.token.split('.')[1]!;
    const forgedSig = encodeBase64Url(new Uint8Array(32));
    await expect(verifyAccessJwt(secret, `${headerNone}.${payload}.${forgedSig}`, now)).rejects.toMatchObject({
      status: 401,
      code: 'INVALID_TOKEN',
    });
  });

  test('prelogin 确定性伪 Salt 与长度无关常量时间秘密比对', async () => {
    const pepper = new TextEncoder().encode('prelogin-pepper-at-least-32-bytes-long-abc');
    const s1 = await computePseudoSalt(pepper, 'ghost@example.com');
    const s2 = await computePseudoSalt(pepper, 'ghost@example.com');
    const s3 = await computePseudoSalt(pepper, 'other@example.com');

    expect(s1).toBe(s2);
    expect(s1).not.toBe(s3);
    expect(s1.length).toBe(43); // 32B Base64url 无填充

    const enc = new TextEncoder();
    expect(await constantTimeSecretEqual(enc.encode('invite-secret-123'), enc.encode('invite-secret-123'))).toBe(true);
    expect(await constantTimeSecretEqual(enc.encode('invite-secret-123'), enc.encode('invite-secret-124'))).toBe(false);
    expect(await constantTimeSecretEqual(enc.encode('short'), enc.encode('much-longer-secret'))).toBe(false);
  });

  test('客户端 IP 提取仅信任 CF-Connecting-IP 且归并 IPv6 /64', () => {
    const forgedReq = new Request('https://zerovault.test/api/v1/auth/login', {
      headers: { 'X-Forwarded-For': '1.2.3.4' },
    });
    expect(extractClientIp(forgedReq)).toBe('127.0.0.1');

    const cfV4Req = new Request('https://zerovault.test/api/v1/auth/login', {
      headers: {
        'CF-Connecting-IP': '203.0.113.42',
        'X-Forwarded-For': '1.1.1.1',
      },
    });
    expect(extractClientIp(cfV4Req)).toBe('203.0.113.42');

    expect(normalizeRateLimitIp('2001:0db8:85a3:0000:1111:2222:3333:4444')).toBe(
      '2001:db8:85a3:0::/64',
    );
    expect(normalizeRateLimitIp('2001:db8:85a3::ffff:9999')).toBe('2001:db8:85a3:0::/64');
  });
});
