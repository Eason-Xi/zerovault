import { describe, expect, test } from 'bun:test';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import {
  bytesToBase32,
  bytesToBase64Url,
  bytesToHex,
  hexToBytes,
  WasmCryptoProvider,
  ZvCryptoError,
  type KdfParams,
  type TotpAlgorithm,
  type VaultItem,
} from '../src/index.js';

interface VectorsFile {
  kdf: {
    password: string;
    salt_hex: string;
    params: KdfParams;
    expected_master_key_hex: string;
  };
  hkdf: {
    expected_server_auth_key_hex: string;
    expected_master_wrap_key_hex: string;
    expected_recovery_auth_key_hex: string;
    expected_recovery_wrap_key_hex: string;
  };
  recovery: {
    recovery_key_hex: string;
    expected_formatted: string;
  };
  vault_key_wrap: {
    user_id: string;
    master_wrap_key_hex: string;
    vault_key_hex: string;
    expected_envelope: { v: number; alg: string; nonce: string; ct: string };
  };
  vault_record: {
    user_id: string;
    record_id: string;
    scope: 'item' | 'folder';
    vault_key_hex: string;
    plaintext: string;
    expected_envelope: { v: number; alg: string; nonce: string; ct: string };
  };
  totp_rfc6238: Array<{
    algorithm: TotpAlgorithm;
    digits: number;
    period: number;
    secret_ascii: string;
    unix_secs: number;
    expected: string;
  }>;
}

const vectorsPath = fileURLToPath(
  new URL('../../../crates/zv-core/tests/vectors/v1.json', import.meta.url),
);
const vectors = JSON.parse(readFileSync(vectorsPath, 'utf8')) as VectorsFile;

describe('zv-wasm 黄金向量校验 (tests/vectors/v1.json)', () => {
  test('Argon2id KDF 与 HKDF 主密钥域分离严格匹配', async () => {
    const crypto = await WasmCryptoProvider.create();
    const kdfSaltB64 = bytesToBase64Url(hexToBytes(vectors.kdf.salt_hex));

    const mat = await crypto.deriveLoginKeys({
      masterPassword: vectors.kdf.password,
      kdfSalt: kdfSaltB64,
      kdf: vectors.kdf.params,
    });

    expect(mat.auth_verifier).toBe(
      bytesToBase64Url(hexToBytes(vectors.hkdf.expected_server_auth_key_hex)),
    );
    expect(mat.master_wrap_key_b64).toBe(
      bytesToBase64Url(hexToBytes(vectors.hkdf.expected_master_wrap_key_hex)),
    );
  });

  test('Crockford 恢复码校验和与 HKDF 恢复密钥派生匹配（含容错与篡改拒绝）', async () => {
    const crypto = await WasmCryptoProvider.create();
    const mat = await crypto.deriveRecoveryKeys({
      recoveryKey: vectors.recovery.expected_formatted,
    });

    expect(mat.recovery_auth_verifier).toBe(
      bytesToBase64Url(hexToBytes(vectors.hkdf.expected_recovery_auth_key_hex)),
    );
    expect(mat.recovery_wrap_key_b64).toBe(
      bytesToBase64Url(hexToBytes(vectors.hkdf.expected_recovery_wrap_key_hex)),
    );

    // 去掉前缀和小写/空格仍可容错解析
    const normalized = vectors.recovery.expected_formatted
      .replace(/^ZV1-/, '')
      .toLowerCase();
    const mat2 = await crypto.deriveRecoveryKeys({ recoveryKey: normalized });
    expect(mat2.recovery_auth_verifier).toBe(mat.recovery_auth_verifier);

    // 篡改任一字符必须校验失败
    const tampered =
      vectors.recovery.expected_formatted.slice(0, -1) +
      (vectors.recovery.expected_formatted.endsWith('8') ? '9' : '8');
    await expect(
      crypto.deriveRecoveryKeys({ recoveryKey: tampered }),
    ).rejects.toBeInstanceOf(ZvCryptoError);
  });

  test('VaultKey 解封与 AAD user_id 强绑定验证', async () => {
    const crypto = await WasmCryptoProvider.create();
    const wrapKeyB64 = bytesToBase64Url(
      hexToBytes(vectors.vault_key_wrap.master_wrap_key_hex),
    );

    const unwrapped = await crypto.unwrapVaultKey({
      userId: vectors.vault_key_wrap.user_id,
      wrapKeyB64,
      envelope: vectors.vault_key_wrap.expected_envelope,
      isRecovery: false,
    });
    expect(unwrapped.vault_key_b64).toBe(
      bytesToBase64Url(hexToBytes(vectors.vault_key_wrap.vault_key_hex)),
    );

    // 篡改 user_id 必须导致 AEAD AAD 校验失败
    await expect(
      crypto.unwrapVaultKey({
        userId: '22222222-2222-4333-8444-555555555555',
        wrapKeyB64,
        envelope: vectors.vault_key_wrap.expected_envelope,
        isRecovery: false,
      }),
    ).rejects.toBeInstanceOf(ZvCryptoError);
  });

  test('VaultRecord 解密、加密往返与 AAD 篡改拒绝', async () => {
    const crypto = await WasmCryptoProvider.create();
    const vaultKeyB64 = bytesToBase64Url(
      hexToBytes(vectors.vault_record.vault_key_hex),
    );

    const decrypted = await crypto.decryptRecord<VaultItem>({
      vault_key_b64: vaultKeyB64,
      user_id: vectors.vault_record.user_id,
      record_id: vectors.vault_record.record_id,
      record_scope: vectors.vault_record.scope,
      envelope: vectors.vault_record.expected_envelope,
    });
    expect(decrypted as unknown).toEqual(JSON.parse(vectors.vault_record.plaintext));

    // 错误 record_id 或错误 scope 必须被 AAD 拒绝
    await expect(
      crypto.decryptRecord({
        vault_key_b64: vaultKeyB64,
        user_id: vectors.vault_record.user_id,
        record_id: 'bbbbbbbb-bbbb-4ccc-8ddd-eeeeeeeeeeee',
        record_scope: vectors.vault_record.scope,
        envelope: vectors.vault_record.expected_envelope,
      }),
    ).rejects.toBeInstanceOf(ZvCryptoError);

    await expect(
      crypto.decryptRecord({
        vault_key_b64: vaultKeyB64,
        user_id: vectors.vault_record.user_id,
        record_id: vectors.vault_record.record_id,
        record_scope: 'folder',
        envelope: vectors.vault_record.expected_envelope,
      }),
    ).rejects.toBeInstanceOf(ZvCryptoError);
  });

  test('RFC 6238 Appendix B 全 12 组 TOTP 向量（SHA1/SHA256/SHA512）', async () => {
    const crypto = await WasmCryptoProvider.create();
    for (const vec of vectors.totp_rfc6238) {
      const secretB32 = bytesToBase32(new TextEncoder().encode(vec.secret_ascii));
      const uri = await crypto.totpBuildUri({
        secret_b32: secretB32,
        algorithm: vec.algorithm,
        digits: vec.digits,
        period: vec.period,
        issuer: 'ZeroVaultTest',
        account_name: 'vector@example.com',
      });
      const parsed = await crypto.totpParseUri(uri);
      expect(parsed.algorithm).toBe(vec.algorithm);
      expect(parsed.digits).toBe(vec.digits);

      const code = await crypto.totpGenerate({
        input: uri,
        unixSecs: vec.unix_secs,
      });
      expect(code.code).toBe(vec.expected);
    }
  });

  test('密码生成、助记词、本地审计、URI 匹配与 .zvbak / Bitwarden / CSV 导入导出', async () => {
    const crypto = await WasmCryptoProvider.create();
    const pw = await crypto.generatePassword({
      length: 24,
      uppercase: true,
      lowercase: true,
      digits: true,
      symbols: true,
      exclude_ambiguous: true,
      require_each_selected: true,
    });
    expect(pw.length).toBe(24);
    expect(/[01OIl]/.test(pw)).toBe(false);

    const pp = await crypto.generatePassphrase({ words: 5, separator: '-' });
    expect(pp.passphrase.split('-').length).toBe(5);
    expect(pp.entropy_bits).toBeGreaterThan(50);

    expect(
      await crypto.matchUri({
        storedUri: 'https://github.com/login',
        targetUrl: 'https://gist.github.com/user',
        matchMode: 'domain',
      }),
    ).toBe(true);

    const nowIso = '2026-12-06T00:00:00Z';
    const sampleItem: VaultItem = {
      id: '11111111-2222-4333-8444-555555555555',
      name: 'Sample',
      folder_id: null,
      tags: [],
      favorite: false,
      custom_fields: [],
      notes: null,
      data: {
        type: 'login',
        username: 'alice',
        password: 'password',
        uris: [{ uri: 'https://example.com', match_mode: 'domain' }],
        totp: null,
        password_history: [],
      },
      created_at: nowIso,
      updated_at: nowIso,
      deleted_at: null,
    };

    const audit = await crypto.auditVault({
      items: [sampleItem],
      currentYear: 2026,
      currentMonth: 12,
    });
    expect(audit.weak_passwords.length).toBe(1);
    expect(audit.score).toBeLessThan(100);

    const exportData = { exported_at: nowIso, folders: [], items: [sampleItem] };
    const zvbak = await crypto.exportZvbak({
      data: exportData,
      backupPassword: 'backup-secret-passphrase',
    });
    const reimported = await crypto.importZvbak({
      zvbakJson: zvbak,
      backupPassword: 'backup-secret-passphrase',
    });
    expect(reimported.items[0]?.name).toBe('Sample');

    const bwJson = await crypto.exportBitwardenJson(exportData);
    const bwParsed = await crypto.importBitwardenJson(bwJson);
    expect(bwParsed.items.length).toBe(1);

    const csvParsed = await crypto.importCsv(
      'name,url,username,password,note\nTestSite,https://test.com,bob,s3cr3t,hi\n',
    );
    expect(csvParsed.items.length).toBe(1);
    expect(csvParsed.items[0]?.name).toBe('TestSite');

    // 验证 hex 工具无误
    expect(bytesToHex(hexToBytes('deadbeef'))).toBe('deadbeef');
  });
});
