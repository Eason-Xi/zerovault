# ZeroVault 密码学规范（CRYPTO_SPEC v1）

本文档定义 ZeroVault 零知识端到端加密协议的密码学原语、密钥层次、AAD 绑定规则、密文信封格式、备份格式与威胁模型。所有实现均位于 `crates/zv-core/src/crypto/` 与 `crates/zv-core/src/transfer/zvbak.rs`。

---

## 1. 通用编码与规范化约定

- **二进制编码**：全系统所有二进制字段（`kdf_salt`、`auth_verifier`、`recovery_auth_verifier`、`nonce`、`ct`、`session_key`）统一采用 **Base64url 无填充（RFC 4648 §5，`URL_SAFE_NO_PAD`）**。
- **邮箱规范化与校验**：所有客户端与服务端模块在任何哈希、HMAC 或查库之前，均调用 `canonicalize_email` 执行 `email.trim().to_lowercase()`，并严格强制总长 `<= 254` 字符、禁止控制字符或内部空白、恰好包含一个 `@`、本地部分 `1..=64` 字符、域名包含 `.` 且不以 `.` 起止或包含 `..`。
- **UUID 生成时机**：注册时由客户端生成 `user_id = Uuid::new_v4()`，使得客户端在单次 `POST /api/v1/auth/register` 请求前即可将 `user_id` 绑定到 `VaultKey` 封装信封的 AAD 中。

---

## 2. 密钥派生与域分离层次

```text
MasterPassword + 32B Random Salt
       │
       ▼  Argon2id (v19, m=65536 KiB, t=3, p=1)
  MasterKey (256-bit, 严禁离开客户端内存)
       │
       ├── HKDF-SHA256(info = "zerovault-v1-auth") ──▶ ServerAuthKey (256-bit) ──▶ 提交服务端二次加盐哈希
       └── HKDF-SHA256(info = "zerovault-v1-wrap") ──▶ MasterWrapKey (256-bit) ──▶ 封装 VaultKey

256-bit OsRng 随机生成
       │
       ▼
  RecoveryKey (256-bit, 编码为 ZV1-XXXXX-...-XXXXX 离线展示)
       │
       ├── HKDF-SHA256(info = "zerovault-v1-recovery-auth") ──▶ RecoveryAuthKey (256-bit) ──▶ 提交服务端二次加盐哈希
       └── HKDF-SHA256(info = "zerovault-v1-recovery-wrap") ──▶ RecoveryWrapKey (256-bit) ──▶ 备份封装 VaultKey

256-bit OsRng 随机生成
       │
       ▼
  VaultKey (DEK, 256-bit) ──▶ 加密所有 VaultItem 与 Folder 明文载荷
```

### 2.1 Argon2id KDF 参数与策略

`KdfParams` JSON 结构：

```json
{
  "algorithm": "argon2id",
  "version": 19,
  "m_cost_kib": 65536,
  "t_cost": 3,
  "p_cost": 1
}
```

- **默认 Salt**：32 字节（`OsRng`），Base64url 编码后为 43 字符。
- **生产策略（`KdfPolicy::Production`）强校验范围**：
  - `algorithm == "argon2id"`，`version == 19`（`0x13`）
  - `65_536 <= m_cost_kib <= 262_144`（64 MiB ~ 256 MiB）
  - `3 <= t_cost <= 10`
  - `1 <= p_cost <= 4`
  - **总工作量积上限**：`m_cost_kib * t_cost <= 1_048_576`（防止被劫持或恶意 `.zvbak` / `prelogin` 触发 WASM 线性内存 OOM 或客户端卡死）
  - `salt` 解码长度必须在 `16..=64` 字节之间（推荐 32 字节）。
- **测试加速特性**：`insecure-test-kdf` feature 仅允许在测试与 `dev-dependencies` 中启用（提供 `KdfPolicy::TestFast`，默认编译关闭）。服务端生产默认强制校验 `KdfPolicy::Production`。

### 2.2 HKDF-SHA256 域分离

使用 `HKDF-SHA256(salt = None, ikm = Key, info = DOMAIN_TAG)` 派生 32 字节子密钥：

| 源密钥 | 域标签 (`info`) | 派生子密钥 | 用途 |
| :--- | :--- | :--- | :--- |
| `MasterKey` | `b"zerovault-v1-auth"` | `ServerAuthKey` | 编码为 Base64url 充当 `auth_verifier` 登录认证凭证 |
| `MasterKey` | `b"zerovault-v1-wrap"` | `MasterWrapKey` | 加密封装 `VaultKey` |
| `RecoveryKey` | `b"zerovault-v1-recovery-auth"` | `RecoveryAuthKey` | 编码为 Base64url 充当 `recovery_auth_verifier` 恢复认证凭证 |
| `RecoveryKey` | `b"zerovault-v1-recovery-wrap"` | `RecoveryWrapKey` | 备份加密封装 `VaultKey` |

### 2.3 双层密钥与零重加密改密/恢复

- 所有密码库条目（`VaultItem`）与文件夹（`Folder`）均使用随机 256-bit `VaultKey` 加密。
- `VaultKey` 分别由 `MasterWrapKey`（存为 `master_wrapped_vault_key`）和 `RecoveryWrapKey`（存为 `recovery_wrapped_vault_key`）各自封装为独立 `CipherEnvelope`。
- **修改主密码**：使用新主密码派生新 `MasterKey` -> `(new_auth_verifier, new_master_wrap_key)`，仅对已知 `VaultKey` 重新封装即可，海量密码库条目无需重加密。
- **恢复码重置**：使用 `RecoveryKey` 解封 `recovery_wrapped_vault_key` 取回原 `VaultKey`，再用新主密码重新封装 `VaultKey`，原有密码库与恢复码本身均保持完整可用。

---

## 3. 恢复码格式与校验和算法

1. 使用 `OsRng` 生成 32 字节 `RecoveryKey`。
2. 计算 2 字节校验和：
   `checksum = SHA256(b"zerovault-v1-recovery-checksum" || raw_32B)[0..2]`
3. 拼接成 34 字节荷载（272 bits），末尾补 3 个 `0` bit（275 bits），按 5 bits 一组编码为 **55 个 Crockford Base32 字符**（字母表：`0123456789ABCDEFGHJKMNPQRSTVWXYZ`，排除易混淆字符 `I`、`L`、`O`、`U`）。
4. 每 5 个字符用 `-` 分组并添加版本号前缀 `ZV1-`，共 11 组（总长 69 字符）：
   `ZV1-XXXXX-XXXXX-XXXXX-XXXXX-XXXXX-XXXXX-XXXXX-XXXXX-XXXXX-XXXXX-XXXXX`
5. 解析校验（`parse_recovery_key`）：
   - 忽略大小写、空白与 `-` 分隔符，剥离可选 `ZV1` 前缀；
   - 自动容错映射 `I`/`L` -> `1`、`O` -> `0`；
   - 检查末 3 bit 填充位必须为 `0`；
   - 使用 `subtle::ConstantTimeEq` 进行常量时间 16-bit 校验和验证，抵御输入错误与计时侧信道。

---

## 4. AEAD 信封格式与规范化 AAD 绑定

### 4.1 信封结构（`CipherEnvelope`）

统一使用 **XChaCha20-Poly1305**（192-bit / 24 字节 CSPRNG 随机 `nonce`，128-bit / 16 字节认证标签附于 `ct` 末尾）：

```json
{
  "v": 1,
  "alg": "xchacha20poly1305",
  "nonce": "<24字节 Base64url 无填充字符串>",
  "ct": "<密文与16字节Poly1305 Tag拼接的 Base64url 无填充字符串>"
}
```

解密时强制检验：`v == 1`、`alg == "xchacha20poly1305"`、`nonce.len() == 24`、`ct.len() >= 16`（且服务端对封装 `VaultKey` 的信封强制校验 `ct.len() == 48`，对业务记录密文限制 `ct.len() <= 256 KiB`）。生产加密统一通过随机生成 24 字节 Nonce 的 `encrypt_with_key` 完成；`encrypt_with_nonce` 受 `#[cfg(any(test, feature = "deterministic-test-vectors"))]` 特性门控，避免默认编译下误用固定 Nonce。

### 4.2 强制规范化 AAD 上下文（`AadContext`）

所有加密均强制传入编译期强类型 `AadContext`，防止恶意服务端将密文调包到其他用户、其他记录 ID 或其他用途字段：

| 上下文枚举变体 | 规范化 ASCII AAD 模板 | 用途 |
| :--- | :--- | :--- |
| `MasterWrapVaultKey { user_id }` | `zv:v1\|master-wrap\|u:{user_id}\|r:vault_key` | `MasterWrapKey` 封装 `VaultKey` |
| `RecoveryWrapVaultKey { user_id }` | `zv:v1\|recovery-wrap\|u:{user_id}\|r:vault_key` | `RecoveryWrapKey` 封装 `VaultKey` |
| `VaultRecord { user_id, record_id, scope }` | `zv:v1\|record:{scope}\|u:{user_id}\|r:{record_id}` | `VaultKey` 加密 `item` 或 `folder` JSON |
| `BackupPayload { kdf_salt_b64, m_cost_kib, t_cost, p_cost }` | `zv:v1\|backup\|salt:{kdf_salt_b64}\|m:{m_cost_kib}\|t:{t_cost}\|p:{p_cost}` | `.zvbak` 离线加密备份文件 |

注：`{user_id}` 与 `{record_id}` 为标准小写连字符 UUID 字符串；`{scope}` 为 `item` 或 `folder`。

---

## 5. `.zvbak` 加密备份格式

`.zvbak` 为自包含独立加密 JSON 文件，使用用户指定的独立备份密码与新的 32B `OsRng` salt 经 Argon2id 派生临时备份密钥并加密 `VaultExportData`（含导出时间戳、`folders` 与 `items` 数组），同时将 `kdf_salt` 与全部 KDF 成本参数绑定进 `BackupPayload` AAD 防止降级篡改：

```json
{
  "format": "zerovault-backup",
  "version": 1,
  "created_at": "2026-12-06T05:00:00Z",
  "kdf": { "algorithm": "argon2id", "version": 19, "m_cost_kib": 65536, "t_cost": 3, "p_cost": 1 },
  "kdf_salt": "<Base64url 32B>",
  "envelope": { "v": 1, "alg": "xchacha20poly1305", "nonce": "...", "ct": "..." }
}
```

---

## 6. 内存安全、服务端防护与威胁模型

### 6.1 客户端内存安全

- `argon2` crate 全局开启 `"zeroize"` feature，在完成密钥派生后自动清零内部工作块（`Block`）与初始哈希缓冲（$H_0$）。
- 所有 7 个核心密钥（`MasterKey`、`ServerAuthKey`、`MasterWrapKey`、`RecoveryKey`、`RecoveryAuthKey`、`RecoveryWrapKey`、`VaultKey`）均封装为独立 Newtype，实现 `Zeroize` 与 `ZeroizeOnDrop`。
- 密钥结构及业务凭证/配置（`TotpConfig`、`RegistrationOutput`、`LoginMaterial`、`RegistrationBundle`、`PasswordRotationPayload`、`RecoveryResetPayload`、`RecoveryChallengeOutput`）均手动实现 `Debug` 脱敏输出 `[REDACTED]`，严禁实现 `Serialize` 与 `Display`（`RegistrationOutput` 与 `LoginMaterial` 并提供 `zeroize_sensitive()`）。
- 解码（含 Crockford 恢复码解析、TOTP Base32 密钥解码与 HMAC 摘要）与明文中间缓冲区统一包裹 `zeroize::Zeroizing<...>`。
- 原生 CLI `zv unlock` 不落盘明文主密码，仅用 256-bit 随机 `session_key`（经 `ZV_SESSION` 环境变量传递）加密 `VaultKey` 原子写入 `0600` 权限的 `session.enc`，并将用户身份与有效期绑定入 AAD：`zv:v1|cli-session|u:{user_id}|exp:{exp}`（禁止跨账号复用）。

### 6.2 服务端零知识防护与认证存储

- **服务端二次加盐哈希**：服务端收到的 `auth_verifier` 与 `recovery_auth_verifier` 各自独立加随机盐进行 Argon2id PHC 哈希存储；即使服务端数据库泄露，攻击者也无法直接拿存储值重放登录，也无法解密密码库。
- **防邮箱/账号枚举**：
  - `POST /api/v1/auth/prelogin` 对未注册邮箱返回 `KdfParams::default_production()` 与确定性伪 salt `HMAC-SHA256(prelogin_pepper, b"zerovault-v1-prelogin-salt|" || canonical_email)`，响应结构与 HTTP 200 状态码与已注册用户完全不可区分。
  - `login` 与 `recover/*` 遇到不存在的邮箱时执行一次完整 `dummy_phc` Argon2id 校验，消除时序侧信道。
- **Refresh Token 轮换与重放检测**：数据库只存 Refresh Token 的 SHA-256 hex；每次 `refresh` 将旧 token hash 移入 `used_refresh_tokens`；若检测到旧 token 被再次使用，服务端立即撤销该 `device_id` 的全部会话（令现有 Access JWT 立即失效）并返回 `401 REFRESH_TOKEN_REUSED`。

### 6.3 黄金测试向量

标准跨端黄金测试向量固化于 `crates/zv-core/tests/vectors/v1.json`，覆盖 Argon2id KDF（生产参数 `65536/3/1`）、HKDF-SHA256 域分离、Crockford RecoveryKey、VaultKey wrap/unwrap、VaultRecord 加解密及 AAD 篡改拒绝、RFC 6238 Appendix B 12 组 TOTP 测试向量，所有 Stage 2 实现若自建加解密层均须通过该向量字节级校验（推荐直接调用 `zv-wasm`）。
