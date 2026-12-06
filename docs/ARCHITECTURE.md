# ZeroVault Monorepo 架构与跨端边界（ARCHITECTURE）

ZeroVault 采用 Rust Workspace 单仓库架构，将零知识密码学原语、领域模型、业务算法与服务端/原生客户端/WebAssembly 编译目标 cleanly 分层解耦，确保 Stage 2 跨平台客户端可零重复实现地共用同一套核心逻辑。

---

## 1. 目录拓扑与依赖关系

```text
core-backend/
├── Cargo.toml                  # Workspace 统一版本与依赖锁定
├── Dockerfile                  # 服务端多阶段静态构建镜像
├── docker-compose.yml          # 一键自托管编排配置
├── scripts/
│   └── build-wasm.sh           # zv-wasm 构建脚本（产出至 packages/zv-wasm-pkg）
├── packages/                   # Stage 2 前端可消费的构建包输出位
│   └── zv-wasm-pkg/            # （gitignored，构建生成 .wasm / .js / .d.ts）
├── docs/
│   ├── ARCHITECTURE.md         # 本文件：模块边界与跨端接入指南
│   ├── CRYPTO_SPEC.md          # 零知识加密协议与黄金向量规范
│   └── API_SPEC.md             # REST & WebSocket HTTP 契约
└── crates/
    ├── zv-core/                # [Pure Rust] 密码学、领域模型、TOTP、生成、审计、URI、导入导出
    ├── zv-wasm/                # [WASM Bridge] 暴露 zv-core 为 JS/TS 可调用 API
    ├── zv-server/              # [Axum + SQLite] 零知识同步与认证服务端
    └── zv-cli/                 # [Clap + SQLite] 原生命令行客户端 (`zv`)
```

依赖拓扑为严格单向无环图：

```text
zv-core (无网络/无数据库/可编 wasm32-unknown-unknown)
   ├──▶ zv-wasm   (cdylib + rlib，供 Web PWA / Browser Extension / WebView 调用)
   ├──▶ zv-server (Axum + Tokio + SQLite Storage trait)
   └──▶ zv-cli    (原生 CLI，直连 zv-core + 本地 0600 SQLite/session.enc)
```

---

## 2. 各 Crate 职责边界

### 2.1 `crates/zv-core`
完全平台无关的纯核心库（支持 `aarch64/x86_64` 原生与 `wasm32-unknown-unknown`）：
- `crypto`：Argon2id、`HKDF-SHA256`、`XChaCha20-Poly1305`、Crockford Base32 恢复码、`AadContext` 强类型上下文、`ZeroizeOnDrop` 密钥体系与高层流转函数（`prepare_registration`、`derive_login_material`、`rotate_master_password`、`recover_and_reset_password` 等）。
- `models`：`VaultItem`（`Login` / `SecureNote` / `Card` / `Identity` / `SshKey` / `ApiKey`）、`Folder`、`EncryptedRecord`、`SyncPushChange`、`SyncAccepted`、`SyncConflict`。
- `totp`：RFC 4226 / RFC 6238、`otpauth://totp/...` 解析与构建。
- `wordlist` + `generator`：2048 词唯一纯 ASCII 词表、CSPRNG 密码及可计算熵值助记词生成器。
- `audit`：弱密码熵值分析、密码复用分组（绝不泄露明文）、银行卡过期审计（年/月范围合法性检验与饱和算术，防 WASM 整数溢出）与综合安全分。
- `uri`：6 种 URI 匹配模式（接入完整 Mozilla Public Suffix List `psl` crate 实现多租户及国家后缀精确 eTLD+1 解析，强制阻止 `https` 向明文 `http` 降级自动填充，基于 `url::Host` 规范解析 IPv4/IPv6 方括号，并保留内存受限 ReDoS 防护正则）。
- `transfer`：`.zvbak` 加密备份、Bitwarden 未加密 JSON 双向转换（默认过滤已软删除条目、导入自动重映射全新 UUID 并标记 `api_key`）、Chrome/Bitwarden CSV 导入（保留密码首尾空格）；全部导入解析强制 32 MiB 与 50,000 条安全上限。

### 2.2 `crates/zv-wasm`
- **基本调用约定**：大多数接口采用 **JSON-in / JSON-out (`Result<String, JsValue>`)** 设计（核心逻辑位于 `zv_wasm::api` 模块，可在主机端与 WASM 目标直接测试）；所有反序列化后携带的敏感字符串在消费后即刻 `.zeroize()` 清理（有状态 `VaultSession` handle 规划于 Stage 2 增量引入，确保当前 21 个导出签名 100% 向后兼容）。
- **重要接口例外（3 个原始字符串接口，Stage 2 对接必读）**：
  1. `totp_parse_uri(uri: string): string` — 入参为**裸 `otpauth://totp/...` URI 字符串**（非 JSON），返回 `TotpConfig` JSON；
  2. `totp_build_uri(cfg_json: string): string` — 入参为 `TotpConfig` JSON，返回**裸 `otpauth://totp/...` URI 字符串**（非 JSON）；
  3. `import_csv(csv_str: string): string` — 入参为**裸 CSV 文本**（非 JSON），返回 `VaultExportData` JSON。
- **特殊入参/出参 Schema 补充**：
  - `generate_password(opts_json)` 与 `generate_passphrase(opts_json)` 允许传入空串 `""` 使用默认安全参数；`generate_password` 返回 `{ "password": "..." }`，而 `generate_passphrase` 返回完整 `PassphraseResult` 对象。
  - `prepare_recovery_complete(req_json)` 返回 `{ "payload": RecoveryResetPayload, "vault_key_b64": "..." }`，调用服务端 `POST /api/v1/auth/recover/complete` 时需展开 `payload` 并补齐 `"email"` 字段。
- **统一错误格式**：失败时通过 `JsValue::from_str(...)` 抛出 `{ "code": "...", "message": "..." }` JSON 字符串便于前端统一解析错误码。

### 2.3 `crates/zv-server`
- 路由层（`routes/`）：严格遵循 `API_SPEC.md`，注入安全头、4 MiB 请求体上限、`ApiJson`/`ApiQuery`/`ApiPath` 统一 JSON 错误转化、双维度有界容量速率限制器（`ratelimit.rs`）、`ZV_TRUSTED_PROXIES` 可信反代提取、脱敏 `TraceLayer`（严禁打印 query string）及可配置 CORS。
- 认证层（`auth/`）：`ServerVerifier` 在阻塞池 + 有界并发信号量内执行二次加盐 Argon2id 存储、`prelogin` 确定性伪 Salt 与查库前统一格式校验（消除 400 vs 401 账号枚举）、`JwtCodec` + 设备实时吊销检查（`AuthUser`）。
- 通知层（`ws.rs`）：按 `(user_id, device_id)` 跟踪连接并设单用户/全局并发上限，支持 `logout`/踢出设备/改密/恢复/重放撤销**实时踢断活跃连接**，支持 `Authorization: Bearer` 与浏览器首帧 JSON 认证（禁止 `?token=` 查询参数）。
- 存储层（`storage/`）：抽象出异步 `Storage` trait（`Send + Sync`），内置 `SqliteStorage`（`rusqlite` `bundled` + WAL + `0700` 目录/`0600` 库与 `-wal`/`-shm` 权限强制收敛 + 只读分页事务 + 过期刷新令牌清理）。未来新增 PostgreSQL / Turso 等实现仅需实现 `Storage` trait。

### 2.4 `crates/zv-cli`
- 单二进制原生客户端 `zv`，使用 `0700` 数据目录、原子创建 `0600` 权限 SQLite（`vault.db` + `-wal`/`-shm` 同步收紧）与 `0600` 原子 `session.enc`（拒绝符号链接，AAD 绑定 `user_id` 与 `exp`）。
- 安全防线：默认阻断非回环明文 `http://` 且禁用 HTTP 重定向；账号切换自动拦截未同步脏队列并在切换后清空旧本地缓存与会话；`.zvbak` 备份密码彻底与 `ZV_MASTER_PASSWORD` 解耦（使用 `--backup-password-stdin` / `ZV_BACKUP_PASSWORD`）；`recover` 支持 `--recovery-key-file` / `--recovery-key-stdin` / 交互输入；`zv env run` 剥离全部父进程 `ZV_*` 变量并严格白名单校验可注入变量名。
- 离线优先：所有 `add`/`edit`/`delete`/`restore`/`import`/`get`/`list`/`search`/`totp`/`audit`/`env run` 均可在断网环境下基于本地加密数据库运行，联网后执行 `zv sync` 完成批量分片（`< 200` 条/`< 2 MiB`）与分页增量同步（验证解密 `id` 一致性并按明文 `deleted_at` 处理删除态）。

---

## 3. Stage 2 跨端客户端对接指引

| Stage 2 目标端 | 推荐核心接入方式 | 本地持久化建议 |
| :--- | :--- | :--- |
| **Web PWA** | 运行 `./scripts/build-wasm.sh` 引入 `packages/zv-wasm-pkg/zv_wasm.js` | IndexedDB 仅存储 `EncryptedRecord`（密文信封）与 `last_synced_revision`；`VaultKey` 仅驻留内存或 Web Worker |
| **Tauri v2 Desktop** | Rust Backend（`src-tauri`）直接依赖 `crates/zv-core`，复用原生性能与操作系统 Keychain / Stronghold | 本地 SQLite 存密文信封，生物识别/系统钥匙串托管解封状态 |
| **Chrome MV3 Extension** | Offscreen Document / Service Worker 加载 `zv_wasm_bg.wasm` | `chrome.storage.local` 存加密记录缓存，`chrome.storage.session` 仅在浏览器会话期托管解锁态；利用 `find_matching_items` 自动填充 |

### `zv-wasm` 导出函数清单

- 认证与密钥生命周期：`prepare_register`, `derive_login_keys`, `unwrap_vault_key`, `prepare_rotate_password`, `derive_recovery_keys`, `prepare_recovery_complete`
- 记录加解密：`encrypt_record`, `decrypt_record`
- TOTP：`totp_generate`, `totp_parse_uri`, `totp_build_uri`
- 生成器与审计：`generate_password`, `generate_passphrase`, `audit_vault`
- URI 匹配：`match_uri`, `find_matching_items`
- 导入与导出：`export_zvbak`, `import_zvbak`, `export_bitwarden_json`, `import_bitwarden_json`, `import_csv`
