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
- `audit`：弱密码熵值分析、密码复用分组（绝不泄露明文）、银行卡过期审计与综合安全分。
- `uri`：6 种 URI 匹配模式（含内置二级公共后缀表 eTLD+1 解析与内存受限 ReDoS 防护正则）。
- `transfer`：`.zvbak` 加密备份、Bitwarden 未加密 JSON 双向转换、Chrome/Bitwarden CSV 导入。

### 2.2 `crates/zv-wasm`
- 采用 **JSON-in / JSON-out (`Result<String, JsValue>`)** 设计（核心逻辑位于 `zv_wasm::api` 模块，可直接在主机端和 WASM 目标测试）。
- 导出 21 个顶层函数，覆盖注册、登录、解封、改密、恢复、记录加解密、TOTP、密码/助记词生成、审计、URI 匹配、全部导入导出能力。
- 失败时抛出 `{ "code": "...", "message": "..." }` JSON 字符串便于前端统一解析错误码。

### 2.3 `crates/zv-server`
- 路由层（`routes/`）：严格遵循 `API_SPEC.md`，注入安全头、4 MiB 请求体上限、双维度内存速率限制器（`ratelimit.rs`）及可配置 CORS。
- 认证层（`auth/`）：`ServerVerifier` 二次加盐 Argon2id 存储、`prelogin` 确定性伪 Salt 防枚举、`JwtCodec` + 设备实时吊销检查（`AuthUser`）。
- 通知层（`ws.rs`）：按 `user_id` 隔离的 `WsHub` 广播信道，只发送 `{ type: "vault_updated", revision, source_device_id }` 通知帧。
- 存储层（`storage/`）：抽象出异步 `Storage` trait（`Send + Sync`），默认内置 `SqliteStorage`（`rusqlite` `bundled` + WAL + `spawn_blocking` + 事务级并发控制）。未来新增 PostgreSQL / Turso 等实现仅需实现 `Storage` trait，无需修改路由或业务代码。

### 2.4 `crates/zv-cli`
- 单二进制原生客户端 `zv`，使用本地 `0700` 目录与 `0600` 权限 SQLite（仅存密文信封与同步状态）与 `0600` 权限 `session.enc`（`XChaCha20-Poly1305` 加密 `VaultKey`，密钥通过 `ZV_SESSION` 传递）。
- 离线优先：所有 `add`/`edit`/`delete`/`restore`/`import`/`get`/`list`/`search`/`totp`/`audit`/`env run` 均可在断网环境下基于本地加密数据库运行，联网后执行 `zv sync` 完成双向增量同步与冲突保留。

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
