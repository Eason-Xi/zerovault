# ZeroVault

**ZeroVault** 是一款开源、零知识、端到端加密的全平台密码管理器与 CLI 工具。服务端仅托管密文信封与最小元数据，全部密钥派生、加解密、TOTP 计算、弱口令审计与导入导出均在客户端本地完成。

---

## 零知识安全架构摘要

- **客户端全端加密**：基于 Argon2id（`64 MiB / t=3 / p=1`）+ HKDF-SHA256 域分离 + 256-bit `VaultKey`（DEK）+ XChaCha20-Poly1305（192-bit 随机 Nonce）+ 规范化 AAD（强绑定 `user_id`、`record_id`、`record_scope`）。
- **独立恢复机制**：注册生成含校验和的 Crockford Base32 恢复码（`ZV1-...`）；改密或恢复仅需重封 `VaultKey`，无需重加密整座密码库。
- **实时与离线同步**：基于单调递增 `revision` 增量分页拉取（`has_more`）、乐观并发推送（绝不静默覆盖冲突）与 WebSocket 首帧 JSON 认证（禁用 `?token=`，登出/踢设备/改密/恢复即时 `4003` 断连吊销）。
- **内存与传输边界**：原生 Rust 与桌面端采用 `Zeroize` / `ZeroizeOnDrop` 与原子 `0600` 文件存储；浏览器扩展通过受限 `chrome.storage.session` 隔离 `VaultKey`、Closed Shadow DOM 隔离注入 UI，并默认阻断 HTTPS 向 HTTP 降级填充。

> 详细规范与安全审计文档：
> - [跨端架构设计与安全边界](docs/ARCHITECTURE.md)
> - [零知识密码学规范](docs/CRYPTO_SPEC.md)
> - [HTTP & WebSocket API 契约](docs/API_SPEC.md)
> - [Stage 1 独立安全审计报告](docs/SECURITY_AUDIT_S1.md)
> - [Stage 1 安全审计修复台账](docs/SECURITY_AUDIT_S1_FIXES.md)
> - [Stage 3B 全栈最终安全复审报告](docs/SECURITY_AUDIT_FINAL.md)

---

## 全平台目录总览

| 组件路径 | 技术栈 | 职责定位 |
| :--- | :--- | :--- |
| [crates/zv-core](crates/zv-core) | Rust | 零知识密码学原语、领域模型、TOTP、URI 匹配、安全审计与导入导出核心库 |
| [crates/zv-wasm](crates/zv-wasm) | Rust / wasm-bindgen | 将 `zv-core` 编译为 Web ES Module + WASM 包（`packages/zv-wasm-pkg`） |
| [crates/zv-server](crates/zv-server) | Rust / Axum / SQLite | 零知识同步服务端（REST + 首帧认证 WebSocket + Argon2id 并发隔离与限流） |
| [crates/zv-cli](crates/zv-cli) | Rust | 全功能原生 CLI（`zv`），支持离线缓存、加密会话与子进程环境变量注入 |
| [packages/zv-client](packages/zv-client) | TypeScript | 跨端共享同步引擎、`ApiClient`（Refresh 单飞锁）、`VaultSession` 状态机与加密存储接口 |
| [packages/zv-ui](packages/zv-ui) | React 18 / TypeScript | Web PWA、桌面端与浏览器扩展共享 UI 视图与密码/TOTP 原子组件 |
| [apps/web](apps/web) | Vite / React / PWA | 浏览器零知识密码库与离线可安装 PWA |
| [apps/desktop](apps/desktop) | Tauri v2 / Rust / React | macOS / Windows / Linux 原生桌面应用（独立 Cargo workspace，直连 `zv-core`、系统钥匙串与安全剪贴板） |
| [apps/extension](apps/extension) | MV3 / React / Vite | Chrome / Edge / Brave / Firefox 浏览器自动填充与快捷管理扩展 |

---

## 快速开始

### 前置依赖与初始化

- **Rust 工具链**：`rustup`（含 `wasm32-unknown-unknown` target）及 `wasm-bindgen-cli`（或 `wasm-pack`）
- **Node / Bun**：`bun >= 1.2`（[安装 Bun](https://bun.sh)）
- **桌面端原生构建（按需）**：`cargo install tauri-cli --version "^2"` 及对应系统 WebView 依赖（见 [apps/desktop/README.md](apps/desktop/README.md)）

首次拉取仓库后安装依赖并编译 WASM 包：

```bash
bun install
bun run build:wasm
```

---

### 1. 启动同步服务端（`zv-server`）

本地开发模式（仅监听 `127.0.0.1:8080`；完整环境变量可参考 [`.env.example`](.env.example)）：

```bash
# 本地联调多端时请显式配置允许的 Origin（严禁使用通配符 *）
export ZV_CORS_ORIGINS="http://localhost:5173,http://localhost:1420,tauri://localhost,http://tauri.localhost"
cargo run --bin zv-server
```

健康检查端点：`GET http://127.0.0.1:8080/health`。

**Docker Compose 生产部署**（`ZV_JWT_SECRET` 与 `ZV_PRELOGIN_PEPPER` 必须为 >= 32 字节强随机密钥）：

```bash
export ZV_JWT_SECRET="$(openssl rand -base64 48)"
export ZV_PRELOGIN_PEPPER="$(openssl rand -base64 48)"
# 按需设置实际部署域名或桌面/扩展源：
# export ZV_CORS_ORIGINS="https://vault.example.com,tauri://localhost,http://tauri.localhost"
docker compose up -d --build
```

> 服务端内置 `zv-server --healthcheck` 探针供容器健康检查使用，生产环境请前置 Nginx / Caddy / Traefik 终止 TLS（HTTPS）并按需配置 `ZV_TRUSTED_PROXIES`。

---

### 2. 原生命令行客户端（`zv`）

```bash
cargo build --bin zv
export PATH="$PWD/target/debug:$PATH"

zv init --server http://127.0.0.1:8080
zv register --email alice@example.com
eval "$(zv unlock --export)"

zv add --type login --name GitHub --username octocat --item-password 'Str0ng#Pass!' --uri https://github.com
zv sync
zv audit
zv env run --item GitHub -- env
```

---

### 3. Web PWA（`apps/web`）

```bash
bun run dev:web      # 启动本地开发服务器 (http://localhost:5173)
bun run build:web    # 生成生产 PWA 包至 apps/web/dist/
bun run preview:web  # 本地预览生产包 (http://127.0.0.1:4173)
```

---

### 4. Tauri v2 原生桌面端（`apps/desktop`）

> `apps/desktop/src-tauri` 保持独立 Cargo workspace（根 `Cargo.toml` 已通过 `exclude` 隔离，不影响纯服务端与 Docker 构建）。

```bash
bun run check:desktop   # 前端 tsc 类型检查 + Rust clippy (-D warnings)
bun run test:desktop    # 运行桌面端 Rust 原生安全与存储单元测试
bun run build:desktop   # 构建桌面端前端资源与 Rust 二进制
bun run dev:desktop     # 启动 Tauri 实时开发窗口（端口 1420，需先安装 cargo-tauri）
```

打包安装包（`.app`/`.dmg`/`.msi`/`.AppImage`/`.deb`）请进入 `apps/desktop` 执行 `cargo tauri build`，详见 [apps/desktop/README.md](apps/desktop/README.md)。

---

### 5. 浏览器扩展（`apps/extension`）

构建产物并自动执行 CSP / IIFE / WASM / 图标完整性校验：

```bash
bun run test:extension            # 运行扩展安全与自动填充单元测试
bun run build:extension           # 构建 Chrome / Edge / Brave 产物至 apps/extension/dist/
bun run build:extension:firefox   # 构建 Firefox 产物至 apps/extension/dist-firefox/
```

**浏览器加载步骤**：
- **Chrome / Edge / Brave**：打开 `chrome://extensions/`（或 `edge://extensions/`）→ 开启右上角「开发者模式」→ 点击「加载已解压的扩展程序」→ 选择 `apps/extension/dist/`。
- **Firefox（临时调试）**：打开 `about:debugging#/runtime/this-firefox` → 点击「临时载入附加组件…」→ 选择 `apps/extension/dist-firefox/manifest.json`。
- **CORS 配置**：将浏览器扩展卡片上的 Origin（例如 `chrome-extension://<扩展ID>` 或 Firefox 的 `moz-extension://<UUID>`）加入服务端 `ZV_CORS_ORIGINS` 后重启服务端即可连网同步。

---

## 全量检查与测试

```bash
# Rust 全工作区静态检查与测试（zv-core / zv-wasm / zv-server / zv-cli）
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# TypeScript 全量类型检查（client / ui / web / desktop / extension）
bun run typecheck

# 前端与扩展全部单元测试
bun test packages/zv-client/tests
bun run test:extension

# 端到端联调（自动拉起临时 zv-server 并验证注册/WS首帧认证/实时推送/分页/冲突/踢设备/改密/恢复）
cargo build -p zv-server
bun run test:e2e

# 一键构建全端前端、扩展与桌面端
bun run build:all
```

---

## 移动端路线说明

- **一期（当前可用）**：移动端用户可通过 Safari（iOS）或 Chrome（Android）访问部署的 Web PWA 并「添加到主屏幕」，使用离线加密缓存、TOTP 与剪贴板定时清理能力。
- **二期规划**：基于 Swift / Kotlin 原生封装（通过 UniFFI / C-ABI 复用 `crates/zv-core` 零知识密码学核心），对接 iOS `ASAutoFillCredentialProvider` 与 Android `AutofillService` 系统级自动填充及生物识别解锁。
