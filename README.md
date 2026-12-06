# ZeroVault

**ZeroVault** 是一款开源、零知识、端到端加密的全平台密码管理器底座与命令行客户端。服务端仅保存密文信封与极简元数据，所有加密、解密、TOTP 计算、密码审计与密钥派生均在客户端本地完成。

---

## 核心特性

- **零知识端到端加密**：Argon2id（64 MiB / 3 / 1）+ HKDF-SHA256 域分离 + 256-bit `VaultKey` DEK + XChaCha20-Poly1305（192-bit 随机 Nonce）+ 强类型规范化 AAD。
- **双层密钥与离线恢复**：修改主密码或通过 Crockford Base32 恢复码（`ZV1-...` 含校验和）重置密码仅需重新封装 `VaultKey`，无需重加密整座密码库。
- **增量同步与乐观并发**：基于用户单调递增 `revision` 增量拉取、批量乐观并发提交（绝不静默覆盖冲突）与 WebSocket 实时变更推送。
- **全能 CLI（`zv`）**：离线优先加密缓存、临时会话（`ZV_SESSION` + `session.enc`）、6 种条目模型、TOTP、2048 词高熵助记词、本地安全审计、`.zvbak` / Bitwarden JSON / CSV 导入导出及 `zv env run` 环境变量注入。
- **跨端共享 WASM**：通过 `crates/zv-wasm` 一键构建标准 Web ES Module + `.d.ts` + `.wasm` 包供 Web PWA 与 Chrome MV3 扩展调用。

---

## 快速开始

### 1. 启动同步服务端（本地开发模式）

```bash
# 开发模式未显式设置密钥时，会自动生成强随机密钥并持久化到本地 SQLite
cargo run --bin zv-server
```

服务端默认监听 `http://127.0.0.1:8080`，健康检查端点 `GET /health`。

生产环境部署可使用 Docker Compose（必须提供至少 32 字节强随机密钥）：

```bash
export ZV_JWT_SECRET="$(openssl rand -base64 48)"
export ZV_PRELOGIN_PEPPER="$(openssl rand -base64 48)"
docker compose up -d --build
```

常用环境变量：
- `ZV_ENV`: `development`（默认）或 `production`
- `ZV_BIND`: 监听地址（默认 `127.0.0.1:8080`）
- `ZV_DB_PATH`: SQLite 数据库路径（默认 `./zerovault.db`）
- `ZV_JWT_SECRET`: JWT HS256 签名密钥（>= 32 字节，production 必填）
- `ZV_PRELOGIN_PEPPER`: `prelogin` 防枚举伪 Salt HMAC 密钥（>= 32 字节，production 必填）
- `ZV_CORS_ORIGINS`: 逗号分隔允许的跨域源（如 `http://localhost:5173,tauri://localhost`；Compose 生产默认留空）
- `ZV_TRUSTED_PROXIES`: 逗号分隔前置可信反向代理 IP / CIDR 网段（如 `172.16.0.0/12,127.0.0.1/32`；默认空）
- `ZV_ALLOW_REGISTRATION`: 是否允许开放注册（默认 `true`）
- `ZV_RATE_LIMIT_PER_MIN`: 认证与 WS 路由每分钟限流次数（默认 `30`）
- 健康检查探针：`zv-server --healthcheck` 内置本地 TCP HTTP `/health` 探测，供 Docker `HEALTHCHECK` 使用（镜像无 `curl`）。

### 2. 使用原生 CLI（`zv`）

```bash
# 安装或直接运行 CLI
cargo build --bin zv
export PATH="$PWD/target/debug:$PATH"

# 初始化与注册（本地/内网纯 HTTP 默认仅放行回环地址，远程必须用 HTTPS 或传入 --allow-insecure-http）
zv init --server http://127.0.0.1:8080
zv register --email alice@example.com

# 解锁创建加密临时会话（建议使用 eval 形式避免密钥落入 Shell 历史）
eval "$(zv unlock --export)"

# 新增 Login 与 ApiKey 条目并同步
zv add --type login --name GitHub --username octocat --item-password 'Str0ng#Pass!' --uri https://github.com
zv add --type api_key --name OpenAI --env OPENAI_API_KEY=sk-example-123
zv sync

# 使用恢复码文件或标准输入重置密码（避免恢复码暴露于命令行进程列表）
zv recover --email alice@example.com --recovery-key-file ./recovery.txt --new-password-stdin

# 导出独立加密备份（使用独立 ZV_BACKUP_PASSWORD 或 --backup-password-stdin，绝不复用 ZV_MASTER_PASSWORD）
ZV_BACKUP_PASSWORD='Backup#Pass!' zv export --format zerovault ./vault.zvbak

# 离线读取、生成 TOTP、审计与子进程注入环境变量（自动剥离 ZV_* 上下文且拦截高危变量）
zv get GitHub --field password
zv audit
zv env run --item OpenAI -- printenv OPENAI_API_KEY
```

### 3. 构建 WebAssembly 包

需先安装 `wasm-bindgen`（匹配 `Cargo.toml` 锁定的 `0.2.x`）或 `wasm-pack`：

```bash
./scripts/build-wasm.sh
# 构建产物输出至 packages/zv-wasm-pkg/ (zv_wasm.js, zv_wasm.d.ts, zv_wasm_bg.wasm)
```

---

## 测试与代码质量验证

```bash
# 运行全部单元测试、黄金测试向量验证、服务端集成测试与 CLI 端到端集成测试
cargo test --workspace

# 零警告静态检查
cargo clippy --workspace --all-targets -- -D warnings
```

---

## 文档导航

- [架构设计与跨端边界](docs/ARCHITECTURE.md)
- [零知识密码学规范](docs/CRYPTO_SPEC.md)
- [REST 与 WebSocket API 契约](docs/API_SPEC.md)
- [Stage 1 独立安全审计报告](docs/SECURITY_AUDIT_S1.md)
- [Stage 1 安全审计修复台账](docs/SECURITY_AUDIT_S1_FIXES.md)
