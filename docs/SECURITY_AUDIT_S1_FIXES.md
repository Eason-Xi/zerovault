# ZeroVault Stage 1 安全审计修复台账（SECURITY_AUDIT_S1_FIXES）

- **依据审计报告**：[docs/SECURITY_AUDIT_S1.md](file:///Users/apple/orca/workspaces/zerovault/core-backend/docs/SECURITY_AUDIT_S1.md)（分支 `XiShi/security-audit-s1` 提交 `9e5509f`，已纳入本分支 `XiShi/core-backend` 提交 `9e856db`）
- **基线与约束**：严格保持 `crates/zv-wasm/src/lib.rs` 全部 21 个 `#[wasm_bindgen]` 导出函数名、入参形式与返回 JSON Schema 100% 向后兼容，不破坏 `web-pwa` 联调。

---

## 1. 处置总览表（全部 25 项）

| 编号 | 级别 | 问题摘要 | 处置状态 | 主要修改文件 | 对应回归测试 |
| :--- | :---: | :--- | :---: | :--- | :--- |
| `AUD-01` | **P0** | `zv env run` 泄露 `ZV_SESSION` / `ZV_MASTER_PASSWORD` 且未过滤危险环境变量注入 | ✅ 已彻底修复 | `crates/zv-cli/src/commands/tools.rs` | `e2e_cli::cli_security_audit_regressions` |
| `AUD-02` | **P1** | `login` / `recover/*` 存在 `400 INVALID_VERIFIER` vs `401` 账号枚举 Oracle | ✅ 已彻底修复 | `crates/zv-server/src/routes/auth.rs`、`crates/zv-server/src/auth/verifier.rs` | `api_integration::audit_regressions_oracle_ws_revoke_errors_quota_pagination_and_permissions` |
| `AUD-03` | **P1** | 登出、踢出设备、改密、恢复与 Refresh 重放未踢断活跃 WS 连接，缺到期/心跳 | ✅ 已彻底修复 | `crates/zv-server/src/ws.rs`、`routes/{auth,devices,vault}.rs` | `api_integration::audit_regressions_...`、`api_integration::full_sync_...` |
| `AUD-04` | **P1** | WebSocket 通过 `?token=` 传参及 `TraceLayer` 记录完整 URI 泄露 JWT | ✅ 已彻底修复 | `crates/zv-server/src/routes/{vault,mod}.rs` | `api_integration::audit_regressions_...`、`api_integration::full_sync_...` |
| `AUD-05` | **P1** | Argon2id 同步阻塞 Tokio 线程、`rotate-password`/WS 无限流、`RateLimiter` 无上限扫描 | ✅ 已彻底修复 | `crates/zv-server/src/auth/verifier.rs`、`ratelimit.rs`、`routes/{auth,vault}.rs` | `api_integration::audit_regressions_...` |
| `AUD-06` | **P1** | `uri.rs` 存在 HTTPS 降级匹配 HTTP、PSL 残缺与 IPv6 方括号解析漏洞 | ✅ 已彻底修复 | `crates/zv-core/{Cargo.toml,src/uri.rs}`、`Cargo.toml` | `totp_uri_audit_tests::uri_matching_covers_all_modes_and_never_panics` |
| `AUD-07` | **P1** | CLI 切换账号未清旧缓存与 `session.enc`，且 `session.enc` AAD 未绑 `user_id` | ✅ 已彻底修复 | `crates/zv-cli/src/{cli,session,store,commands/auth}.rs` | `e2e_cli::cli_security_audit_regressions` |
| `AUD-08` | **P1** | CLI 导出/`session.enc` 存在 `0644->0600` 竞态，且 Bitwarden 导出漏滤软删除 | ✅ 已彻底修复 | `crates/zv-core/src/transfer/bitwarden.rs`、`crates/zv-cli/src/{store,session,commands/tools}.rs` | `transfer_tests::bitwarden_filters_deleted_...`、`e2e_cli::cli_security_audit_regressions` |
| `AUD-09` | **P1** | 服务端 SQLite 主库及 `-wal`/`-shm` 未强收 `0600` 权限及开发模式告警缺失 | ✅ 已彻底修复 | `crates/zv-server/src/{storage/sqlite,state}.rs` | `api_integration::audit_regressions_...` |
| `AUD-10` | **P1** | CLI 恢复码强传命令行、缺 stdin/文件输入，且 `ZV_MASTER_PASSWORD` 复用为备份密码 | ✅ 已彻底修复 | `crates/zv-cli/src/{cli,commands/{mod,auth,tools}}.rs` | `e2e_cli::cli_security_audit_regressions` |
| `AUD-11` | **P2** | `argon2/zeroize` 未开启、中间结构 `Debug` 泄密、恢复/TOTP/ServerPepper 未零化 | ✅ 已修复（除 `Key` 保留 `Clone` 兼顾兼容性） | `Cargo.toml`、`zv-core/src/crypto/{protocol,recovery}.rs`、`totp.rs`、`zv-server/src/{config,state}.rs`、`zv-wasm/src/lib.rs` | `crypto_tests::audit_fixes_kdf_upper_bounds_email_validation_and_redacted_debug` |
| `AUD-12` | **P2** | `KdfPolicy::Production` 允许 `1 GiB × 20` 参数诱发 WASM OOM | ✅ 已彻底修复 | `crates/zv-core/src/crypto/kdf.rs` | `crypto_tests::audit_fixes_...` |
| `AUD-13` | **P2** | WASM 明文串高频传参及 `audit_vault` 整型溢出诱发 WASM trap | 🟡 核心与清理已修复（Stateful Handle 延后 Stage 2） | `crates/zv-core/src/audit.rs`、`crates/zv-wasm/src/lib.rs` | `totp_uri_audit_tests::vault_audit_and_matching_logins` |
| `AUD-14` | **P2** | 缺失 Wrapped Key `48B`/Sync `256 KiB` 校验、`pull_sync` 事务分页、WS 配额与过期令牌清理 | ✅ 已彻底修复 | `crates/zv-server/src/{ws,storage/{mod,models,sqlite},routes/vault}.rs` | `api_integration::audit_regressions_...` |
| `AUD-15` | **P2** | 反向代理场景 `ClientIp` 退化为全站共享限流 | ✅ 已彻底修复 | `Cargo.toml`、`crates/zv-server/{Cargo.toml,src/{config,routes/auth}.rs}` | `api_integration::audit_regressions_...` |
| `AUD-16` | **P2** | 改密/恢复未校验新凭证 != 恢复凭证，且 `canonicalize_email` 校验过宽 | ✅ 已彻底修复 | `crates/zv-core/src/crypto/keys.rs`、`crates/zv-server/src/routes/auth.rs` | `crypto_tests::audit_fixes_...`、`api_integration::audit_regressions_...` |
| `AUD-17` | **P2** | 非业务 HTTP 错误返回 `text/plain`，且 WS 畸形头错误码与文档不一致 | ✅ 已彻底修复 | `crates/zv-server/src/{error,extractors,routes/{mod,devices,auth,vault}}.rs` | `api_integration::audit_regressions_...` |
| `AUD-18` | **P2** | CLI 放行非回环 `http://`、允许重定向、SQLite `-wal`/`-shm` 权限缺收紧、明文 Token | 🟡 HTTP 安全与文件权限已修复（OS Keychain 留待后续） | `crates/zv-cli/{Cargo.toml,src/{cli,main,client,store,commands/{auth,sync}}}.rs` | `e2e_cli::cli_security_audit_regressions` |
| `AUD-19` | **P2** | TOTP 路径破坏 `+`/`&`、导入缺大小条数上限、Bitwarden 撞 UUID 与丢 `ApiKey`、CSV 裁剪空白 | ✅ 已彻底修复 | `crates/zv-core/{Cargo.toml,src/{totp,transfer/{zvbak,bitwarden,csv_import}}}.rs` | `totp_uri_audit_tests::totp_uri_roundtrip_...`、`transfer_tests::bitwarden_filters_deleted_...` |
| `AUD-20` | **P2** | `encrypt_with_nonce` 无门控暴露，`.zvbak` v1 AAD 未绑文件头 | 🟡 `encrypt_with_nonce` 已门控（`.zvbak` 头 AAD 延至 v2 保留 `v1.json` 兼容） | `crates/zv-core/{Cargo.toml,src/crypto/{aead,mod}.rs}` | `cargo check --workspace`、`golden_vectors::verify_golden_vectors_v1` |
| `AUD-21` | **P2** | Compose 含开发 CORS / `0.0.0.0`、缺 `Cargo.lock` 锁定、镜像含 `curl` | ✅ 已彻底修复 | `.gitignore`、`Cargo.lock`、`Dockerfile`、`docker-compose.yml`、`zv-server/src/main.rs` | `zv-server --healthcheck` 代码路径与锁文件构建校验 |
| `AUD-22` | **Info** | `prelogin` 自定义 KDF 参数侧信道；反代 HSTS/CSP 响应头建议 | 📝 已补充反代配置建议（策略收束留待后续） | `docs/API_SPEC.md` | — |
| `AUD-23` | **Info** | CLI 同步未分片（>1000 条/4 MiB 失败）；`list --json` 脱敏与改密/设备管理命令 | 🟡 同步分片推送与分页拉取已落地（其余 CLI 新命令留待扩展） | `crates/zv-cli/src/{client,commands/sync}.rs` | `e2e_cli::cli_full_end_to_end_lifecycle` |
| `AUD-24` | **Info** | 解密校验 `decrypted.id == record_id` 及仅信任明文 `deleted_at` | ✅ 已于 CLI 与文档契约落地 | `crates/zv-cli/src/commands/{mod,sync}.rs`、`docs/API_SPEC.md` | `e2e_cli::cli_full_end_to_end_lifecycle` |
| `AUD-25` | **Info** | 密码生成器分布微偏及弱口令审计词表深度有限 | ⏭️ 按优先级留待后续词表与 zxcvbn 扩展 | — | — |

---

## 2. 重点修复细节说明

### P0（阻断发布）
- **`AUD-01`（`zv env run` 秘密隔离与防注入）**：
  - `crates/zv-cli/src/commands/tools.rs` 中 `cmd_env_run` 启动子进程前遍历父环境 `std::env::vars_os()`，移除全部以 `ZV_` 开头的敏感环境变量（涵盖 `ZV_SESSION`、`ZV_MASTER_PASSWORD`、`ZV_BACKUP_PASSWORD`、`ZV_RECOVERY_KEY`、`ZV_DATA_DIR` 等）；
  - 新增 `validate_injected_env_name` 严格校验 `^[A-Za-z_][A-Za-z0-9_]{0,127}$`，并拒绝 `LD_*`、`DYLD_*`、`ZV_*`、`BASH_FUNC_*`、`GLIBC_*`、`PATH`、`IFS`、`ENV`、`BASH_ENV`、`NODE_OPTIONS`、`PYTHONPATH`、`RUSTFLAGS`、`RUBYOPT`、`PERL5OPT`、`JAVA_TOOL_OPTIONS`、`OPENSSL_CONF` 等高危变量；
  - 默认禁止将任意 `custom_fields` 静默注入子进程环境。

### P1（高危修复）
- **`AUD-02`（消除登录/恢复 Oracle）**：`routes/auth.rs` 中 `login`、`recover_challenge`、`recover_complete` 在查库前先执行 `ServerVerifier::decode_verifier_bytes(...)`，非法凭证统一提前返回 `400 INVALID_VERIFIER`，消除已注册 `400` 与未注册 `401` 的枚举 Oracle。
- **`AUD-03`（WS 会话实时吊销与寿命控制）**：`ws.rs` 维护 `(user_id, device_id) -> [(conn_id, watch::Sender)]` 与 RAII `WsConnGuard`；`logout`、`devices::revoke_device`、`refresh`（`Reused` 重放检测）、`rotate_password` 与 `recover_complete` 分别调用 `disconnect_device` / `disconnect_other_devices` / `disconnect_user` 发送 Close `4003 (session_revoked)`；`run_ws_loop` 同时监听 JWT `exp` 到期（Close `4001 token_expired`）与 30s Ping 心跳。
- **`AUD-04`（移除 WS `?token=` 与 URI 日志脱敏）**：`routes/vault.rs` 拒绝任何含 `?token=` 参数的请求（返回 `400 QUERY_TOKEN_FORBIDDEN`）；浏览器通过无鉴权头升级并在 5 秒内发送首帧 `{ "type": "auth", "access_token": "..." }` 完成认证（Native 客户端保留 `Authorization: Bearer`），并校验白名单 `Origin`；`routes/mod.rs` 的 `TraceLayer` 自定义 `MakeSpan` 仅记录 `method` 与 `req.uri().path()`。
- **`AUD-05`（异步 Argon2id 隔离与限流防 DoS）**：`auth/verifier.rs` 使用有界 `tokio::sync::Semaphore`（`4..=32` 并发）+ `tokio::task::spawn_blocking` 执行 Argon2id 哈希与校验（排队超时 10 秒返回 `503 SERVER_BUSY`）；`rotate_password` 与 `ws_handler` 接入速率限制；`ratelimit.rs` 为内存桶设置硬容量上限 `50_000` 并通过 `VecDeque` 驱逐最旧/过期条目。
- **`AUD-06`（URI 自动填充安全边界）**：`crates/zv-core/src/uri.rs` 接入 `psl` crate 提供完整 Mozilla Public Suffix List 识别；`scheme_compatible` 阻止 `https`（含默认解析为 HTTPS 的域名）向明文 `http` 降级填充并拒绝非 HTTP(S) 协议；使用 `url::Host` 与 `[`/`]` 剥离修复 IPv6 字面量域提取缺陷。
- **`AUD-07`（CLI 跨账号隔离与 `session.enc` AAD 绑定）**：`session.rs` 将 `user_id` 写入 `SessionFilePayload` 与 `session_aad(user_id, exp)`（`zv:v1|cli-session|u:{user_id}|exp:{exp}`）；`cmd_register` 与 `cmd_login` 清理旧 `session.enc`，切换账号前若存在本地脏记录默认中止（需传入 `--force`），切换时原子 `DELETE FROM local_records`。
- **`AUD-08`（原子 `0600` 写入与软删除导出过滤）**：`store.rs` 提供 `write_file_atomic_0600`（拒绝符号链接、`O_CREAT | O_EXCL | 0o600` 临时文件写入、`sync_all` + `rename`），供 `session.enc` 与 `zv export` 共用；`transfer/bitwarden.rs` 的 `export_bitwarden_json` 默认过滤 `deleted_at.is_none()`；CLI 明文 Bitwarden 导出向 `stderr` 输出安全警告。
- **`AUD-09`（服务端 SQLite `0600` 与开发密钥告警）**：`storage/sqlite.rs` 启动前确保数据库父目录 `0700`、以 `0600` 创建库文件，并在开启 WAL 后检查收敛 `db`、`-wal`、`-shm` 至 `0600`（宽权限打 `tracing::warn!`）；`state.rs` 在开发模式自动生成持久化密钥时输出告警日志。
- **`AUD-10`（CLI 恢复码与备份密码隔离）**：`RecoverArgs.recovery_key` 改为可选，新增 `--recovery-key-file`、`--recovery-key-stdin`、`ZV_RECOVERY_KEY` 及无回显交互输入；新增 `--password-stdin` / `--backup-password-stdin` / `--new-password-stdin`；`obtain_backup_password` 彻底脱离 `ZV_MASTER_PASSWORD`（仅读 `--backup-password` / stdin / `ZV_BACKUP_PASSWORD` / 交互输入）；`zv unlock` 默认提示 `eval "$(zv unlock --export)"`（并输出向 stderr），命令行传参均打印 `stderr` 安全警告。

### P2 与工程化处置说明（含兼容与延后边界）
- **`AUD-11` / `AUD-12` / `AUD-16` / `AUD-19` / `AUD-20`（核心库与构建安全）**：
  - 根 `Cargo.toml` 为 `argon2` 启用 `"zeroize"`；`crates/zv-core` 收紧生产 KDF 上限（`m_cost_kib <= 262_144`、`t_cost <= 10`、`m_cost_kib * t_cost <= 1_048_576`）；严格校验 `canonicalize_email`（`<=254` 字符、无控制/空白字符、唯一 `@`）；`totp.rs` 改用 `percent_encoding::percent_decode_str` 修复 `+`/`&`、`TotpConfig` 实现 `ZeroizeOnDrop` 与脱敏 `Debug`；导入限制 `32 MiB / 50,000` 条、Bitwarden 导入重生成 UUID、保留 `ApiKey` 类型、CSV 保留密码前后空白；`encrypt_with_nonce` 受 `#[cfg(any(test, feature = "deterministic-test-vectors"))]` 门控。
  - **兼容保留边界**：7 个核心密钥 Newtype 暂保留 `Clone` 供现有流转使用；`.zvbak` v1 `BackupPayload` AAD 维持现状以保障 `tests/vectors/v1.json` 黄金向量向后兼容，完整头字段认证纳入后续 v2 文件格式。
- **`AUD-13`（WASM 安全与溢出防护）**：`audit.rs` 限定卡年 `1900..=9999`、月 `1..=12` 并全面改用 `saturating_*` 算术；`zv-wasm/src/lib.rs` 解析后立即 `.zeroize()` 敏感请求字串。有状态 `VaultSession` Handle 将在 Stage 2 作为增量新导出引入，避免破坏现有 21 个无状态导出的前端契约。
- **`AUD-14` / `AUD-15` / `AUD-17` / `AUD-21`（服务端协议与部署加固）**：
  - 封装密钥密文强制 `ct.len() == 48`，同步记录密文限制 `ct.len() <= 256 KiB`（`ENVELOPE_TOO_LARGE`）；`pull_sync` 采用 `TransactionBehavior::Deferred` 只读快照并提供可选 `limit`（`1..=1000`）+ `has_more`；定期清理超过 90 天的 `used_refresh_tokens`；`WsHub` 强制单用户 16 / 全局 10,000 连接配额；
  - 新增 `ZV_TRUSTED_PROXIES` 可信代理 CIDR 解析；
  - 新增 `ApiJson`/`ApiQuery`/`ApiPath`、`fallback_not_found` 与 `normalize_non_json_errors` 中间件全量覆盖 400/404/405/413/415 JSON 错误响应；
  - 纳入 `Cargo.lock` 并在 `Dockerfile` 启用 `--locked`、移除 `curl` 改用内置 `zv-server --healthcheck`、`docker-compose.yml` 锁定 `127.0.0.1:8080`、默认空 `ZV_CORS_ORIGINS`、`read_only: true`、`cap_drop: [ALL]`、`ZV_RATE_LIMIT_PER_MIN: 30`。
- **`AUD-18`（CLI 传输与本地安全）**：`client.rs` 与 `cmd_init` 默认阻断非回环明文 `http://`（需显式 `--allow-insecure-http` 或 `ZV_ALLOW_INSECURE_HTTP=1` 并打印告警）且设置 `Policy::none()` 禁用 HTTP 重定向；`store.rs` 预以 `0600` 建库并同步收敛 `-wal`/`-shm` 权限。系统 Keychain 托管 Refresh Token 留待桌面/CLI 后续版本接入。
- **`AUD-23` / `AUD-24`（CLI 同步健壮性）**：`sync.rs` 实现每批 `<= 200` 条且 `< 2 MiB` 的分片推送与 `limit=500` 分页拉取；`commands/mod.rs` 解密后强校验 `item.id == row.id` 与 `folder.id == row.id`，且以明文 `deleted_at` 为权威删除态。`list --json` 脱敏及改密/设备管理命令留待后续功能补充。

---

## 3. 文档一致性同步情况（对应审计报告 §3）

- [docs/API_SPEC.md](file:///Users/apple/orca/workspaces/zerovault/core-backend/docs/API_SPEC.md)：同步全量 JSON 非 2xx 错误表、WS 禁用 `?token=` 并升级首帧 JSON 认证及 Close Code (`4001/4003/4008/4029`)、`GET /vault/sync` `limit`/`has_more` 分页契约、`ZV_TRUSTED_PROXIES`、`rotate-password`/`vault/ws` 限流、反代 HSTS/CSP 建议与 `devices.last_seen_at` 说明。
- [docs/CRYPTO_SPEC.md](file:///Users/apple/orca/workspaces/zerovault/core-backend/docs/CRYPTO_SPEC.md)：更新 `argon2/zeroize`、`canonicalize_email` 严格校验、收紧后的 KDF 成本与乘积上限、`encrypt_with_nonce` 门控与 CLI `session.enc` `user_id` AAD。
- [docs/ARCHITECTURE.md](file:///Users/apple/orca/workspaces/zerovault/core-backend/docs/ARCHITECTURE.md)：如实标注 `zv-wasm` 21 个导出中 3 个原始字符串接口（`totp_parse_uri`、`totp_build_uri`、`import_csv`）及特殊入参/出参结构，更新 PSL/URI 安全边界、服务端 JSON 中间件及 CLI 防护边界。
- [README.md](file:///Users/apple/orca/workspaces/zerovault/core-backend/README.md)：同步 Docker/CLI 安全选项、环境变量及审计文档链接。

---

## 4. Stage 2 前端（Web PWA / 扩展 / 桌面端）联调重要变更摘要

1. **`zv-wasm` 21 个导出零破坏**：所有导出函数名、参数格式与返回 JSON 结构（含 `totp_parse_uri`、`totp_build_uri`、`import_csv`、`generate_password`、`generate_passphrase`、`prepare_recovery_complete`）保持原样，请直接运行 `./scripts/build-wasm.sh` 使用最新安全加固后的 `packages/zv-wasm-pkg`。
2. **WebSocket 认证协议升级（必须适配）**：`GET /api/v1/vault/ws` **已禁止 `?token=`**（返回 `400 QUERY_TOKEN_FORBIDDEN`）。浏览器端请在连接建立后 5 秒内发送首帧文本 `{ "type": "auth", "access_token": "<jwt>" }`，等待 `{ "type": "auth_ok" }`；收到 Close `4001` 时需刷新 JWT 后重连，收到 `4003` 时触发已撤销登出/锁定。
3. **非 2xx 错误响应全量 JSON 化**：所有 400/401/403/404/405/413/415/429/500/503 错误均统一返回 `{ "error": { "code", "message" } }`，前端可安全统一执行 `await resp.json()`。
4. **增量拉取支持分页**：`GET /api/v1/vault/sync` 新增可选参数 `limit`（`1..=1000`）与响应布尔字段 `has_more`（不传 `limit` 时默认全量返回且 `has_more: false`，向后兼容现有调用）。
