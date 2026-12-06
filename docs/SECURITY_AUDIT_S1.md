# ZeroVault Stage 1 独立密码学与安全审计报告

## 1. 审计结论总览

- **审计对象**：ZeroVault Stage 1 底座（`crates/zv-core`、`crates/zv-wasm`、`crates/zv-server`、`crates/zv-cli`、`Dockerfile`、`docker-compose.yml`、`scripts/build-wasm.sh`、`docs/{CRYPTO_SPEC,API_SPEC,ARCHITECTURE}.md`）
- **基准分支与提交**：`XiShi/security-audit-s1`（基于 `XiShi/core-backend` `25d5eec`）
- **只读验证核查结果**：
  - `cargo test --workspace`：全量 17 项测试全部通过（`zv-core` 12 项含 `v1.json` 黄金向量校验、`zv-server` 3 项、`zv-wasm` 1 项、`zv-cli` 1 项端到端测试；0 failed / 0 ignored）。
  - `cargo clippy --workspace --all-targets`：零警告通过。
  - `cargo check --target wasm32-unknown-unknown -p zv-wasm`：编译通过。
  - `grep -rn "unsafe " crates/`：源码中零 `unsafe` 块。
  - 依赖特性核实：`chacha20poly1305 v0.10.1` 自动启用 `zeroize` 与 `chacha20/zeroize`；`password-hash v0.5.0` 的 `Output::eq` 使用 `subtle::ConstantTimeEq`；**但 `argon2 v0.5.3` 未启用可选 `"zeroize"` feature**；`tower-http v0.6.11` 的 `DefaultMakeSpan` 在 `DEBUG` 级别记录完整 `uri = %request.uri()`（含 query string）。
  - 工具限制说明：本机未安装 `cargo-audit`，未运行 RustSec 自动 CVE 扫描。
- **总体评级**：**有条件通过（需先修复 P0 与关键 P1 后，方可进入公网生产部署及 Stage 2 浏览器扩展自动填充联调）**
  - **核心评价**：密码学协议底座（Argon2id 生产下限防降级、HKDF-SHA256 显式域分离、XChaCha20-Poly1305 192-bit 随机 Nonce、强类型 AAD 绑定、Crockford Base32 16-bit 校验和恢复码、服务端二次加盐 Argon2id 存储、Refresh Token 轮换重放吊销、SQLite `(user_id, id)` 跨用户 IDOR 隔离）设计扎实；主要安全隐患集中在 **CLI 秘密隔离与本地文件/参数安全**、**服务端防账号枚举 Oracle / 会话即时吊销 / 异步线程阻塞 DoS**，以及 **URI 自动填充安全边界**。

### 严重级别统计表

| 严重级别 | 数量 | 编号清单 | 处置要求 |
| :--- | :---: | :--- | :--- |
| **P0（严重 / 阻断发布）** | **1** | `AUD-01` | 立即修复，否则禁止发布 CLI |
| **P1（高危 / 优先修复）** | **9** | `AUD-02` ~ `AUD-10` | Stage 2 联调及公网生产上线前必须修复 |
| **P2（中危 / 生产加固）** | **11** | `AUD-11` ~ `AUD-21` | 纳入生产加固里程碑按波次修复 |
| **Info（信息与工程建议）** | **4** | `AUD-22` ~ `AUD-25` | 协议演进与易用性/纵深防御优化 |
| **合计** | **25** | `AUD-01` ~ `AUD-25` | — |

---

## 2. 发现详情

### `AUD-01` [P0] `zv env run` 向子进程泄露 `ZV_SESSION` / `ZV_MASTER_PASSWORD` 且未过滤危险环境变量注入

- **影响面**：`crates/zv-cli`（所有通过 `zv env run` 注入单个条目凭据运行子命令的场景）
- **精确证据**：
  - `crates/zv-cli/src/commands/tools.rs:192-233`（`Command::new(&args.command[0])` 继承全部父进程环境变量，未调用 `env_remove` 剥离 `ZV_SESSION` 与 `ZV_MASTER_PASSWORD`）
  - `crates/zv-cli/src/commands/tools.rs:203-207, 227-229`（无过滤直接将 `ApiKey.env` 及所有 `custom_fields` 注入子进程 `cmd.env(...)`）
- **攻击 / 故障场景**：
  1. 用户通过 `export ZV_SESSION=...` 或 `ZV_MASTER_PASSWORD=...` 解锁后，执行 `zv env run --item <单条API密钥> -- <第三方脚本/构建工具>`，仅打算授权该条目中的特定环境变量；然而子进程直接从环境中读取 `ZV_SESSION` 或 `ZV_MASTER_PASSWORD`，结合同用户可读的 `session.enc` / `vault.db` 即可解封 `VaultKey`，越权解密整个密码库所有凭据。
  2. 若条目（尤其是从外部 Bitwarden JSON / CSV 导入或协作共享的条目）包含名为 `LD_PRELOAD`、`DYLD_INSERT_LIBRARIES`、`NODE_OPTIONS`、`PYTHONPATH`、`PATH` 等字段，无校验地写入 `cmd.env(&cf.name, &cf.value)` 会直接劫持子进程动态库加载或解释器执行任意代码。
- **最小精确修复方案**：
  1. 在 `cmd_env_run` 构造 `Command` 后立即剥离敏感父环境变量：
     ```rust
     cmd.env_remove(crate::session::ENV_SESSION_KEY)
        .env_remove(crate::commands::ENV_MASTER_PASSWORD);
     ```
  2. 对待注入变量名执行严格校验：仅允许合法 POSIX 标识符 `^[A-Za-z_][A-Za-z0-9_]*$`，并黑名单拒绝危险注入变量（`LD_*`、`DYLD_*`、`PATH`、`IFS`、`NODE_OPTIONS`、`PYTHONPATH`、`RUBYOPT`、`PERL5OPT`、`BASH_ENV`、`ENV`、`ZV_*`），除非显式传入高危允许开关；同时默认不再静默将任意 `custom_fields` 注入环境变量（或仅注入标记为 env 且通过校验的字段）。

---

### `AUD-02` [P1] 服务端 `login` / `recover/challenge` / `recover/complete` 存在 `400 INVALID_VERIFIER` vs `401` 确定性账号枚举 Oracle

- **影响面**：`crates/zv-server`（完全击穿 `prelogin` 确定性伪 Salt 与 `verify_dummy` 耗时对齐保护）
- **精确证据**：
  - `crates/zv-server/src/routes/auth.rs:259-275`（`login`）
  - `crates/zv-server/src/routes/auth.rs:473-489`（`recover_challenge`）
  - `crates/zv-server/src/routes/auth.rs:523-539`（`recover_complete`）
  - `crates/zv-server/src/auth/verifier.rs:72-86`（`verify_verifier` 遇到非 32 字节或非法 Base64url 凭证时返回 `Err(400 INVALID_VERIFIER)`；而 `verify_dummy` 静默忽略解码错误并返回，路由随即返回 `401 INVALID_CREDENTIALS` / `401 INVALID_RECOVERY_CREDENTIALS`）
- **攻击 / 故障场景**：
  - 攻击者向 `POST /api/v1/auth/login`（或 `/recover/challenge`、`/recover/complete`）发送任意格式非法的凭证（例如 `{"email":"victim@example.com","auth_verifier":"bad"}`）：
    - 若邮箱**已注册**，命中 `find_user_by_email` 后调用 `verify_verifier`，直接返回 HTTP `400 INVALID_VERIFIER`；
    - 若邮箱**未注册**，进入 `verify_dummy` 跳过 Argon2id 计算直接返回 HTTP `401 INVALID_CREDENTIALS`。
  - 单次请求即可 100% 精准判定任意邮箱是否注册，且无需付出服务端 Argon2id 算力成本。
- **最小精确修复方案**：
  - 在 `login`、`recover_challenge`、`recover_complete` 三个处理函数中，**先于 `find_user_by_email` 查库之前**统一调用格式校验：
    ```rust
    ServerVerifier::decode_verifier_bytes(&req.auth_verifier)?;
    ```
    （恢复接口校验 `&req.recovery_auth_verifier`），确保格式错误在查库前统一返回 `400 INVALID_VERIFIER`，消除存在性与否的状态码及耗时差异。

---

### `AUD-03` [P1] 踢出设备、登出、改密、恢复与 Refresh 重放撤销均未断开活跃 WebSocket 连接，且 WS 连接后永不复核吊销与过期

- **影响面**：`crates/zv-server`（违反 `docs/API_SPEC.md:17` “登出、踢出设备、改密、恢复、Refresh 重放撤销均立即生效”的安全契约）
- **精确证据**：
  - `crates/zv-server/src/ws.rs:20-72`（`WsHub` 仅维护 `HashMap<Uuid, broadcast::Sender<String>>` 按 `user_id` 广播，未按 `(user_id, device_id)` 跟踪活跃连接关闭句柄）
  - `crates/zv-server/src/routes/vault.rs:115-144`（`ws_handler` 仅在握手前校验一次 JWT 与设备状态，`handle_ws_socket` 建立后永不复查 `device.revoked` 或 `exp`）
  - `crates/zv-server/src/routes/auth.rs:359-388, 434-447, 549-561` 与 `crates/zv-server/src/routes/devices.rs:62-69`（撤销设备、重放吊销、改密、恢复均未通知 `WsHub` 断连）
- **攻击 / 故障场景**：
  - 被盗设备或已登出设备在吊销前建立 `/api/v1/vault/ws` 长连接后，即使用户已踢出该设备、修改主密码、使用恢复码重置或触发 Refresh Token 重放撤销，甚至 Access JWT 已过期数日，该设备仍永久保持连接并持续接收 `{ "type": "vault_updated", "revision", "source_device_id" }` 推送，泄露用户活跃时间线、同步频次与新增活跃设备 ID。
- **最小精确修复方案**：
  1. 在 `WsHub` 中为每个 `(user_id, device_id)` 注册可取消信号（如 `tokio::sync::watch` 或 `oneshot` 列表），提供 `disconnect_device(user_id, device_id)`、`disconnect_other_devices(user_id, keep_device_id)` 与 `disconnect_user(user_id)`。
  2. 在 `logout`、`devices::revoke_device`、`refresh`（`Reused` 分支）、`rotate_password`、`recover_complete` 成功后立即触发对应 `WsHub::disconnect_*`。
  3. 在 `handle_ws_socket` 的 `select!` 循环中监听 JWT 到期计时器及周期性 Ping/Pong 心跳，超时或到期即主动关闭连接。

---

### `AUD-04` [P1] WebSocket 通过 `?token=<access_token>` 查询参数传输 JWT，存在日志、代理与浏览器历史泄露面

- **影响面**：`crates/zv-server`、Stage 2 Web PWA / 浏览器扩展
- **精确证据**：
  - `crates/zv-server/src/routes/vault.rs:92-117`（`WsAuthQuery { token: Option<String> }` 从 URL query 提取 Access JWT）
  - `crates/zv-server/src/routes/mod.rs:62`（全局挂载默认 `TraceLayer::new_for_http()`）；已核实依赖源码 `tower-http v0.6.11` `src/trace/make_span.rs:88-98` 默认 `DefaultMakeSpan` 直接将完整 `uri = %request.uri()`（含 query string）写入 span
- **攻击 / 故障场景**：
  - 浏览器端按 `API_SPEC.md:293` 传入 `?token=<access_token>` 建立 WebSocket 连接时，反向代理（Nginx/Caddy/ALB/CDN）access log、浏览器调试日志或服务端开启 `RUST_LOG=tower_http=debug` 时均会明文记录有效期 900 秒的完整 Access JWT；窃取该日志者可直接以该设备身份拉取全部密文、推送覆盖/删除同步记录或读取设备列表。
- **最小精确修复方案**：
  1. **短期止血**：替换 `TraceLayer::new_for_http()` 为自定义 `MakeSpan`，仅记录 `request.uri().path()` 严禁打印 query string；在部署指南中配置反代脱敏或关闭 `/api/v1/vault/ws` query 日志。
  2. **中期协议升级**：将 `?token=` 替换为**短效单次消费 WS Ticket**（先通过 `Authorization: Bearer` 调用 `POST /api/v1/vault/ws-ticket` 换取 30 秒 TTL、单次消费即失效的随机不透明票据，且仅限 WS 握手使用，不可访问任何其他 API），并在 `ws_handler` 中增加 `Origin` 校验。

---

### `AUD-05` [P1] 服务端在 Tokio 异步工作线程同步执行 Argon2id（`rotate-password` 无限流），且 `RateLimiter` 无上限全表扫描易引发 DoS

- **影响面**：`crates/zv-server` 全服可用性
- **精确证据**：
  - `crates/zv-server/src/routes/auth.rs:171-174`（`register` 连续 2 次同步 `hash_verifier`）、`260, 269`（`login`）、`405-448`（`rotate_password` **完全未调用 `rate_limiter`** 且同步执行 1 次 `verify_verifier` + 1 次 `hash_verifier`）、`474, 483`（`recover_challenge`）、`524, 533, 548`（`recover_complete` 同步执行 2 次 Argon2id）
  - `crates/zv-server/src/auth/verifier.rs:61-86`（`ServerVerifier` 直接在调用线程同步运行 `Argon2id(19_456 KiB, t=2, p=1)`）
  - `crates/zv-server/src/ratelimit.rs:18, 33-46`（全局单一 `std::sync::Mutex<HashMap<String, WindowEntry>>`，超过 10,000 桶后每次请求持锁全表 `retain` 扫描且无硬容量上限）
- **攻击 / 故障场景**：
  1. 任意已认证攻击者高频并发调用 `POST /api/v1/auth/rotate-password`（完全不受限流），或数个来源并发打 `/register`/`/login`，每次同步占用 Tokio 异步执行线程数十毫秒（每次分配 19 MiB），迅速阻塞全部 Tokio worker，致使全站 `/health`、`/vault/sync`、WS 消息全面假死及内存飙升。
  2. 攻击者使用大量随机邮箱并发请求 `prelogin`/`login`，在 60 秒窗口内向 `RateLimiter.buckets` 塞入 >10,000 个活跃桶，此后每次请求均持全局锁扫描全表且无法驱逐未过期桶，造成锁争用与 OOM 风险。
- **最小精确修复方案**：
  1. 将 `ServerVerifier::hash_verifier` 与 `verify_verifier`（及 `verify_dummy`）包装在 `tokio::task::spawn_blocking` 中执行，并由有界 `tokio::sync::Semaphore`（例如上限 `2 * num_cpus`）限制并发 Argon2id 内存与 CPU 峰值，超时返回 `503 SERVICE_UNAVAILABLE`。
  2. 为 `rotate_password`（按 `user_id` + IP）与 `ws_handler` 补齐速率限制。
  3. 为 `RateLimiter` 设置硬最大容量（如 50,000 桶）并采用时间驱逐/LRU 或分片结构，避免单一全局锁上的 $O(N)$ 全表扫描。

---

### `AUD-06` [P1] `uri.rs` 自动填充匹配引擎存在 Scheme 降级混淆、公共后缀表残缺与 IPv6 方括号解析漏洞

- **影响面**：`crates/zv-core`、`crates/zv-wasm`（直接影响 Stage 2 浏览器扩展 `find_matching_items` / `match_uri` 自动填充安全）
- **精确证据**：
  - `crates/zv-core/src/uri.rs:13-18`（仅内置 34 个两级公共后缀）
  - `crates/zv-core/src/uri.rs:32-37`（`normalized_host_and_port` 丢弃 `url.scheme()`）
  - `crates/zv-core/src/uri.rs:40-56`（`extract_registrable_domain` 调用 `clean.parse::<IpAddr>()` 未剥离 `url.host_str()` 返回的 IPv6 `[` `]` 方括号）
  - `crates/zv-core/src/uri.rs:70-87`（`Host` 与默认 `Domain` 模式均未校验传输协议安全级别）
- **攻击 / 故障场景**：
  1. **HTTP 明文降级填充**：用户保存 `https://bank.com`，遭遇同局域网 MITM 跳转或访问 `http://bank.com`（甚至 `http://bank.com:443`）时，默认 `Domain`（与 `Host`）模式均返回 `matched = true`，导致扩展向明文 HTTP 页面自动填充 HTTPS 密码。
  2. **多租户共享后缀跨站钓鱼**：缺失 `github.io`、`pages.dev`、`vercel.app`、`netlify.app`、`herokuapp.com`、`amazonaws.com`、`azurewebsites.net`、`appspot.com` 及诸多国家二级域名（`gov.au`、`ac.cn`、`co.id`、`com.my`、`com.vn`、`com.tr`、`co.il` 等）。保存 `corp.github.io` 后，攻击者在 `evil.github.io` 即可在默认 `Domain` 模式下命中自动填充。
  3. **IPv4-mapped IPv6 跨主机误匹配**：`Url::parse("https://[::ffff:192.0.2.1]/")` 返回 `host_str() = Some("[::ffff:192.0.2.1]")`，因含方括号 `parse::<IpAddr>()` 失败，回退为按 `.` 切分末尾两段得出 `"2.1]"`，使 `https://[::ffff:192.0.2.1]/` 与 `https://[::ffff:10.0.2.1]/` 被误判为同域匹配。
- **最小精确修复方案**：
  1. 在 `Domain` 与 `Host` 匹配中强制校验协议安全约束：保存条目为 `https`（含无 scheme 默认解析为 `https`）时，**拒绝匹配明文 `http` / `ftp` / `ws` / `javascript` / `data` 目标**（仅允许 `https -> https`，或 `http -> http/https`）；非 HTTP(S) scheme 不得进入域名匹配。
  2. 接入完整标准 Public Suffix List（如 `psl` / `publicsuffix` crate，覆盖 ICANN + Private 多租户公共后缀）。
  3. 使用 `url.host()` 枚举（`Host::Ipv4` / `Host::Ipv6` / `Host::Domain`）或在 `extract_registrable_domain` 剥离 `[` `]` 后再执行 `IpAddr` 解析。

---

### `AUD-07` [P1] CLI 切换账号登录/注册未清理旧账号本地缓存与 `session.enc`，且 `session.enc` AAD 未绑定 `user_id`

- **影响面**：`crates/zv-cli`（同机同目录切换登录其他账号或重新注册场景）
- **精确证据**：
  - `crates/zv-cli/src/commands/auth.rs:39-51, 92-104`（`cmd_register` 与 `cmd_login` 直接调用 `store.save_account(&account)` 覆盖 `account` 表，未清除旧 `session.enc`，未检查 `user_id` 变更，未清理 `local_records`）
  - `crates/zv-cli/src/session.rs:24-28, 34-36`（`SessionFilePayload` 与 `session_aad(exp)` 仅绑定 `exp`，未绑定 `user_id`）
  - `crates/zv-cli/src/store.rs:167-201`
- **攻击 / 故障场景**：
  - 在同一 `ZV_DATA_DIR` 下用户先登录并解锁账号 A（终端设置 `ZV_SESSION`），随后登录或注册切换为账号 B：
    1. 因为 `session.enc` 未被清除且 AAD 未绑定 `user_id`，后续操作继续从 `session.enc` 解出**账号 A 的 `VaultKey`**；若此时新增条目并用账号 A 的 `VaultKey`（却绑定账号 B 的 `user_id` AAD）加密，该记录将无法被账号 B 的真实主密码解密；
    2. `local_records` 仍残留账号 A 的历史密文与 `dirty=1` 队列，执行 `zv sync` 会把账号 A 的旧密文同步进账号 B 云端，并在本地解密时因 AAD `user_id` 不匹配整体失败。
- **最小精确修复方案**：
  1. 将 `user_id: Uuid` 加入 `SessionFilePayload` 与 `session_aad(user_id, exp)`（`zv:v1|cli-session|u:{user_id}|exp:{exp}`），并在 `load_vault_key_from_session` 验证与当前 `account.user_id` 一致。
  2. 在 `cmd_login`、`cmd_register` 写入新账户前始终调用 `clear_session(data_dir)`；若既有 `account.user_id != new.user_id`，在事务内清空 `local_records`（若存在未同步 `dirty=1` 记录，默认中止并提示需先同步或传 `--force` 确认丢弃）。

---

### `AUD-08` [P1] CLI 明文导出与 `session.enc` 存在 `0644 -> 0600` 权限竞态窗口，且 `export_bitwarden_json` 漏过滤已软删除条目

- **影响面**：`crates/zv-cli`、`crates/zv-core`、`crates/zv-wasm`
- **精确证据**：
  - `crates/zv-cli/src/commands/tools.rs:186-187`（先 `fs::write(&args.file, output)` 以默认 umask 落盘明文 Bitwarden JSON，写完后才调用 `set_file_permissions_0600`）
  - `crates/zv-cli/src/session.rs:67-74`（`OpenOptions::new().create(true).write(true).truncate(true).open(&path)` 先建文件并写入后才调 `set_file_permissions_0600`）
  - `crates/zv-core/src/transfer/bitwarden.rs:196-207`（第 199 行 `folders` 过滤了 `f.deleted_at.is_none()`，但第 207 行 `items` 遍历未过滤已软删除条目）
- **攻击 / 故障场景**：
  1. 在多用户主机执行 `zv export --format bitwarden /tmp/bw.json` 或 `zv unlock` 时，文件短暂以 `0644` 权限存在；同机低权限进程在写入与 `chmod` 间隙打开文件句柄后，即便随后改回 `0600` 仍可读出全量明文密码或会话密文；若路径存在既有符号链接亦可能被诱导覆写目标文件。
  2. 用户软删除旧凭据后导出 Bitwarden JSON，误以为导出仅含有效条目，实际回收站中的明文密码、SSH 私钥与历史密码被一并明文落盘。
- **最小精确修复方案**：
  1. 在 Unix 下实现统一原子安全写 helper：使用 `OpenOptionsExt::mode(0o600)` 配合同目录临时文件 `create_new(true)` 写入、`sync_all()` 后原子 `rename`（且拒绝符号链接），彻底消除权限竞态。
  2. 在 `crates/zv-core/src/transfer/bitwarden.rs:207` 默认过滤 `.filter(|item| item.deleted_at.is_none())`（如需导出回收站应作为显式可选项），并在 CLI 执行 `--format bitwarden` 明文导出时向 `stderr` 输出明确安全告警。

---

### `AUD-09` [P1] 服务端 SQLite 数据库文件未设置 `0600` 权限，开发模式持久化密钥存在本地泄露与 JWT 伪造风险

- **影响面**：`crates/zv-server`（本地开发及非容器裸机部署场景）
- **精确证据**：
  - `crates/zv-server/src/storage/sqlite.rs:24-46`（`SqliteStorage::open` 创建打开数据库及启用 WAL 后未限制父目录与 `db`/`-wal`/`-shm` 文件权限）
  - `crates/zv-server/src/storage/sqlite.rs:118-122`（`server_secrets` 表存明文 hex 密钥）
  - `crates/zv-server/src/config.rs:33`（未设 `ZV_ENV` 时默认 `Development`）；`crates/zv-server/src/state.rs:28-36, 62-72`（`Development` 自动生成并持久化 `jwt_secret`、`prelogin_pepper` 到 `server_secrets`）
- **攻击 / 故障场景**：
  - 在默认 `umask 022` 环境下直接运行 `zv-server`，`zerovault.db`、`-wal`、`-shm` 以 `0644` 权限创建。同机任何本地用户均可读取 `server_secrets.jwt_secret`，直接签发任意 `user_id` + 活跃 `device_id` 的 HS256 JWT 接管同步账户，并读取全部用户邮箱、PHC 哈希与密文记录。
- **最小精确修复方案**：
  - 在 `SqliteStorage::open`（`#[cfg(unix)]`）打开数据库并启用 WAL 后，立即对 `db_path`、`<db_path>-wal`、`<db_path>-shm` 强制收敛权限为 `0o600`（若已有文件权限宽于 `0600` 则发出 `tracing::warn!` 警告并收缩）；对非容器 `Development` 自动密钥可额外提示建议环境变量注入。

---

### `AUD-10` [P1] CLI 恢复码强制命令行传参及 `--password` 暴露于进程参数/历史记录，且 `ZV_MASTER_PASSWORD` 静默复用为备份密码

- **影响面**：`crates/zv-cli`
- **精确证据**：
  - `crates/zv-cli/src/cli.rs:353-354`（`RecoverArgs.recovery_key: String` 为必传 CLI 参数，无交互无回显输入方式）
  - `crates/zv-cli/src/cli.rs:71, 85, 101, 156, 163, 174-175, 185-186, 200, 212, 224-225, 232-233, 239, 250, 287, 303, 305, 322, 324, 344, 356`（全部敏感凭证均提供或强制命令行明文参数）
  - `crates/zv-cli/src/commands/tools.rs:120-125, 177-182` 与 `crates/zv-cli/src/commands/mod.rs:23-39`（`export`/`import` `.zvbak` 调用 `obtain_password`，当环境存在 `ZV_MASTER_PASSWORD` 时直接跳过提示并将其当作备份密码）
- **攻击 / 故障场景**：
  1. 用户执行 `zv recover` 被迫将 256-bit 恢复码作为命令行参数明文传入，直接留在 `ps aux`、`/proc/<pid>/cmdline` 及 Shell 历史文件，任何人获得该恢复码即可永久解锁并重置账户密码。
  2. 当终端设置了 `ZV_MASTER_PASSWORD` 时，执行 `zv export --format zerovault bak.zvbak` 未传 `--backup-password`，CLI 静默用主密码加密备份文件；执行 `zv import --from zerovault` 导入他人或独立密码加密的 `.zvbak` 时亦无法弹出提示而直接拿 `ZV_MASTER_PASSWORD` 解密失败。
- **最小精确修复方案**：
  1. 将 `RecoverArgs.recovery_key` 改为 `Option<String>`，缺省时通过 `rpassword::prompt_password` 交互输入；对命令行明文秘密参数增加 `--password-stdin` / `--password-file`（与 `ZV_BACKUP_PASSWORD`）并在使用 CLI 明文 flag 时向 stderr 输出警告。
  2. 将 `obtain_password` 拆分为主密码读取与独立 `obtain_backup_password`（严禁静默回退 `ZV_MASTER_PASSWORD`）。
  3. `cmd_unlock` 非 `--raw` 引导建议改为 `eval "$(zv unlock --export)"`（或输出仅通过环境变量传递方式），防止用户手敲 `export ZV_SESSION=...` 落入 Shell 历史。

---

### `AUD-11` [P2] 密码学与服务端内存零化（`Zeroize`）及 `Debug` 脱敏覆盖缺口

- **影响面**：`Cargo.toml`、`crates/zv-core`、`crates/zv-server`
- **精确证据**：
  - `Cargo.toml:19`：`argon2 = { version = "0.5", features = ["std"] }` 未启用 `"zeroize"` feature（经核实 `argon2 v0.5.3` `src/lib.rs:322, 501` 与 `src/block.rs:151` 仅在开启 `zeroize` feature 时擦除 $H_0$ `initial_hash` 与 64 MiB 工作内存 `Block`）
  - `crates/zv-core/src/crypto/protocol.rs:17-63`：`RegistrationOutput`（含 `recovery_key_formatted` 明文）、`LoginMaterial`（含 `auth_verifier`）、`RegistrationBundle`、`PasswordRotationPayload`、`RecoveryResetPayload` 均 `#[derive(Debug)]` 未脱敏且未 `ZeroizeOnDrop`
  - `crates/zv-core/src/crypto/recovery.rs:43, 59, 78, 96`：`format_recovery_key` 的 `chars: Vec<char>`、`out: String` 及 `parse_recovery_key` 的 `filtered_all: Vec<u8>` 未包 `Zeroizing`；第 43 行错误消息回显非法输入字符
  - `crates/zv-core/src/crypto/keys.rs:32, 37, 71-73`：7 个核心密钥均 derive `Clone`，`from_bytes([u8; 32])` 按值传参在 `kdf.rs:180` / `hkdf.rs:30-31` 产生未擦除临时栈拷贝，`to_base64url()` 返回普通 `String`
  - `crates/zv-core/src/totp.rs:37-40, 76, 105`：`TotpConfig` 明文 `Debug` 泄露 `secret_b32` 且未 `ZeroizeOnDrop`；`cleaned: String` 与 `hmac_digest` 返回 `Vec<u8>` 未零化
  - `crates/zv-server/src/config.rs:14-28`：`ServerConfig` `#[derive(Debug)]` 明文打印 `jwt_secret` 与 `prelogin_pepper`；`crates/zv-server/src/state.rs:19` `prelogin_pepper` 未包裹 `Zeroizing`
- **攻击 / 故障场景**：进程核心转储、日志误打印 `{:?}` 或内存残留扫面可提取 Argon2 工作块中间状态、恢复码字符串、TOTP 共享密钥或服务端全局 Pepper/JWT 密钥。
- **最小精确修复方案**：
  - 在 `Cargo.toml:19` 启用 `argon2 = { version = "0.5", features = ["std", "zeroize"] }`；
  - 为 `RegistrationOutput`、`LoginMaterial`、`TotpConfig`、`ServerConfig` 手动实现脱敏 `Debug` 并对敏感字段加 `ZeroizeOnDrop`/`Zeroizing`；
  - `recovery.rs` 内部缓冲全部用 `Zeroizing` 包裹并移除第 43 行字符回显；`hmac_digest` 返回 `Zeroizing<Vec<u8>>`；评估移除非必要密钥 `Clone`。

---

### `AUD-12` [P2] `KdfPolicy::Production` 允许高达 `1 GiB × 20` 迭代组合，恶意 `prelogin` 或 `.zvbak` 可触发 WASM OOM 崩溃

- **影响面**：`crates/zv-core`、`crates/zv-wasm`、`crates/zv-cli`
- **精确证据**：`crates/zv-core/src/crypto/kdf.rs:14-19, 71-90`（`PROD_MAX_M_COST_KIB = 1_048_576` 即 1 GiB，`PROD_MAX_T_COST = 20`，`PROD_MAX_P_COST = 4`，且未约束 `m_cost_kib * t_cost` 总工作量）
- **攻击 / 故障场景**：被劫持或恶意服务端返回 `m_cost_kib = 1_048_576, t_cost = 20, p_cost = 4` 的 `prelogin` 响应，或用户导入恶意 `.zvbak` 文件时，`KdfPolicy::Production` 校验放行；在浏览器 WASM（尤其移动设备或 32-bit 线性内存空间）直接触发内存分配失败/panic，导致整个 WASM 实例 poisoned 不可用，桌面 CLI 亦长时间卡死。
- **最小精确修复方案**：将生产参数上限收紧至合理安全区间（例如 `m_cost_kib <= 262_144`（256 MiB）、`t_cost <= 10`，且增加乘积校验 `u64::from(m_cost_kib) * u64::from(t_cost) <= 1_048_576`），并在 `zv-wasm` 为浏览器环境提供更安全的内存阈值提示。

---

### `AUD-13` [P2] WASM 边界密钥以不可变 JS 字符串高频跨边界传递，且 `audit_vault` 存在整数溢出致 WASM 实例 poisoned 风险

- **影响面**：`crates/zv-wasm`、`crates/zv-core/src/audit.rs`
- **精确证据**：
  - `crates/zv-wasm/src/lib.rs:61-293`（`vault_key_b64`、`master_password`、`wrap_key_b64`、`recovery_key` 均作为普通 JSON `String` 跨 JS/WASM 边界传递，Rust 侧亦未包裹 `Zeroizing`）
  - `crates/zv-core/src/audit.rs:175, 218, 251-257`（`current_year * 12 + current_month as i32`、`y * 12 + m as i32` 及 `penalty` 累加均采用非饱和算术）
- **攻击 / 故障场景**：
  1. 每次加密/解密记录都往返传递原始 `vault_key_b64`，导致 `VaultKey` 作为不可变 JS 字符串滞留浏览器 JS 引擎 GC 堆，用户锁定后无法物理清除。
  2. 若条目包含极大 `exp_year`（如 `"999999999"`）或调用 `audit_vault` 传入极端 `current_year = i32::MAX`，调试/溢出检查构建下 `y * 12` 直接 panic，触发 WASM `unreachable` trap 永久破坏 WASM 实例状态；release 构建下回绕误判卡状态。
- **最小精确修复方案**：
  1. 在 `audit.rs` 校验 `exp_year`（如 `1900..=9999`）与 `current_month`（`1..=12`），所有计算改用 `saturating_mul` / `saturating_add`。
  2. 在 `zv-wasm` 为输入敏感字符串启用 `Zeroizing<String>`，并在 Stage 2 设计有状态 `VaultSession` handle（驻留专用 Web Worker WASM 内存），锁定即销毁对象触发 `ZeroizeOnDrop`，避免 JS 长期持有原始 `vault_key_b64`。

---

### `AUD-14` [P2] 服务端同步、存储与 WebSocket 缺少细粒度配额与历史数据清理机制

- **影响面**：`crates/zv-server`
- **精确证据**：
  - `crates/zv-server/src/routes/auth.rs:41-67` 与 `crates/zv-server/src/storage/sqlite.rs:169-201`（`validate_envelope` 仅检查 `ct.len() >= 16` 无上限；封装 32B `VaultKey` 的信封合法 `ct` 固定为 48B 却允许塞入 ~4 MiB 垃圾；单条 sync 记录亦无大小限制）
  - `crates/zv-server/src/storage/sqlite.rs:673-728`（`pull_sync` 无 `LIMIT` 分页一次全量读入内存，且读取 `current_revision` 与读取 `vault_records` 未包在同一只读事务内）
  - `crates/zv-server/src/storage/sqlite.rs:98-103, 553-558`（`used_refresh_tokens` 只增不删，随时间无限膨胀）
  - `crates/zv-server/src/ws.rs:20-72` 与 `crates/zv-server/src/routes/vault.rs:99-144`（无单用户/全局 WS 连接数上限，若用户断开后不再产生 `vault_updated`，`WsHub.channels` 中空 `Sender` 不会被清理）
- **攻击 / 故障场景**：大库同步一次性拉取全部记录易引发 OOM；恶意用户注册时塞入接近 4 MiB 的无意义 wrapped key；高并发打开数万空闲 WS 连接耗尽文件描述符与内存；未来切换非单锁存储后端时 `pull_sync` 两次独立查询可能读到不一致的 `latest_revision`。
- **最小精确修复方案**：
  1. 严格限制 `master_wrapped_vault_key` / `recovery_wrapped_vault_key` 解码后 `ct.len() == 48`（32B key + 16B tag）；单条 sync `ct` 上限设合理阈值（如 `256 KiB`）。
  2. `pull_sync` 统一置于 `TransactionBehavior::Deferred` 只读事务，规划增量分页（`limit` + `has_more`）。
  3. 增加周期清理过期的 `used_refresh_tokens` 与过期已吊销设备；为 `WsHub` 增加单用户/全局连接限额并在 socket 退出时清理空通道。

---

### `AUD-15` [P2] `ClientIp` 在反向代理后退化为单一内网 IP，易引发全站共享限流桶拒绝服务

- **影响面**：`crates/zv-server`（Nginx / Caddy / ALB / Cloudflare 反向代理生产部署）
- **精确证据**：`crates/zv-server/src/routes/auth.rs:24-35`（`ClientIp` 仅取 `ConnectInfo<SocketAddr>`，缺失时默认 `"127.0.0.1"`，无任何可信代理配置支持）
- **攻击 / 故障场景**：虽然不盲信未受控 `X-Forwarded-For` 成功防范了伪造 IP 绕过限流，但当服务置于反代后端时，所有用户连接的对端 TCP 地址都是同一个反代 IP，导致全站用户共用单个 IP 限流配额，任意少数请求即可触发全员 `429 RATE_LIMITED`。
- **最小精确修复方案**：增加显式配置项 `ZV_TRUSTED_PROXIES`（可信代理 CIDR 列表，默认空）。仅当 `ConnectInfo` 命中可信代理网段时，自右向左解析 `X-Forwarded-For` 跳过可信代理取首个客户端 IP；未配置时维持现有安全默认行为。

---

### `AUD-16` [P2] `rotate_password` / `recover_complete` 未校验新凭证与恢复凭证互异，且 `canonicalize_email` 校验过宽

- **影响面**：`crates/zv-server`、`crates/zv-core`
- **精确证据**：
  - `crates/zv-server/src/routes/auth.rs:162-167, 405-448, 513-561`（仅 `register` 检查 `auth_verifier != recovery_auth_verifier`；改密与恢复接口未验证新主凭证不等于既有恢复凭证）
  - `crates/zv-core/src/crypto/keys.rs:14-22`（`canonicalize_email` 仅检查 `!is_empty() && contains('@')`，允许 `"@"`、`"a@b@c"`、控制字符 `\r\n\0` 及超大字符串）
- **攻击 / 故障场景**：超长或含换行控制字符的畸形邮箱可污染结构化日志或放大限流键值；客户端异常时可将主认证凭证设为与恢复凭证相同，破坏 `API_SPEC.md:42` 域隔离与校验约定。
- **最小精确修复方案**：
  - 在 `canonicalize_email` 增加长度上限（`<= 254`）、禁止控制字符与内部空白、要求恰好一个 `@` 且本地部分 `1..=64`、域名部分非空且不以 `.` 起止；
  - 在 `rotate_password` 与 `recover_complete` 中调用 `verify_verifier` 确认 `new_auth_verifier` 不匹配 `user.recovery_auth_verifier_hash`。

---

### `AUD-17` [P2] 服务端非业务错误返回 `text/plain` 而非统一 JSON 错误体，且 WS 非法认证头错误码与文档不一致

- **影响面**：`crates/zv-server`、Stage 2 Web PWA / 扩展前端对接
- **精确证据**：
  - `crates/zv-server/src/routes/mod.rs:24-64`（使用 Axum 默认 `Json`/`Query`/`Path` 提取器及 `DefaultBodyLimit`，未配置统一 JSON 错误转换与 `fallback`）
  - `crates/zv-server/src/routes/vault.rs:105-115`（当 `Authorization` 头存在但非 `Bearer` 前缀时，`bearer` 变为 `None`，若同时无 `?token=` 则返回 `MISSING_TOKEN` 而非 `INVALID_AUTH_HEADER`；若同时有 `?token=` 则静默忽略非法 Header）
- **攻击 / 故障场景**：Stage 2 前端按 `API_SPEC.md:24-33` 对所有非 2xx 响应统一 `await resp.json()` 解析 `{ error: { code, message } }` 时，一旦发生 `413 Payload Too Large`、请求 JSON 缺字段 `422`、非法 UUID 路径或 `404`，将因服务端返回纯文本而触发前端解析异常。
- **最小精确修复方案**：实现自定义 `ApiJson<T>`、`ApiQuery<T>`、`ApiPath<T>` 提取器并将拒绝原因转为 `ApiError` JSON，同时添加 404/405 JSON `fallback` 及 413 响应拦截层；修复 `ws_handler` 对畸形 `Authorization` 头明确返回 `401 INVALID_AUTH_HEADER`。

---

### `AUD-18` [P2] CLI 对非回环明文 `http://` 无校验、未禁用 HTTP 重定向，且本地 SQLite 明文存 Token 与 `-wal`/`-shm` 缺 `0600`

- **影响面**：`crates/zv-cli`
- **精确证据**：
  - `crates/zv-cli/src/client.rs:120-132`（`reqwest::Client::builder()` 未禁用自动重定向且允许非回环明文 `http://`）
  - `crates/zv-cli/src/commands/auth.rs:19-23`（`cmd_init` 不警告或阻断非回环 `http://`）
  - `crates/zv-cli/src/store.rs:96-138`（在开启 `WAL` 前仅对 `vault.db` 调 `set_file_permissions_0600`，未显式对 `-wal`/`-shm` 设 `0600`；`account` 表直接明文存放 `access_token`、`refresh_token`）
- **攻击 / 故障场景**：误配 `http://` 远程地址会导致 `auth_verifier`、`recovery_auth_verifier`、会话 Token 与 `prelogin` 盐明文裸奔并遭受中间人劫持/降级；服务端恶意或误配 302 重定向亦可把 Bearer Token 转发至降级地址或第三方域名。
- **最小精确修复方案**：
  1. 在 `ApiClient::new` 与 `cmd_init` 中默认拒绝非回环（非 `localhost`/`127.0.0.1`/`[::1]`）的 `http://` URL，仅允许通过显式 `--allow-insecure-http` 放行并输出强烈 stderr 告警。
  2. 为 `reqwest::Client::builder()` 设置 `.redirect(reqwest::redirect::Policy::none())`。
  3. 启用 WAL 后一并收敛 `vault.db-wal` / `vault.db-shm` 权限至 `0600`（长期建议集成系统 Keychain 存储 `refresh_token`）。

---

### `AUD-19` [P2] TOTP URI 路径解码破坏 `+`/`&` 及导入导出边界缺失（无大小上限、外部 UUID 覆盖本地条目、CSV 裁剪密码空白）

- **影响面**：`crates/zv-core`（`totp.rs`、`transfer/`）、`crates/zv-wasm`、`crates/zv-cli`
- **精确证据**：
  - `crates/zv-core/src/totp.rs:176-180, 296`（用 `url::form_urlencoded::parse` 解析 URL path，导致 `alice+tag@example.com` 中的 `+` 变为空格、`AT&T:alice` 在 `&` 处被截断；`to_otpauth_uri` 未规范清洗 `secret_b32` 空白/`=`）
  - `crates/zv-core/src/transfer/zvbak.rs:60-65`、`bitwarden.rs:411-418`、`csv_import.rs:38-66`（无输入尺寸与条目上限限制）
  - `crates/zv-core/src/transfer/bitwarden.rs:424, 437-441` 与 `crates/zv-cli/src/commands/tools.rs:129-145`（导入 Bitwarden JSON 时直接沿用外部 `id` UUID，与本地既有记录冲突时会静默覆盖；`bitwarden.rs:360-375, 453-479` 中无 `service` 的 `ApiKey` 往返后丢失类型变为 `SecureNote`）
  - `crates/zv-core/src/transfer/csv_import.rs:10-22, 107`（`get_col` 对所有列统一 `.trim()`，削去密码首尾合法空格）
- **攻击 / 故障场景**：导入第三方大文件造成 WASM/CLI 内存耗尽；恶意或意外撞车 UUID 的 Bitwarden 导出文件覆盖现有密码库条目；包含前导/尾随空格的密码导入后失真失效；`+` 号邮箱账户 TOTP label 损坏。
- **最小精确修复方案**：
  1. `totp.rs` 改用 `percent_encoding::percent_decode_str` 解码 `otpauth://` path，并在 `to_otpauth_uri` 中清洗 `secret_b32` 与对 path label 编码。
  2. 为 `import_zvbak`、`import_bitwarden_json`、`import_csv` 增加输入大小与最大条数上限（如 32 MiB / 50,000 条）。
  3. `import_bitwarden_json` 默认为导入的文件夹与条目重新生成 `Uuid::new_v4()`（通过映射表重映射 `folder_id`），彻底隔离外部 ID 撞车覆盖；为 `ApiKey` 增加固定类型标识字段。
  4. `csv_import.rs` 对密码与正文列保留原始空白不裁剪。

---

### `AUD-20` [P2] `encrypt_with_nonce` 公开暴露且未加测试门控，`BackupPayload` AAD 未绑定文件头元数据与算法标识

- **影响面**：`crates/zv-core`
- **精确证据**：
  - `crates/zv-core/src/crypto/aead.rs:47-52, 72-81, 100-122`；`crates/zv-core/src/crypto/mod.rs:8-11`
  - `crates/zv-core/src/transfer/zvbak.rs:39-45, 81-88`
- **攻击 / 故障场景**：
  1. `encrypt_with_nonce` 直接作为公共 API 导出，若后续 Stage 2 原生代码误传入计数器或固定 Nonce，同一密钥下任意两次 Nonce 复用即破坏 XChaCha20 机密性并允许伪造 Poly1305 标签。
  2. `.zvbak` 的 `BackupPayload` AAD 仅绑定 `salt/m/t/p`，未绑定 `format`、`version`、`created_at`、`kdf.algorithm`、`kdf.version` 与 `envelope.alg`（虽解密端硬校验了版本与算法，但 `created_at` 可被静默篡改，且多版本/多算法演进时缺乏完整头认证）。
- **最小精确修复方案**：将 `encrypt_with_nonce` 加上 `#[cfg(any(test, feature = "deterministic-test-vectors"))]` 门控并标记危险性；v2 协议演进时将全部备份/信封头字段纳入 AAD 绑定（v1 保持与 `v1.json` 黄金向量向后兼容）。

---

### `AUD-21` [P2] Docker / Compose 生产模板含开发 CORS 源、缺少 `Cargo.lock` 锁定构建且运行时包含多余 `curl`

- **影响面**：`Dockerfile`、`docker-compose.yml`、`.gitignore`
- **精确证据**：
  - `docker-compose.yml:8-9`（默认将 `0.0.0.0:8080` 直接映射公网接口，易使明文 HTTP 裸露）
  - `docker-compose.yml:18`（生产编排默认 `ZV_CORS_ORIGINS:-http://localhost:5173,tauri://localhost` 含 Vite 本地开发源）
  - `.gitignore:4`（忽略 `Cargo.lock`）与 `Dockerfile:18`（未使用 `cargo build --locked`）
  - `Dockerfile:23-26`（运行时镜像安装 `curl`）
- **攻击 / 故障场景**：按默认 Compose 上线时默认放行 `http://localhost:5173` 跨域并暴露明文 HTTP 8080；缺少锁定 `Cargo.lock` 导致不同时间构建引入不同传递依赖版本，削弱供应链可复现审计；镜像内残留 `curl` 便于攻击者在漏洞利用后下载载荷。
- **最小精确修复方案**：将 `docker-compose.yml` 默认端口改为 `127.0.0.1:8080:8080`（强制前置 TLS 反代）并将 `ZV_CORS_ORIGINS` 默认值留空；入库 `Cargo.lock` 并在 `Dockerfile` 使用 `--locked` 构建；在 `zv-server` 增加内置 `--healthcheck` 探测参数以移除运行时 `curl`，并添加 `read_only: true`、`cap_drop: [ALL]`、`security_opt: [no-new-privileges:true]`。

---

### `AUD-22` [Info] `prelogin` 自定义 KDF 参数侧信道及缺失 HSTS / CSP 响应头建议

- **精确证据**：`crates/zv-server/src/routes/auth.rs:101-112`；`crates/zv-server/src/routes/mod.rs:46-61`
- **说明与建议**：
  1. 若用户注册时选用了非默认 `KdfParams`，`prelogin` 返回的 `kdf` 对象与未注册邮箱默认返回的 `KdfParams::default_production()` 存在差异，构成协议层存在性侧信道（可通过将客户端/服务端允许档位收束为单一或少量离散档位缓解）。
  2. 服务端已默认注入 `X-Content-Type-Options`、`X-Frame-Options`、`Cache-Control`、`Referrer-Policy`，生产前置 HTTPS 反代应补充 `Strict-Transport-Security: max-age=63072000; includeSubDomains` 与 `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'`。

---

### `AUD-23` [Info] CLI 同步未分片（>1000 条或 >4 MiB 失败）、`list --json` 全量输出明文且缺少改密/设备管理子命令

- **精确证据**：
  - `crates/zv-cli/src/commands/sync.rs:24-36`（一次性发送全部 `dirty_rows`，大批量导入后执行 `zv sync` 将直接命中服务端 `BATCH_TOO_LARGE` 或 `413`）
  - `crates/zv-cli/src/commands/vault.rs:82-83, 126-127`（`list --json` / `search --json` 直接序列化全量 `VaultItem` 含明文密码与 SSH 私钥）
  - `crates/zv-cli/src/cli.rs:11-56`（CLI 尚缺 `rotate-password` 与 `devices list/revoke` 子命令及剪贴板定时清理功能）
- **建议**：在 `cmd_sync` 按批上限（例如每批 200 条且预估负载 `< 2 MiB`）分片推送；`list --json` / `search --json` 默认隐藏凭据明文（仅在显式 `--include-secrets` 时输出）；补齐改密与设备管理命令。

---

### `AUD-24` [Info] `decrypt_vault_record` 未强校验明文内部 `id == record_id` 且外层 `deleted` 未进 AAD

- **精确证据**：`crates/zv-core/src/crypto/protocol.rs:253-270`；`crates/zv-core/src/crypto/aead.rs:42-46`；`crates/zv-cli/src/commands/mod.rs:150-172`
- **说明与建议**：恶意服务端虽不能篡改密文内容或跨 `record_id` 调包，但可单独修改 `EncryptedRecord.deleted` 布尔标志而不触发 AEAD 报错。所有客户端应始终以密文解密后的 `VaultItem.deleted_at` / `Folder.deleted_at` 作为权威删除态，并在解密后验证 `decrypted.id == record_id`。

---

### `AUD-25` [Info] 密码生成器 `require_each_selected` 分布轻微非均匀与弱口令审计词表深度有限

- **精确证据**：`crates/zv-core/src/generator.rs:153-165`；`crates/zv-core/src/audit.rs:12-30, 183-233`
- **说明与建议**：先按每类字符集必抽 1 个字符再补齐并洗牌的算法，会令含小字符集概率略高于纯均匀采样（属密码管理器常见实现，实测熵损极微 `< 0.5 bit`）；`audit.rs` 内置弱口令黑名单仅 17 个词且暂未覆盖 `SshKey.passphrase` 强度检查，后续可扩展词典与 zxcvbn 启发式评分。

---

## 3. 文档与实现一致性核对表

### 3.1 `docs/CRYPTO_SPEC.md` & `tests/vectors/v1.json` vs `crates/zv-core`

| 规范项目 | 文档描述 | 实际代码实现 | 一致性 |
| :--- | :--- | :--- | :---: |
| Base64url 无填充编码 | `URL_SAFE_NO_PAD` | `keys.rs`, `kdf.rs`, `aead.rs` 均使用 `URL_SAFE_NO_PAD`（解码前均执行 `.trim()`） | ✅ 一致 |
| 邮箱规范化 | `email.trim().to_lowercase()` | `keys.rs:14-22` 一致（注：缺少长度与多 `@` 严格校验，见 `AUD-16`） | ⚠️ 校验偏宽 |
| Argon2id 默认参数与范围 | `v19`, `65536/3/1`, 边界 `65536..=1048576, 3..=20, 1..=4`, salt `16..=64B` | `kdf.rs:14-41, 56-101, 139` 完全匹配（注：上限在 WASM 易 OOM，见 `AUD-12`） | ✅ 一致 |
| HKDF-SHA256 域分离 | `salt = None`, 4 个 `zerovault-v1-*` 标签 | `hkdf.rs:12-45` 完全匹配 | ✅ 一致 |
| Crockford Base32 恢复码 | 256-bit + 2B SHA256 校验和 + 55 字符 + `ZV1-` + 3-bit 零填充 + `ct_eq` | `recovery.rs:8-157` 完全匹配 | ✅ 一致 |
| `CipherEnvelope` 与 `AadContext` | `v=1`, `alg="xchacha20poly1305"`, 24B nonce, >=16B ct, 4 种 AAD | `aead.rs:16-85, 130-161` 与文档字节级一致 | ✅ 一致 |
| `.zvbak` 格式 | `format="zerovault-backup"`, `version=1`, `created_at`, `kdf`, `kdf_salt`, `envelope` | `transfer/zvbak.rs:13-57` 一致（直接以 Argon2id 输出作加密密钥） | ✅ 一致 |
| 内存安全（`CRYPTO_SPEC.md:152-154`） | 7 个密钥 `ZeroizeOnDrop`、Redacted `Debug`、中间缓冲 `Zeroizing` | 7 个密钥 Newtype 符合；**但 `argon2` 未启用 `zeroize` feature，且 `RegistrationOutput`/`LoginMaterial` `Debug` 泄密（`AUD-11`）** | ❌ 存在偏差 |
| 黄金向量 `tests/vectors/v1.json` | 6 大类密码学与 RFC 6238 向量 | `golden_vectors.rs:90-224` 全部字节级实测通过 | ✅ 通过 |

### 3.2 `docs/ARCHITECTURE.md` vs `crates/zv-wasm`（Stage 2 前端必看）

| 对接项目 | 文档描述（`ARCHITECTURE.md:53, 77-84`） | 实际源码实现（`crates/zv-wasm/src/lib.rs`） | 一致性 / 对接提示 |
| :--- | :--- | :--- | :---: |
| 导出函数清单（21 个） | 21 个顶层函数名 | 21 个 `#[wasm_bindgen]` 函数名称 100% 匹配 | ✅ 一致 |
| 调用规范（JSON-in / JSON-out） | 宣称统一采用 JSON-in / JSON-out | **3 个函数非纯 JSON 接口**：<br>1. `totp_parse_uri(uri: &str)` 入参为**裸 URI 字符串**（非 JSON）<br>2. `totp_build_uri(cfg_json: &str)` 出参为**裸 URI 字符串**（非 JSON）<br>3. `import_csv(csv_str: &str)` 入参为**裸 CSV 文本**（非 JSON） | ❌ 存在偏差 |
| 特殊出参/载荷结构 | 仅列函数名未给完整 Schema | 1. `generate_password` / `generate_passphrase` 允许传空串 `""`，前者返回 `{ "password": "..." }`<br>2. `prepare_recovery_complete` 返回 `{ "payload": {...}, "vault_key_b64": "..." }`，提交 `/recover/complete` 时前端须展开 `payload` 并补上 `"email"` | ⚠️ 需前端注意 |
| 错误格式 | 抛出 `{ "code": "...", "message": "..." }` JSON 字符串 | `err_json` + `to_js_err` 按 `JsValue::from_str(...)` 抛出匹配 JSON 字符串 | ✅ 一致 |

### 3.3 `docs/API_SPEC.md` vs `crates/zv-server`（Stage 2 前端必看）

| 接口 / 规范项 | `API_SPEC.md` 契约 | 实际 `zv-server` 实现 | 一致性 / 对接提示 |
| :--- | :--- | :--- | :---: |
| 全量 13 个路由路径与 Method | `/health` + `/api/v1/*` 共 13 个端点 | `routes/mod.rs:27-43` 100% 匹配 | ✅ 一致 |
| 正常状态码与请求/响应 JSON 字段 | 注册 `201`，其余 `200`；字段结构定义 | 正常请求字段名与响应结构 100% 匹配（`register`/`login` 的 `device_name`/`platform` 服务端允许省略填默认值） | ✅ 一致 |
| 统一错误体格式（`API_SPEC.md:24-33`） | 所有非 2xx 均返回 `{ "error": { "code", "message" } }` | **仅业务显式 `ApiError` 返回 JSON**；JSON 解析失败、Query/Path 报错、`413` 超限、404/405 均返回 Axum 默认 **`text/plain`**（`AUD-17`） | ❌ 关键偏差 |
| 错误码表（`API_SPEC.md:37-57`） | 列出全部标准 `error.code` | 1. 源码存在未文档化的 `401 USER_NOT_FOUND`（`routes/auth.rs:414`、`sqlite.rs:687, 765`）<br>2. `login`/`recover/*` 仅对已注册用户返回 `400 INVALID_VERIFIER`，未注册用户返回 `401`（`AUD-02`）<br>3. `rotate-password`/`recover/complete` 未校验新凭证不等于恢复凭证（`AUD-16`） | ❌ 存在偏差 |
| `GET /api/v1/vault/ws` 认证与立即吊销 | 畸形头返回 `INVALID_AUTH_HEADER`；踢出/改密/恢复/重放撤销立即生效 | 1. 畸形 `Authorization` 头返回 `MISSING_TOKEN` 而非 `INVALID_AUTH_HEADER`（`AUD-17`）<br>2. 吊销设备后**不会断开**既有的活跃 WebSocket 连接（`AUD-03`） | ❌ 关键偏差 |
| 速率限制默认配置与覆盖范围 | `API_SPEC.md:18` 写明默认 `30`，覆盖含 `rotate-password` 未提及但属认证 | 1. `config.rs:73` 默认 `30`，但 **`Dockerfile:39` 与 `docker-compose.yml:20` 设为 `60`**<br>2. `rotate-password` 与 `vault/ws` **完全无限流**（`AUD-05`） | ❌ 存在偏差 |
| `devices.last_seen_at` 更新时机 | 返回设备 `last_seen_at` | 仅在登录/注册创建设备及 `refresh` 时更新，普通同步请求不刷新 | ℹ️ 行为说明 |

---

## 4. 已核查通过项清单

### 4.1 `crates/zv-core`
- **Argon2id 参数策略与防降级**：默认 `v19, m=65536 KiB, t=3, p=1`；生产下限 `m >= 65536, t >= 3, p >= 1, salt 16..=64B` 硬校验；`insecure-test-kdf` 默认关闭且生产入口未引用（`crates/zv-core/src/crypto/kdf.rs:14-181`、`crates/zv-core/Cargo.toml:9-11`）。
- **HKDF-SHA256 域分离**：4 个业务域标签完全隔离，各自生成独立 256-bit 密钥（`crates/zv-core/src/crypto/hkdf.rs:12-45`）。
- **CSPRNG 与 Nonce 唯一性**：随机盐、密钥与 192-bit XChaCha20 Nonce 统一来自 `getrandom` / `OsRng`，`encrypt_with_key` 每次生成全新 24 字节随机 Nonce（`keys.rs:57-63`、`kdf.rs:121-126`、`aead.rs:88-97`）。
- **VaultKey 与 Record AAD 绑定**：`MasterWrapVaultKey`、`RecoveryWrapVaultKey`、`VaultRecord` 均使用固定标签 + 定长 UUID + 枚举 `scope` 编码，不存在分隔符拼接歧义，且完整绑定 `user_id`、`record_id`、`scope` 与 `v1`（`crates/zv-core/src/crypto/aead.rs:35-71`）。
- **恢复码密码学强度与容错校验**：满 256-bit CSPRNG 熵，域分离 SHA-256 16-bit 校验和，55 个 Crockford Base32 字符强制验证末 3-bit 零填充，并使用 `subtle::ConstantTimeEq` 常量时间验证（`crates/zv-core/src/crypto/recovery.rs:20-26, 48-157`）。
- **密钥封装模型与底层库零化**：7 个核心密钥 Newtype 实现 `Zeroize`、`ZeroizeOnDrop` 与 `[REDACTED]` `Debug`（禁止 `Serialize`/`Display`）；`chacha20poly1305` 与 `chacha20` 自动开启 `zeroize`（`crates/zv-core/src/crypto/keys.rs:29-127`）。
- **密码与助记词生成器**：使用 `OsRng` 与 `rand 0.8` 拒绝采样无模偏差，排除易混淆字符逻辑正确，`WORDLIST` 精确 2048 个唯一纯小写 ASCII 单词，助记词熵值公式精确（`crates/zv-core/src/generator.rs:9-213`、`crates/zv-core/src/wordlist.rs:2-208`）。
- **TOTP 核心算法与正则 ReDoS 防护**：RFC 4226/6238 通过全部 12 组 SHA1/256/512 Appendix B 黄金向量，防时钟早于 Unix 纪元及 `period == 0` 除零；`uri.rs` 正则使用线性时间 `regex` 引擎配合 256B 长度上限及 64 KiB 内存限制，绝不 ReDoS 或 panic（`totp.rs:62-162`、`uri.rs:9-10, 88-100`）。

### 4.2 `crates/zv-wasm`
- **生产策略强制锁定**：所有暴露给 JS 的 KDF 相关接口均硬编码传入 `KdfPolicy::Production`，无法通过 JSON 入参绕过降级至 `TestFast`（`crates/zv-wasm/src/lib.rs:89-91, 120-122, 182-184, 245-247, 396-398, 413-415`）。
- **WASM 目标构建特性**：`wasm32-unknown-unknown` 正确配置 `getrandom/js` 与 `chrono/wasmbind`，交叉编译检查通过（`crates/zv-wasm/Cargo.toml:23-26`）。

### 4.3 `crates/zv-server`
- **跨用户 IDOR 防护与 SQL 注入免疫**：`vault_records` 主键为 `(user_id, id)`，同步读写、冲突检查及设备管理全部 SQL 绑定 `user_id` 并使用 `rusqlite::params!` 参数化查询（`crates/zv-server/src/storage/sqlite.rs:113, 464, 485, 693, 780, 803, 849`）。
- **SQLite 事务原子性与 `revision` 并发单调性**：注册、Refresh 轮换、改密、恢复与 `push_sync_atomic` 全部采用 `TransactionBehavior::Immediate`，无记录被接受时 `current_revision` 保持不变，冲突绝不静默覆盖（`sqlite.rs:281, 354, 504, 598, 643, 754, 796-879`）。
- **二次加盐校验与密钥管理**：`ServerVerifier` 对 `auth_verifier` 和 `recovery_auth_verifier` 执行服务端随机盐 Argon2id 哈希并以常量时间比对；生产模式强制 `ZV_JWT_SECRET` 与 `ZV_PRELOGIN_PEPPER` 均至少 32 字节（`verifier.rs:61-77`、`config.rs:46-53, 112-125`）。
- **JWT 与 Refresh Token 安全**：JWT 算法硬固定为 `Algorithm::HS256` 并校验 `exp`；`AuthUser` 每次请求实时查库确认 `device.user_id == user_id && !device.revoked`；Refresh Token 仅存 SHA-256 hex，检测重放立刻吊销整台设备（`jwt.rs:47-58`、`middleware.rs:40-56`、`verifier.rs:90-102`、`sqlite.rs:493-580`）。
- **WebSocket 频道隔离与基础安全配置**：`WsHub` 严格按 `user_id` 广播且仅发送无明文通知；CORS 未同时配置 `*` 与 `allow_credentials`；全局设置 4 项安全头与 `4 MiB` 请求体上限；`ClientIp` 不盲信可伪造的 `X-Forwarded-For`；Docker 容器使用非 root 用户 `zerovault` 与 `HEALTHCHECK`（`ws.rs:9-72`、`routes/mod.rs:21, 44-91`、`Dockerfile:27-32, 44-45`）。

### 4.4 `crates/zv-cli`
- **无明文主密码/VaultKey 落盘**：`zv unlock` 仅生成随机 256-bit `ZV_SESSION` 密钥用 XChaCha20-Poly1305 加密 `VaultKey` 写入 `session.enc` 并将 `exp` 绑定入 AAD，`zv lock`/`zv logout` 覆写清零并删除（`crates/zv-cli/src/session.rs:39-152`）。
- **数据目录与本地密文存储**：强制设置数据目录 `0700` 权限，本地 `vault.db` 仅持久化 `CipherEnvelope` 密文（`crates/zv-cli/src/store.rs:39-88, 126-135`）。

---

## 5. 建议优先修复顺序

1. **第 1 波（立即修复 / 阻断发布与 Stage 2 联调前提）**：
   - `AUD-01`（P0：`zv env run` 移除 `ZV_SESSION` / `ZV_MASTER_PASSWORD` 并严格过滤注入变量）
   - `AUD-02`（P1：服务端登录/恢复接口格式校验前置，消除账号枚举 Oracle）
   - `AUD-03`（P1：设备吊销/登出/改密/恢复后立即踢断活跃 WS 连接并增加到期/心跳控制）
   - `AUD-06`（P1：`uri.rs` 禁止 HTTPS 降级匹配 HTTP、接入完整 PSL、修复 IPv6 方括号解析）
   - `AUD-17`（P2：统一非业务错误 JSON 格式与 WS 畸形头错误码，扫清前端对接障碍）
2. **第 2 波（公网生产上线前必修）**：
   - `AUD-04`（P1：`TraceLayer` 脱敏 query string + 推进单次 WS Ticket 替代 `?token=`）
   - `AUD-05`（P1：服务端 Argon2id `spawn_blocking` + 并发信号量 + `rotate-password`/WS 限流 + 有界 `RateLimiter`）
   - `AUD-07`（P1：CLI 切换账号清理旧缓存/会话并将 `user_id` 纳入 `session.enc` AAD）
   - `AUD-08`（P1：消除 CLI 明文导出/`session.enc` 权限竞态，默认过滤软删除条目）
   - `AUD-09`（P1：服务端 SQLite 及 `-wal`/`-shm` 文件强制 `0600` 权限）
   - `AUD-10`（P1：CLI 恢复码支持无回显交互输入，隔离 `.zvbak` 密码与 `ZV_MASTER_PASSWORD`）
3. **第 3 波（生产加固与边界健壮性）**：
   - `AUD-11`（启用 `argon2/zeroize` 与 `Debug` 脱敏）
   - `AUD-12`（收紧 KDF 上限防 WASM OOM）
   - `AUD-13`（`audit.rs` 饱和算术 + Stage 2 WASM `VaultSession`）
   - `AUD-14`（信封尺寸校验/`pull_sync` 分页与只读事务/WS 连接上限/历史清理）
   - `AUD-15`（`ZV_TRUSTED_PROXIES` 可信代理 IP 提取）
   - `AUD-16`（邮箱格式严格校验与改密/恢复凭证互异校验）
   - `AUD-18`（CLI 阻断非回环明文 HTTP 与禁用重定向）
   - `AUD-19`（TOTP 路径解码修复、导入大小/条数上限、Bitwarden UUID 重生成、CSV 保留密码空白）
   - `AUD-20`（`encrypt_with_nonce` 测试特性门控）
   - `AUD-21`（Docker/Compose 安全默认值加固、`Cargo.lock` 入库锁定构建、移除 `curl`）
4. **第 4 波（持续演进与工程优化）**：
   - `AUD-22` ~ `AUD-25`（补齐反代 HSTS/CSP、CLI 同步自动分片与脱敏列表输出、客户端权威校验 `deleted_at` 及扩展密码审计字典）。
