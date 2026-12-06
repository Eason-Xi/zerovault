# ZeroVault Stage 3B 全栈最终安全复审报告（SECURITY_AUDIT_FINAL）

## 终审摘要与裁定

- **审阅基线**：`ec4aa133e7557b1a8e5d549cf6c4c4de6d1438ba`（`XiShi/web-pwa` 全栈统一集成提交，已合并至分支 `XiShi/security-audit-s1` 合并提交 `cbdac5b`）
- **审计范围**：
  - 后端与密码学底座：`crates/zv-core`、`crates/zv-wasm`、`crates/zv-server`、`crates/zv-cli`（含 `17850a7` Stage 1 审计修复）
  - 共享前端与 UI：`packages/zv-client`、`packages/zv-ui`
  - 全端应用：`apps/web`（Web PWA）、`apps/desktop`（Tauri v2 原生桌面端）、`apps/extension`（Manifest V3 Chromium/Firefox 浏览器扩展）
  - 容器与构建配置：`Cargo.toml`、`Cargo.lock`、`Dockerfile`、`docker-compose.yml`、`.env.example`、`scripts/build-wasm.sh`
- **终审结论**：**`PASS`**（未修复 P0：**0**，未修复 P1：**0**）
- **核心结论**：
  1. Stage 1 安全审计报告（[docs/SECURITY_AUDIT_S1.md](file:///Users/apple/orca/workspaces/zerovault/security-audit-s1/docs/SECURITY_AUDIT_S1.md)）所列 **全部 10 项 P0/P1 漏洞（`AUD-01..AUD-10`）均已彻底修复且无任何退化**；P2 项（`AUD-11..AUD-21`）已按 [docs/SECURITY_AUDIT_S1_FIXES.md](file:///Users/apple/orca/workspaces/zerovault/security-audit-s1/docs/SECURITY_AUDIT_S1_FIXES.md) 落实，延后项亦维持与此前一致的安全边界。
  2. 新增覆盖共享客户端内核、Web PWA、Tauri v2 桌面端、Manifest V3 浏览器扩展与容器部署面的全栈审计，未发现阻断发布的 P0/P1 漏洞；发现 **5 项 P2（中危/纵深加固，`FIN-01..FIN-05`）** 及 **2 组 Info 建议（`FIN-06..FIN-07`）**，均已提供精确 `path:line` 证据与最小可落地修复方案。

### 发现级别统计表

| 审阅维度 | P0（阻断） | P1（高危） | P2（中危/加固） | Info（建议） | 复审结果 |
| :--- | :---: | :---: | :---: | :---: | :--- |
| **Stage 1 历史 P0/P1 回归（`AUD-01..AUD-10`）** | 1 → **0 未修复** | 9 → **0 未修复** | — | — | ✅ 10/10 彻底修复且无退化 |
| **Stage 3B 全栈新增客户端与集成面** | **0** | **0** | **5**（`FIN-01..FIN-05`） | **2 组**（`FIN-06..FIN-07`） | ✅ 无阻断项（`PASS`） |

### 只读全栈回归测试复验记录

所有测试均在未修改任何业务源码与配置文件的前提下只读执行，且结束后两个工作区 `git status --short` 均保持干净（桌面 Rust 测试因 `Cargo.lock` 被 `.gitignore` 忽略，已实证复现 `FIN-05`）：

| 测试范围 | 执行目录与只读命令 | 实测结果 |
| :--- | :--- | :--- |
| **Rust 核心、服务端、CLI、WASM** | `/Users/apple/orca/workspaces/zerovault/security-audit-s1`:<br>`cargo test --workspace` | **21 passed, 0 failed**（`zv-core` 14 项含 `v1.json` 黄金向量、`zv-server` 4 项、`zv-cli` 2 项、`zv-wasm` 1 项） |
| **Tauri v2 桌面端 Rust 内核** | `/Users/apple/orca/workspaces/zerovault/security-audit-s1`:<br>`cargo test --manifest-path apps/desktop/src-tauri/Cargo.toml` | **10 passed, 0 failed**（黄金向量、0700/0600 SQLite、剪贴板 SHA-256 定时清理、钥匙串与 URL 校验） |
| **共享客户端与加密 SDK** | `/Users/apple/orca/workspaces/zerovault/web-pwa`（同基线 `ec4aa13`）:<br>`bun test packages/zv-client/tests` | **21 passed, 0 failed**（215 assertions across 5 files） |
| **MV3 浏览器扩展单元测试** | `/Users/apple/orca/workspaces/zerovault/web-pwa`（同基线 `ec4aa13`）:<br>`bun run --filter @zerovault/extension test` | **13 passed, 0 failed**（93 assertions across 5 files） |
| **MV3 扩展产物安全校验** | `/Users/apple/orca/workspaces/zerovault/web-pwa`（同基线 `ec4aa13`）:<br>`node apps/extension/scripts/verify-dist.mjs` | **通过**（`manifest.json` / CSP / WASM / PNG / IIFE `content.js` / 零内联脚本） |

> 注：`security-audit-s1` worktree 未预安装 `node_modules` 与 `packages/zv-wasm-pkg`，为严格遵守只读铁律（不在本目录运行依赖安装或构建脚本），前端及扩展测试在同提交 `ec4aa13` 且保持只读干净的 `web-pwa` worktree 中执行。

---

## 一、Stage 1 安全修复回归复验（`AUD-01..AUD-10` 及 P2 台账核查）

| 编号 | 级别 | 修复核实结论 | 精确源码证据（`ec4aa13` 合并后） |
| :--- | :---: | :--- | :--- |
| `AUD-01` | P0 | ✅ 彻底修复且无退化 | `crates/zv-cli/src/commands/tools.rs:253-317`：`cmd_env_run` 遍历 `std::env::vars_os()` 移除全部大小写不敏感 `ZV_*` 环境变量；`validate_injected_env_name` 校验 POSIX 标识符并屏蔽 `PATH`/`LD_*`/`DYLD_*`/`IFS`/`BASH_ENV`/`ENV`/`NODE_OPTIONS`/`PYTHON*`/`RUBY*`/`PERL*`/`RUSTFLAGS` 等危险变量；彻底移除 `custom_fields` 自动注入。 |
| `AUD-02` | P1 | ✅ 彻底修复且无退化 | `crates/zv-server/src/routes/auth.rs:265, 427-428, 504, 562-563`：`login`、`rotate_password`、`recover_challenge`、`recover_complete` 在查库前统一调用 `ServerVerifier::decode_verifier_bytes(...)`，消除 `400 INVALID_VERIFIER` vs `401` 账号枚举 Oracle。 |
| `AUD-03` | P1 | ✅ 彻底修复且无退化 | `crates/zv-server/src/ws.rs:1-252` 按 `(user_id, device_id)` 维护连接表与 RAII `WsConnGuard`；`logout`（`routes/auth.rs:398`）、`revoke_device`（`routes/devices.rs:64`）、Refresh 重放（`routes/auth.rs:371`）、`rotate_password`（`routes/auth.rs:480`）、`recover_complete`（`routes/auth.rs:619`）均立即触发 `disconnect_*` 发送 Close `4003`；`run_ws_loop`（`routes/vault.rs:331-396`）监听 JWT `exp`（Close `4001`）与 30s Ping 心跳。 |
| `AUD-04` | P1 | ✅ 彻底修复且无退化 | `crates/zv-server/src/routes/vault.rs:146-324` 禁止 `?token=`（返回 `400 QUERY_TOKEN_FORBIDDEN`），改为 5s 首帧 JSON 认证 `{"type":"auth","access_token":...}` 与 `Origin` 白名单校验；`crates/zv-server/src/routes/mod.rs:68-75` 自定义 `TraceLayer::make_span_with` 仅记录 `method` 与 `req.uri().path()`（无 query string）。 |
| `AUD-05` | P1 | ✅ 彻底修复且无退化 | `crates/zv-server/src/auth/verifier.rs:19-133` 采用有界 `Semaphore(4..=32)` + `spawn_blocking` + 10s 超时返回 `503 SERVER_BUSY`；`rotate_password`（`routes/auth.rs:423-425`）与 `ws_handler`（`routes/vault.rs:153`）均接入限流；`crates/zv-server/src/ratelimit.rs:8` 设硬上限 `DEFAULT_MAX_BUCKETS = 50_000` 并使用 `VecDeque` 均摊 $O(1)$ FIFO 淘汰。 |
| `AUD-06` | P1 | ✅ 彻底修复且无退化 | `crates/zv-core/src/uri.rs:12-157` 接入完整 Mozilla PSL（`psl::domain`）；`scheme_compatible` 阻止 HTTPS 凭据降级匹配 HTTP 页面；`parse_http_like_url` 阻断 `javascript:`/`data:`/`mailto:`；剥离 IPv6 方括号并使用 `url::Host` 枚举；正则限制 `MAX_REGEX_LEN = 256`、`MAX_REGEX_SIZE_BYTES = 64 KiB` 且线性时间防 ReDoS。 |
| `AUD-07` | P1 | ✅ 彻底修复且无退化 | `crates/zv-cli/src/session.rs:36-75, 132` 将 `user_id` 写入 `SessionFilePayload` 与 `session_aad(user_id, exp)`；`crates/zv-cli/src/store.rs:268` 与 `crates/zv-cli/src/commands/auth.rs` 在切换/注册账号前检测脏记录（需 `--force`）、清理 `session.enc` 并原子 `DELETE FROM local_records`。 |
| `AUD-08` | P1 | ✅ 彻底修复且无退化 | `crates/zv-cli/src/store.rs:95-142` 实现拒绝 symlink 的同目录 `create_new(true)` + `0600` + `sync_all` + `rename` 原子写入 `write_file_atomic_0600`；`crates/zv-core/src/transfer/bitwarden.rs:199, 207` 过滤 `deleted_at.is_none()`。 |
| `AUD-09` | P1 | ✅ 彻底修复且无退化 | `crates/zv-server/src/storage/sqlite.rs:172-241` 确保父目录 `0700`、原子 `0600` 建库、拒绝 symlink（`symlink_metadata`），并在启用 WAL 后收紧 `db`/`-wal`/`-shm` 至 `0600`（宽权限打 `tracing::warn!`）；`crates/zv-server/src/state.rs:39` 开发模式自动生成密钥时输出 `tracing::warn!`。 |
| `AUD-10` | P1 | ✅ 彻底修复且无退化 | `crates/zv-cli/src/cli.rs:321-380` 与 `crates/zv-cli/src/commands/mod.rs:20-159` 使 `--recovery-key` 可选，新增 `--recovery-key-file`/`--recovery-key-stdin`/`ZV_RECOVERY_KEY`/无回显交互输入，以及 `--password-stdin`/`--backup-password-stdin`/`--new-password-stdin`；`obtain_backup_password` 彻底脱离 `ZV_MASTER_PASSWORD`；CLI 明文密码参数均打 `stderr` 警告；`zv unlock --export` 引导 `eval`。 |

**Stage 1 P2 历史项无退化核查**：
- 根 `Cargo.toml:22` 已为 `argon2` 启用 `"zeroize"`；`crates/zv-core/src/crypto/kdf.rs:15, 21, 92` 保持 `PROD_MAX_M_COST_KIB = 262_144`、`PROD_MAX_WORK_PRODUCT = 1_048_576`；`crates/zv-core/src/audit.rs:163-268` 全量采用 `1900..=9999` 范围校验与 `saturating_*` 算术；`crates/zv-wasm/src/lib.rs:80, 115, 152, 176, 187, 210, 249-250, 275, 300, 412, 429` 在执行核心调用后立刻 `.zeroize()` 敏感字符串；`scripts/build-wasm.sh` 与桌面 `apps/desktop/src-tauri/Cargo.toml:20` 均未开启 `insecure-test-kdf`。
- 按 [docs/SECURITY_AUDIT_S1_FIXES.md](file:///Users/apple/orca/workspaces/zerovault/security-audit-s1/docs/SECURITY_AUDIT_S1_FIXES.md) 明确延后的 `AUD-13`（WASM 有状态密钥 Handle）与 `AUD-20`（`.zvbak` v2 头认证）未引入回归风险；桌面端已在此基础上直接复用 `tauri-crypto-provider` 在 Rust 侧隔离核心密码学计算。

---

## 二、全栈新增安全发现（按严重度分级）

> 经对共享内核、Web PWA、Tauri v2 桌面端、Manifest V3 浏览器扩展与容器部署配置逐文件审阅，**新增 P0：0 个，新增 P1：0 个**；以下列出 **5 项 P2 纵深加固发现**与 **2 组 Info 工程建议**。

### `FIN-01` [P2] 浏览器扩展：已登录状态下允许修改 `serverUrl`，可能将当前账户 Bearer Token 推送至新地址且重启后状态分裂

- **影响面**：`apps/extension`（Options 设置页与 Background 引擎）
- **精确证据**：
  - `apps/extension/src/background/vault-engine.ts:314-321`（`setServerUrl` 无登录态前置校验，直接覆盖 `this.serverUrl`、`this.api.setServerUrl(clean)` 与 `STORAGE_KEYS.SERVER_URL`，未禁止或清空当前 `this.account`）
  - `apps/extension/src/options/OptionsApp.tsx:51-69, 202-214`（Options 页在 `state.account !== null` 时仍开放“服务端地址”输入与提交按钮）
  - `apps/extension/src/background/vault-engine.ts:220`（Service Worker 冷启动优先使用 `storedAccount?.serverUrl || storedUrl || this.defaultServerUrl`）
- **安全与故障分析**：
  - 若用户在已登录状态下在扩展 Options 页误改或粘贴了其他服务端地址（如测试/非受信任服务器），在 Service Worker 尚未被回收前，`this.api` 会持有新地址，下次手动同步或每 5 分钟触发的 `ALARM_PERIODIC_SYNC` 会携原账户的 `Authorization: Bearer <accessToken>`（以及刷新令牌时的 `refresh_token`）发往新服务器；同时因 `this.account.serverUrl` 未被同步修改，Service Worker 重启后又会默默切回旧地址，造成状态不一致。
  - 注：该入口仅来自受信任扩展页用户自身交互操作，非外部网页直接触发，故定级为 **P2**；共享内核 `packages/zv-client/src/session/vault-session.ts:299-312` 的 `setServerUrl`/`checkServerHealth` 若被误用亦存在同类风险（但共享 UI `AuthView` 仅在未登录时展示输入框，`SettingsModal` 未提供修改入口）。
- **最小精确修复方案**：
  1. 在 `ExtensionVaultEngine.setServerUrl` 首行加守门：
     ```ts
     if (this.account) {
       throw new Error('请先退出当前账户后再修改服务端地址');
     }
     ```
  2. 在 `apps/extension/src/options/OptionsApp.tsx:202-214` 中，当 `state.account !== null` 时将服务端地址输入框与“保存并测试连通”按钮置为只读/禁用，并提示“已登录状态下如需切换服务器请先退出登录”；同时在连接非 `https://` 且非 `localhost`/`127.0.0.1` 的服务端地址前要求用户确认明文传输风险。

---

### `FIN-02` [P2] 浏览器扩展：Popup 剪贴板自动清理因弹窗关闭销毁而失效，恢复码与右键生成复制未接入清理链路

- **影响面**：`apps/extension`（Popup 剪贴板复制、注册恢复码复制、右键生成并复制）
- **精确证据**：
  - `apps/extension/src/popup/PopupApp.tsx:44-49, 80-98`（在 Popup 组件内实例化 `SecureClipboard`，依赖弹窗文档内的 `setInterval` 执行倒计时清空）
  - `packages/zv-client/src/session/clipboard.ts:79-109`（`setInterval` 在 `window.close()` 或 Popup 失去焦点被浏览器销毁时随之终止）
  - `apps/extension/src/popup/components/AuthView.tsx:130-134`（“复制恢复码”按钮直接调用 `navigator.clipboard.writeText`，无任何清空倒计时）
  - `apps/extension/src/content/index.ts:269-277`（`BG_CMD_COPY_TEXT` 直接在页面侧 `navigator.clipboard.writeText(cmd.text)`，未安排后台清理，且仅在文档聚焦时成功）
- **安全与故障分析**：
  - 浏览器扩展 Popup 窗口具有极短生命周期——用户在 Popup 点击“复制密码”后切换到网页 `Ctrl/Cmd+V` 粘贴时，Popup 会立刻失去焦点并被浏览器关闭销毁，`SecureClipboard` 的 `setInterval` 随之停止执行。虽然 UI 复制提示告知用户“30 秒后自动清空”，但实际上系统剪贴板中的明文密码、TOTP 或恢复码会无限期留存。
- **最小精确修复方案**：
  1. 在 Background Service Worker 中统一维护剪贴板清理任务：记录最近一次复制密文的 SHA-256 摘要（或通过 `chrome.storage.session` 短暂保存摘要），并使用 `chrome.alarms.create('zv:clipboard-clear', { delayInMinutes: ... })`（对 15s/30s 短延时可使用 Chromium Offscreen 文档内定时器或 `chrome.alarms` 兜底，Firefox 背景页可直接托管定时器）。
  2. Chromium 侧通过 `chrome.offscreen.createDocument`（`reasons: ['CLIPBOARD']`）在到期或执行 `lock()`/`logout()` 时读回当前剪贴板文本做 SHA-256 常量时间比对，匹配后覆写清空，不误清用户后续复制内容；同时将 `AuthView.tsx` 恢复码复制与 `BG_CMD_COPY_TEXT` 纳入同一后台清理机制。

---

### `FIN-03` [P2] 浏览器扩展：后台触发自动填充缺少 `expectedOrigin` 防跨源导航 TOCTOU 校验，且字段可见性未过滤 `opacity: 0` / 视口外诱饵输入框

- **影响面**：`apps/extension`（快捷键/Popup/右键自动填充及表单探测）
- **精确证据**：
  - `apps/extension/src/background/router.ts:181-195`、`apps/extension/src/background/badge-and-menus.ts:128-160`（先读取 `tab.url`，随后异步完成 WASM URI 匹配、TOTP 生成、session 存储更新，最后再发送 `BG_CMD_FILL_CREDENTIAL` 到 `tabId` 顶层帧）
  - `apps/extension/src/content/index.ts:245-257`（`BG_CMD_FILL_CREDENTIAL` 分支未核对 `window.location.origin` 是否仍与后台授权填充时的 `origin` 一致）
  - `apps/extension/src/content/detector.ts:63-112`（`isFillableInput` 检查了 `disabled`/`readOnly`/`hidden`/`aria-hidden="true"`/`display: none`/`visibility: hidden|collapse` 以及 `rect.width <= 0 || rect.height <= 0`，但未检查 `opacity === '0'` 或 `rect` 完全落在视口之外的欺骗性隐藏字段）
- **安全与故障分析**：
  - 在高频异步操作期间若恶意页面触发 `location.replace` 或快速 SPA 重定向跳转到同标签页另一源（需在 `tabs.sendMessage` 投递前恰好完成导航且目标页已挂载内容脚本），缺乏 `expectedOrigin` 校验会导致旧源匹配出的凭据被写入新源页面；同时若页面通过 CSS `opacity: 0` 或 `left: -9999px` 构造不可见登录字段，用户仅可见 UI 但底层可能向隐藏输入框填入关联账号密码。
  - 注：当前已前置 `frameId === 0` 顶层帧限制及 `sender.id === chrome.runtime.id` 验证，攻击窗口窄，故定级 **P2**。
- **最小精确修复方案**：
  1. 在 `FillCredentialPayload`（`apps/extension/src/types/messages.ts:72-77`）补充 `expectedOrigin: string`，由 `buildFillPayloadForUrl` 写入 `classified.parsed.origin`；Content Script 在 `apps/extension/src/content/index.ts:245` 执行 `fillAuthForm` 前强校验：
     ```ts
     if (window.location.origin !== cmd.payload.expectedOrigin) {
       return;
     }
     ```
  2. 在 `isFillableInput`（`apps/extension/src/content/detector.ts:88-109`）补充对 `Number.parseFloat(style.opacity || '1') === 0` 及视口外完全不可见区域（例如 `rect.right <= 0 || rect.bottom <= 0` 或完全脱离文档可见区时限制，需兼顾长表单滚动场景可重点拦截 `opacity: 0`、`clip`/`clip-path` 与负坐标 `rect.right <= 0` / `rect.left < -100`）的判定。

---

### `FIN-04` [P2] 桌面端（Tauri v2）：锁屏启动期提前拉取钥匙串明文密钥至 JS 堆，且系统钥匙串条目未绑定系统生物识别 ACL（当前未开放写入入口）

- **影响面**：`apps/desktop`（系统钥匙串快速解锁链路）
- **精确证据**：
  - `apps/desktop/src/DesktopApp.tsx:93-98`（应用启动初始化阶段只要存在账户且钥匙串可用，立即调用 `getKeychainSecret(\`unlock:${acc.userId}\`)` 将密钥字符串拉入 WebView JS 堆内存，而此处仅用于 `Boolean(found)` 判断是否存在记录）
  - `apps/desktop/src/platform/tauri-platform-adapter.ts:103-113`、`packages/zv-ui/src/views/LockScreen.tsx:41-57, 139-149`（UI 以指纹图标标注生物识别快速解锁，实际回调只是直接经 IPC 读取 `keychain_get_secret` 并作为 `secret` 传入 `session.unlock(secret)`）
  - `apps/desktop/src-tauri/src/keychain.rs:30-100, 203-222`（`OsKeychainBackend` 使用默认 `keyring::Entry::new(...)`，未设置系统级用户存在/生物识别策略，如 macOS `SecAccessControl`/Touch ID 或 Windows Hello；且将原始明文密钥通过 IPC 返回前端 WebView）
- **安全与故障分析**：
  - 经全局 grep 核实，当前全栈代码无任何 UI 或业务逻辑调用 `setKeychainSecret` / `keychain_set_secret`，因此该功能在当前发行基线中处于**默认未激活状态**（`hasStoredSecret` 恒为 `false`，无现网阻断漏洞）。但若后续版本开放写入入口：
    1. 在锁屏尚未解锁时就把主密码读进 WebView JavaScript 不可清零字符串（`DesktopApp.tsx:94`），违背最小暴露面原则；
    2. 未触发 Touch ID / Windows Hello 等原生生物识别提示即直接返回密钥，任何可操作桌面已解锁用户会话的实体点击按钮即可无二次认证解锁；
    3. 按第一性原理，钥匙串应保管随机解封秘钥（或经过硬件隔离/生物识别保护的 `VaultKey` 封装密钥），而不应在 Rust 层和 JS 层间来回传递明文主密码。
- **最小精确修复方案**：
  1. 在 `apps/desktop/src-tauri/src/keychain.rs` 新增仅返回 `bool` 的 `keychain_has_secret(account)`，替换 `DesktopApp.tsx:94` 对 `getKeychainSecret` 的启动期探测，禁止在未解锁前将任何密钥暴露给 WebView。
  2. 在未来开放“启用快速解锁”设置前，接入原生生物识别校验（macOS `LAContext` / Windows `UserConsentVerifier`）并将解封后的密钥直接写入 Rust 侧 `SessionKeyGuard`，或采用基于设备绑定随机密钥的二次封装，不将明文主密码长期存入钥匙串或传回 JS 堆。

---

### `FIN-05` [P2] 桌面端（Tauri v2）：导出文件写入缺少符号链接拒绝与原子替换，且未将 `apps/desktop/src-tauri/Cargo.lock` 纳入 Git 版本控制

- **影响面**：`apps/desktop`（文件导出安全性与供应链可重现构建）
- **精确证据**：
  - `apps/desktop/src-tauri/src/platform.rs:88-110, 113-162`（`write_text_file_secure` 直接对用户所选 `path` 使用 `.create(true).write(true).truncate(true).mode(0o600)` 写完后再 `set_permissions(0o600)`；未校验路径是否指向 symlink，且接收未包装为 `Zeroizing<String>` 的 `content: String`）
  - `apps/desktop/.gitignore:12-13`（忽略了 `Cargo.lock` 与 `src-tauri/Cargo.lock`）与根 `Cargo.toml:9-11`（`exclude = ["apps/desktop/src-tauri"]`）
  - 实证复现：本轮在合并后首次运行 `cargo test --manifest-path apps/desktop/src-tauri/Cargo.toml` 时，`cargo` 输出 `Updating crates.io index` / `Locking 562 packages to highest compatible versions`，证明上游构建不具备确定性锁文件约束。
- **安全与故障分析**：
  1. 当用户在 Unix 环境导出明文 Bitwarden JSON 或恢复码并覆盖一个原本权限较宽的已有目标文件（或被诱导指向恶意 symlink）时，`OpenOptions::open` 仅在新建文件时应用 `.mode(0o600)`，而在写后 `set_permissions(0o600)` 前存在短时间窗口明文暴露风险，且可能随 symlink 误写目标文件。
  2. 服务端已严格通过根 `Cargo.lock` + `--locked` 锁定供应链依赖，但独立工作空间的桌面端未受锁定，CI 或本地每次新建构建都可能拉取不同次版本号依赖（例如实测锁定解析到了 `sha2 v0.11.3`、`rusqlite v0.32.1` 等上游最新版本）。
- **最小精确修复方案**：
  1. 在 `apps/desktop/src-tauri/src/platform.rs` 复用类似 `crates/zv-cli/src/store.rs:95-142` 的原子 `0600` 写盘逻辑：先校验 `fs::symlink_metadata` 拒绝现有 symlink，再在同一父目录用 `create_new(true)` + `.mode(0o600)` 创建随机临时文件写入、`sync_all()` 并 `fs::rename` 原子替换；同时将 `content` 包装为 `Zeroizing<String>`。
  2. 移除 `apps/desktop/.gitignore:12-13` 对 `Cargo.lock` 的忽略规则，提交 `apps/desktop/src-tauri/Cargo.lock` 至仓库，并在根 `package.json` 的 `build:desktop` / `check:desktop` 中加入 `--locked` 参数。

---

### `FIN-06` [Info] 浏览器扩展细节加固汇总

- **Firefox 扩展页来源判断可精确绑定本扩展前缀**：`apps/extension/src/background/security.ts:63-64` 当前校验 `senderUrl.startsWith('moz-extension://') && !senderUrl.includes('://null')`；虽已前置强校验 `sender.id === runtimeId` 且内容脚本无法注入其他扩展页、当前不可绕过，建议统一使用 `chrome.runtime.getURL('')`（或传入扩展 `baseUrl`）做精确前缀比对。
- **CSP `object-src` 可进一步收紧**：`apps/extension/public/manifest.json:19` 与 `apps/extension/public/manifest.firefox.json:25` 当前为 `object-src 'self';`，若无任何插件嵌入需求可收紧为 `object-src 'none';`。
- **异常中断会话清理**：`apps/extension/src/background/vault-engine.ts:233-249` 若 `sessionState` 存在但 `sessionState.userId !== storedAccount.userId`，建议顺带执行 `await this.sessionStore.clear()` 清理孤立会话键。
- **外链安全函数复用**：`apps/extension/src/popup/components/ItemDetailSheet.tsx:198-208` 可复用 `@zerovault/ui` 导出的 `isSafeHttpUrl` 保持全端外链校验逻辑一致。

---

### `FIN-07` [Info] Web PWA、共享客户端与桌面端纵深防御建议汇总

- **Web PWA 部署 HTTP 安全头补齐**：`apps/web/index.html:8-11` 通过 `<meta http-equiv="Content-Security-Policy">` 声明了策略，但浏览器规范不通过 `<meta>` 解析 `frame-ancestors`；建议生产反代（Nginx/Caddy/Cloudflare）下发 HTTP 响应头：`Content-Security-Policy: frame-ancestors 'none'`、`X-Content-Type-Options: nosniff`、`Referrer-Policy: no-referrer` 与 `Strict-Transport-Security`。
- **生产导出调试探针收口**：`packages/zv-client/src/session/vault-session.ts:232-234` 与 `apps/extension/src/background/vault-engine.ts:163-165` 在生产类上保留了公开的 `inspectVaultKeyBufferForTesting()` 方法，建议在生产构建设为非公开辅助函数或按构建条件剔除。
- **桌面端密钥响应 DTO 脱敏与零化**：`apps/desktop/src-tauri/src/crypto.rs:123, 151, 188, 270` 中的 `DeriveLoginKeysResponse`、`UnwrapVaultKeyResponse`、`DeriveRecoveryKeysResponse` 派生了默认 `Debug`，`TotpGenerateRequest` 未实现 `ZeroizeOnDrop`/脱敏 `Debug`（当前未见日志打印），建议参照同一文件的 `PrepareRegisterRequest` 手动实现 `[REDACTED]` `Debug`。
- **冲突对比视图掩码与非 HTTPS/分片优化**：
  - `packages/zv-ui/src/views/ConflictsView.tsx:19, 163-165, 193-195` 当前在并发冲突解决页将本地/远端密码直接明文渲染在界面上，建议默认掩码并允许点击显隐；
  - `packages/zv-client/src/sync/engine.ts:271` 当前仅按条数 `MAX_PUSH_BATCH = 500` 分批推送，未同时限制单批序列化体积 `< 4 MiB`（极端长笔记条目可能触及服务端限流体上限）；
  - `packages/zv-client/src/api/client.ts:49-80` 未在客户端统一拦截或显式警示非回环 `http://` 远程地址。

---

## 三、全栈安全核查通过清单（证据索引）

以下各核心安全域已按真实源码逐项核验，均**符合零知识端到端加密与最小权限设计准则**：

1. **共享前端内核（`packages/zv-client`）**
   - **WS 零 Query Token 与防重连风暴**：`packages/zv-client/src/api/client.ts` 与 `packages/zv-client/src/sync/engine.ts` 已废弃 `?token=`，改为连接后发送首帧 JSON 认证；收到 `4003` 或致命错误码立即 `stopRealtime()` 并 `onSessionRevoked` 强制登出；`4001` 限制连续失败次数并结合单飞 `refreshWithSingleFlight`（`api/client.ts:255-304`）；`4029` 长退避且普通重连受最大重试次数约束。
   - **锁屏/登出内存清理与持久化隔离**：`packages/zv-client/src/session/vault-session.ts:222-227, 467-508` 锁定时调用 `zeroizeBytes` 覆写 `vaultKeyBytes` 并清空明文 `items`/`folders`/`conflicts`、关闭 WS、清空剪贴板；`packages/zv-client/src/storage/indexeddb.ts:103-237` 仅持久化密文信封与 `AccountMeta`，绝不落盘主密码或 `VaultKey`。
   - **增量拉取防死循环**：`packages/zv-client/src/sync/engine.ts:402-447` 严格校验 `has_more` 场景下空记录与游标停滞（`SYNC_PAGINATION_STALLED`）及分页上限（`SYNC_PAGINATION_LIMIT`）。

2. **共享 UI 组件库与 Web PWA（`packages/zv-ui`、`apps/web`）**
   - **DOM XSS 与外链保护**：全量排查 `packages/zv-ui` 与 `apps/web` 无 `dangerouslySetInnerHTML`、`innerHTML` 或 `eval`；所有外部链接经 `isSafeHttpUrl`（`packages/zv-ui/src/platform.ts:48-61, 87-102`）过滤非 `http:`/`https:` 协议并附加 `noopener,noreferrer`。
   - **Service Worker 与构建安全**：`apps/web/index.html:6-10` 配置 `referrer="no-referrer"` 与严格 CSP；`apps/web/public/sw.js:46` 明确放行不缓存 `/api/` 与 `/health` 且仅拦截同源 GET；`apps/web/vite.config.ts:27`、`apps/desktop/vite.config.ts:30`、`apps/extension/vite.config.ts:25` 生产构建统一关闭 `sourcemap`。

3. **Tauri v2 原生桌面端（`apps/desktop`）**
   - **最小权限与严格 CSP**：`apps/desktop/src-tauri/tauri.conf.json:26` 启用无 `unsafe-eval`/`unsafe-inline` 脚本的严格 CSP（含 `object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none';`）；`apps/desktop/src-tauri/capabilities/default.json:6-13` 仅开放必要窗口控制与事件通信，不开放宽泛 `fs`/`shell` 能力；`apps/desktop/src-tauri/Cargo.toml:20` 生产直连 `zv-core` 且绝不开启 `insecure-test-kdf`。
   - **SQLite 权限与模型防注入**：`apps/desktop/src-tauri/src/storage.rs:21, 134-269` 确保数据目录 `0700`、原子 `0600` 建库、`WAL` + `secure_delete = ON` 并收紧 `-wal`/`-shm` 权限为 `0600`，`AccountMeta` 使用 `#[serde(deny_unknown_fields)]` 拒绝任何敏感字段落盘。
   - **原生安全剪贴板与退出清理**：`apps/desktop/src-tauri/src/clipboard.rs:85-256` 内存仅存 SHA-256 摘要，到期及锁定/退出均以 `ConstantTimeEq` 比对后才清空；`apps/desktop/src-tauri/src/tray.rs:20-44`、`shortcuts.rs:41-45` 与 `lib.rs:151-156` 在锁屏与退出时同步清除 Rust 内存 `SessionKeyGuard` 与匹配剪贴板；`apps/desktop/src-tauri/src/platform.rs:39-58, 13` 严格限定 `http`/`https` 外链打开及 32 MiB 导入文件大小上限。

4. **Manifest V3 浏览器扩展（`apps/extension`）**
   - **Manifest 最小权限与双浏览器隔离**：`apps/extension/public/manifest.json` 与 `manifest.firefox.json` 未申请 `cookies`/`webRequest`/`clipboardRead`/`<all_urls>` 内容脚本以外的多余高危权限，`content_scripts` 仅限顶层文档（`all_frames: false`），`extension_pages` CSP 严格禁止 `unsafe-inline` 与远程脚本，且经 `apps/extension/scripts/verify-dist.mjs:44-139` 构建门禁自动拦截。
   - **存储与上下文权限隔离**：`apps/extension/src/background/storage.ts:40-69, 309-333` 在 `chrome.storage.local` 写入链路递归阻断所有 `vaultKey`/`masterPassword`/`recoveryKey` 等危险键，同时对 `chrome.storage.session` 强制执行 `setAccessLevel({ accessLevel: 'TRUSTED_CONTEXTS' })` 隔离 Content Script。
   - **RPC 身份校验、反欺诈与跨源防护**：`apps/extension/src/background/router.ts:61-74, 220-276` 与 `apps/extension/src/background/security.ts:48-227` 强制校验 `sender.id === runtimeId`、阻止 Content Script 调用特权 `EXT_*` 消息、完全忽略页面自报 URL 并只取 `sender.tab.url` 且要求顶层帧（`requireTopFrame: true`）；叠加阻止 `javascript:`/`data:`/`about:` 与 HTTPS 降级匹配 HTTP 校验并调用 `zv-wasm` 权威 PSL 匹配；内联展示仅返回 `{ id, name, username }` 最小摘要（`vault-engine.ts:764-777`）。
   - **Closed Shadow DOM 隔离**：`apps/extension/src/content/shadow-ui.ts:234, 289, 429` 使用 `attachShadow({ mode: 'closed' })` 隔离网页 DOM/CSS；全文件仅两处对静态 SVG 常量 `SHIELD_SVG` 使用 `innerHTML`，所有动态站点域名与用户名均通过 `textContent` 安全渲染。

5. **容器与工程集成配置（根目录与部署配置）**
   - `Dockerfile:18, 26-31, 44` 使用 `--locked` 编译、非 root 用户 `zerovault` 运行、移除 `curl` 改用内置 `/usr/local/bin/zv-server --healthcheck`；
   - `docker-compose.yml:10-12, 27` 默认仅绑定 `127.0.0.1:8080:8080`、`read_only: true`、`cap_drop: [ALL]`、`no-new-privileges:true`、空 `ZV_CORS_ORIGINS` 与默认限流；`.env.example:7, 19` 无默认开发密钥或 `*` 跨域通配。
