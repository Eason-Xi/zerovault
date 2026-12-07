# ZeroVault 浏览器扩展（Manifest V3）

ZeroVault 官方浏览器扩展基于 **Manifest V3** 构建，全面复用 `@zerovault/client` 与 `zv-wasm`（Rust `zv-core` 编译为 WebAssembly）零知识密码学及 URI 匹配核心，实现与 Web PWA / CLI / Desktop 端一致的端到端加密协议。

---

## 核心安全架构与审计加固（FIN-01..03 / FIN-06）

1. **零重复密码学实现**：全部 Argon2id、HKDF-SHA256、XChaCha20-Poly1305、TOTP、密码/助记词生成及 URI 匹配均由后台 Service Worker 加载本地 `zv_wasm_bg.wasm` 执行。
2. **严格 CSP 与零远程代码（FIN-06）**：`script-src 'self' 'wasm-unsafe-eval'; object-src 'none';`，零内联脚本、零远程代码加载；`verify-dist.mjs` 强制校验 `popup.html`、`options.html` 及 Chromium `offscreen.html` 无任何内联脚本或事件处理器。
3. **密钥最小生命周期与孤立会话清理（FIN-06）**：
   - `chrome.storage.local` 仅存密文信封（`CipherEnvelope`）、同步队列及非敏感偏好，**绝不写入明文主密码、`VaultKey` 或剪贴板明文**。
   - 解锁态 `VaultKey` 仅驻留后台内存与开启 `TRUSTED_CONTEXTS` 访问级别的 `chrome.storage.session`，浏览器关闭自动销毁，且绝不暴露给任何网页或 Content Script。
   - 冷启动检测到 `sessionState.userId !== storedAccount.userId` 时自动调用 `sessionStore.clear()` 清理孤立会话键。
   - 空闲自动锁定采用 `chrome.alarms` 调度，彻底兼容 MV3 Service Worker 30 秒休眠回收机制。
4. **已登录态服务端地址锁定与非 HTTPS 风险警示（FIN-01）**：
   - 已登录状态下，Background `setServerUrl` 首行守门与 Options 设置页均禁止修改服务端地址，防止原账户 Bearer Token 被发送至新服务端或重启后状态分裂；如需切换服务端须先退出登录。
   - 未登录态配置非 `https://` 且非本地回环（`localhost` / `127.0.0.1` / `[::1]`）的远程地址时，默认阻断并要求用户在界面显式勾选确认明文 HTTP 传输风险。
5. **后台可靠剪贴板自动清理（FIN-02）**：
   - Popup 复制密码/TOTP/字段、注册页恢复码复制、右键「生成强密码并复制」全部统一接入后台剪贴板安全清理链路，**不因 Popup 关闭而失效**。
   - 仅在内存与受限 `TRUSTED_CONTEXTS` 的 `chrome.storage.session` 中记录最近一次复制内容的 **SHA-256 摘要**与过期时间戳，绝不持久保存明文。
   - **Chromium**：通过最小化 `offscreen.html`（`chrome.offscreen.createDocument`，`reasons: ['CLIPBOARD']`）结合 `chrome.alarms` 休眠兜底，在 15s / 30s / 60s 到期及 `lock()` / `logout()` 时读回剪贴板并做 **SHA-256 常量时间比对**，仅内容匹配时覆写清空，绝不误清用户后续复制的其他文本，清理完毕立即关闭 Offscreen 文档释放资源。
   - **Firefox**：`manifest.firefox.json` 不声明 Chromium 专属的 `offscreen` 权限，自动降级为 Firefox 背景脚本定时器 + `chrome.alarms` + `navigator.clipboard` 安全比对清理。
6. **防跨源 TOCTOU 与诱饵隐藏框过滤（FIN-03）**：
   - `FillCredentialPayload` 强制携带必填字段 `expectedOrigin`，Content Script 在执行 `fillAuthFormForOrigin` 前强校验 `window.location.origin === payload.expectedOrigin`，防止异步匹配期间页面跨源跳转导致的错误填充。
   - `isFillableInput` 除跳过 `disabled`/`readOnly`/`hidden`/`display:none`/`visibility:hidden` 外，额外过滤 `opacity: 0`、`clip: rect(0, 0, 0, 0)`、`clip-path: inset(50%...)` 等 CSS 隐藏手段，并基于文档绝对坐标（`rect + scrollX/scrollY`）拦截 `left: -9999px` 等离屏诱饵框，同时保证长表单向下滚动后正常输入框绝不被误伤。
7. **消息源精确前缀绑定与外链统一校验（FIN-06）**：
   - 所有 `chrome.runtime.onMessage` 严格校验 `sender.id === chrome.runtime.id`，受信任扩展页统一按 `chrome.runtime.getURL('')` 精确前缀比对（彻底消除泛化 `moz-extension://` 匹配）。
   - 凭据查询与填充仅认 `sender.tab.url`（顶层帧 `frameId === 0`），强制 HTTPS 降级防护；条目详情外链复用 `@zerovault/ui` 的 `isSafeHttpUrl` 并附加 `rel="noopener noreferrer"`。
8. **Closed Shadow DOM UI 隔离**：页面内联触发图标与保存凭据悬浮条全部挂载于 `attachShadow({ mode: 'closed' })` 中，隔离宿主 CSS 污染并阻断宿主脚本直接读取 DOM。

---

## 权限最小化与权衡说明

`manifest.json` 申请以下最小必要权限：
- `storage`：在 `chrome.storage.local` 缓存加密密库及在受限 `chrome.storage.session` 托管解锁会话与剪贴板摘要。
- `alarms`：驱动 MV3 Service Worker 可靠的空闲自动锁定、周期增量同步（每 5 分钟，不硬编码 WS `?token=`）与剪贴板超时兜底清理。
- `contextMenus`：提供右键快捷填充、生成强密码与立即锁定菜单。
- `clipboardWrite` & `clipboardRead`：
  - **权衡说明**：`clipboardWrite` 用于复制密码/TOTP/恢复码及自动清空；`clipboardRead` 仅用于在到期或锁定/退出时读回剪贴板并在本地计算 SHA-256 与记录摘要比对，确保**绝不误清用户后续复制的其他文本**，剪贴板内容永不落盘、永不上传。
- `offscreen`（**仅 Chromium 清单**，`manifest.firefox.json` 不声明）：
  - **权衡说明**：Chromium MV3 Service Worker 无 DOM 访问能力且 Popup 关闭后即销毁，因此按 Chrome 官方规范申请 `offscreen` 权限创建 `reasons: ['CLIPBOARD']` 最小化离屏文档执行后台剪贴板比对清理，清理完成后立即调用 `chrome.offscreen.closeDocument()` 关闭。
- `activeTab` & `tabs`：
  - **权衡说明**：仅 `activeTab` 无法在用户切换/导航标签页时实时匹配当前页 URL 来更新扩展图标上的匹配数量徽章（Badge），因此申请只读 `tabs` 权限用于监听 `tabs.onActivated` / `tabs.onUpdated` 刷新徽章，以及在用户点击弹窗中匹配项时向当前活动标签页发送单条填充指令；并避免申请 `scripting` 权限（所有内容脚本通过静态声明 `content_scripts` 仅在顶层 `http/https` 框架安全注入）。

---

## 构建、校验与公网打包命令

在仓库根目录首次拉取或修改 Rust 核心后，先编译 `zv-wasm`：

```bash
./scripts/build-wasm.sh
```

安装依赖并运行类型检查、单元测试与双浏览器构建：

```bash
bun install --frozen-lockfile
bun run --filter @zerovault/extension typecheck
bun run --filter @zerovault/extension test
bun run --filter @zerovault/extension build
bun run --filter @zerovault/extension build:firefox
```

### 连接公网服务端（`https://zerovault.aiwfg.cc/`）一键构建与打包

构建期支持通过环境变量 `VITE_DEFAULT_SERVER_URL` 注入默认服务端地址（同时兼容服务端可选受邀注册码字段 `registration_code`）：

```bash
# 仅构建 Chromium 目录（apps/extension/dist/）
VITE_DEFAULT_SERVER_URL=https://zerovault.aiwfg.cc bun run --filter @zerovault/extension build

# 一键构建并产出 Chromium + Firefox 可分发 .zip 包（打印 SHA-256 校验和）
bun run --filter @zerovault/extension package:prod

# 或指定自定义服务端与固定公钥（推荐用于多台电脑固定同一 Chromium 扩展 ID）
VITE_DEFAULT_SERVER_URL=https://zerovault.aiwfg.cc \
ZV_EXTENSION_MANIFEST_KEY="$(cat ~/.zerovault-keys/extension-pub.b64)" \
bun run --filter @zerovault/extension package
```

打包完成后产出（均已加入 `.gitignore`，不会污染 Git 仓库）：
- 解压加载目录：`apps/extension/dist/`（Chromium）与 `apps/extension/dist-firefox/`（Firefox）
- 分发压缩包：`apps/extension/zerovault-extension-chromium-v0.1.0.zip` 与 `apps/extension/zerovault-extension-firefox-v0.1.0.zip`

---

## 使用 `openssl` 生成固定 Chromium 扩展 ID 公私钥对

为了在多台电脑上通过“加载已解压的扩展程序”安装时获得**完全一致的 32 位 Chromium 扩展 ID**（便于服务端 `ZV_CORS_ORIGINS` 一次配置长期有效），可使用 `openssl` 在本地安全目录生成 RSA-2048 密钥对：

```bash
mkdir -p ~/.zerovault-keys && chmod 700 ~/.zerovault-keys

# 1. 生成私钥（严禁提交到 Git 或分发！）
openssl genrsa 2048 2>/dev/null | openssl pkcs8 -topk8 -nocrypt -out ~/.zerovault-keys/extension-private.pem
chmod 600 ~/.zerovault-keys/extension-private.pem

# 2. 导出 SPKI DER Base64 公钥（用于 ZV_EXTENSION_MANIFEST_KEY）
openssl rsa -in ~/.zerovault-keys/extension-private.pem -pubout -outform DER 2>/dev/null \
  | openssl base64 -A > ~/.zerovault-keys/extension-pub.b64
```

随后运行打包脚本并传入公钥内容或文件路径：

```bash
VITE_DEFAULT_SERVER_URL=https://zerovault.aiwfg.cc \
ZV_EXTENSION_MANIFEST_KEY=~/.zerovault-keys/extension-pub.b64 \
bun run --filter @zerovault/extension package
```

> **安全红线**：`package-dist.mjs` 仅将**公钥**写入临时产物 `dist/manifest.json` 的 `key` 字段（绝不写入源码 `public/manifest.json`，若检测到误传 `PRIVATE KEY` 会立即中止报错），并自动打印计算出的精确扩展 ID 与 `chrome-extension://<ID>`。

---

## 浏览器加载步骤

### Chrome / Edge / Brave
1. 打开浏览器扩展管理页面：
   - Chrome：`chrome://extensions/`
   - Edge：`edge://extensions/`
   - Brave：`brave://extensions/`
2. 打开右上角 **「开发者模式」**（Developer mode）。
3. 点击 **「加载已解压的扩展程序」**（Load unpacked）。
4. 选择目录：`apps/extension/dist`（或先解压 `zerovault-extension-chromium-v0.1.0.zip` 后选择解压目录）。
5. 建议在工具栏固定 ZeroVault 图标；查看扩展卡片上的 **ID**（32 位字母，例如 `abcdefghijklmnopabcdefghijklmnop`）用于下方 CORS 配置。

### Firefox（临时加载调试）
1. 在地址栏打开 `about:debugging#/runtime/this-firefox`。
2. 点击 **「临时载入附加组件…」**（Load Temporary Add-on）。
3. 选择 `apps/extension/dist-firefox/manifest.json`（或 `zerovault-extension-firefox-v0.1.0.zip`）。

---

## 服务端 `ZV_CORS_ORIGINS` 配置说明

`zv-server` 默认不放行跨域请求。浏览器扩展与本地或公网 ZeroVault 服务端（如 `https://zerovault.aiwfg.cc`）通信时，`Origin` 请求头为扩展源地址，必须在服务端环境变量 `ZV_CORS_ORIGINS` 中加入对应扩展源（多源用英文逗号 `,` 分隔）：

```bash
# 公网服务端（https://zerovault.aiwfg.cc）放行 Web + 固定 Chromium 扩展 ID 示例
export ZV_CORS_ORIGINS="https://zerovault.aiwfg.cc,chrome-extension://<你的32位扩展ID>"

# 本地开发同时调试 Chrome + Firefox（在 about:debugging 查看内部 UUID）
export ZV_CORS_ORIGINS="chrome-extension://<你的Chrome扩展ID>,moz-extension://<你的Firefox内部UUID>,http://localhost:5173"
```

> **提示**：若使用固定公钥打包，所有安装该分发包的 Chromium 浏览器都会获得同一个扩展 ID，服务端只需配置一次 `chrome-extension://<ID>` 并重启生效即可；若出现 `无法连接到服务端` 或网络层拦截，请优先检查扩展卡片上的 ID 是否已准确写入 `ZV_CORS_ORIGINS`。
