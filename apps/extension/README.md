# ZeroVault 浏览器扩展（Manifest V3）

ZeroVault 官方浏览器扩展基于 **Manifest V3** 构建，全面复用 `@zerovault/client` 与 `zv-wasm`（Rust `zv-core` 编译为 WebAssembly）零知识密码学及 URI 匹配核心，实现与 Web PWA / CLI / Desktop 端一致的端到端加密协议。

---

## 核心安全架构

1. **零重复密码学实现**：全部 Argon2id、HKDF-SHA256、XChaCha20-Poly1305、TOTP、密码/助记词生成及 URI 匹配均由后台 Service Worker 加载本地 `zv_wasm_bg.wasm` 执行。
2. **严格 CSP 与零远程代码**：`script-src 'self' 'wasm-unsafe-eval'; object-src 'self'`，零内联脚本、零远程代码加载。
3. **密钥最小生命周期托管**：
   - `chrome.storage.local` 仅存密文信封（`CipherEnvelope`）、同步队列及非敏感偏好，**绝不写入明文主密码或 `VaultKey`**。
   - 解锁态 `VaultKey` 仅驻留后台内存与开启 `TRUSTED_CONTEXTS` 访问级别的 `chrome.storage.session`，浏览器关闭自动销毁，且绝不暴露给任何网页或 Content Script。
   - 空闲自动锁定采用 `chrome.alarms` 调度，彻底兼容 MV3 Service Worker 30 秒休眠回收机制。
4. **消息源与降级防线**：
   - 所有 `chrome.runtime.onMessage` 严格校验 `sender.id === chrome.runtime.id`，高权限接口（`EXT_*`）拒绝网页内容脚本调用。
   - 凭据查询与填充仅认 `sender.tab.url`（与 `sender.frameId === 0` 顶层上下文），严禁信任消息体中自报的 URL/hostname，拒绝跨源 iframe 与 `javascript:`/`data:`/`about:` 等危险协议。
   - **HTTPS 降级防护**：保存为 `https://` 或未指定协议的凭据**严禁**匹配 `http://` 页面；`file://` 页面仅允许显式 `exact` 模式匹配。
   - **最小返回原则**：内联触发浮层仅接收 `{ id, name, username }`，仅在用户显式点击某一条触发填充后才下发该单条凭据；页面加载时绝不静默自动填充。
5. **Closed Shadow DOM UI 隔离**：页面内联触发图标与保存凭据悬浮条全部挂载于 `attachShadow({ mode: 'closed' })` 中，隔离宿主 CSS 污染并阻断宿主脚本直接读取 DOM。

---

## 权限最小化与权衡说明

`manifest.json` 申请以下最小必要权限：
- `storage`：在 `chrome.storage.local` 缓存加密密库及在受限 `chrome.storage.session` 托管解锁会话。
- `alarms`：驱动 MV3 Service Worker 可靠的空闲自动锁定与周期增量同步（每 5 分钟，不硬编码 WS `?token=`）。
- `contextMenus`：提供右键快捷填充、生成强密码与立即锁定菜单。
- `clipboardWrite`：支持复制密码、TOTP 验证码与剪贴板倒计时自动清空。
- `activeTab` & `tabs`：
  - **权衡说明**：仅 `activeTab` 无法在用户切换/导航标签页时实时匹配当前页 URL 来更新扩展图标上的匹配数量徽章（Badge），因此申请只读 `tabs` 权限用于监听 `tabs.onActivated` / `tabs.onUpdated` 刷新徽章，以及在用户点击弹窗中匹配项时向当前活动标签页发送单条填充指令；并避免申请 `scripting` 权限（所有内容脚本通过静态声明 `content_scripts` 仅在顶层 `http/https` 框架安全注入）。

---

## 构建与校验命令

在仓库根目录首次拉取或修改 Rust 核心后，先编译 `zv-wasm`：

```bash
./scripts/build-wasm.sh
```

安装依赖并构建 Chromium（Chrome / Edge / Brave）扩展产物：

```bash
bun install
bun run --filter @zerovault/extension typecheck
bun run --filter @zerovault/extension test
bun run --filter @zerovault/extension build
```

构建完成后，可直接加载的打包目录位于 **`apps/extension/dist/`**，包含：
- `manifest.json`
- `background.js` & `zv_wasm_bg.wasm`
- `content.js`（自包含 IIFE 单文件）
- `popup.html`、`options.html` 及 `assets/`
- `icons/icon-{16,32,48,128}.png`

### Firefox 构建

```bash
bun run --filter @zerovault/extension build:firefox
```

输出目录位于 `apps/extension/dist-firefox/`，已自动合入 `manifest.firefox.json`（含 `browser_specific_settings.gecko` 与 `background.scripts`）。

---

## 浏览器加载步骤

### Chrome / Edge / Brave
1. 打开浏览器扩展管理页面：
   - Chrome：`chrome://extensions/`
   - Edge：`edge://extensions/`
   - Brave：`brave://extensions/`
2. 打开右上角 **「开发者模式」**（Developer mode）。
3. 点击 **「加载已解压的扩展程序」**（Load unpacked）。
4. 选择目录：`apps/extension/dist`。
5. 建议在工具栏固定 ZeroVault 图标；查看扩展卡片上的 **ID**（32 位字母，例如 `abcdefghijklmnopabcdefghijklmnop`）用于下方 CORS 配置。

### Firefox（临时加载调试）
1. 在地址栏打开 `about:debugging#/runtime/this-firefox`。
2. 点击 **「临时载入附加组件…」**（Load Temporary Add-on）。
3. 选择 `apps/extension/dist-firefox/manifest.json`。

---

## 服务端 `ZV_CORS_ORIGINS` 配置说明

`zv-server` 默认不放行跨域请求。浏览器扩展与本地或远端 ZeroVault 服务端通信时，`Origin` 请求头为扩展源地址，必须在服务端环境变量 `ZV_CORS_ORIGINS` 中加入对应扩展源（多源用英文逗号 `,` 分隔）：

```bash
# Chrome / Edge / Brave 扩展 Origin + 本地 Web PWA 示例
export ZV_CORS_ORIGINS="chrome-extension://<你的扩展ID>,http://localhost:5173"

# 若同时调试 Firefox（在 about:debugging 查看内部 UUID）
export ZV_CORS_ORIGINS="chrome-extension://<你的Chrome扩展ID>,moz-extension://<你的Firefox内部UUID>,http://localhost:5173"
```

> **提示**：Chrome / Edge 卸载后重新从同一本地路径加载时，扩展 ID 保持不变；若出现 `无法连接到服务端` 或网络层拦截，请优先检查 `zv-server` 日志或扩展卡片上的 ID 是否已准确写入 `ZV_CORS_ORIGINS`。
