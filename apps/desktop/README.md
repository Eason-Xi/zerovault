# ZeroVault Desktop（Tauri v2 全平台桌面端）

ZeroVault Desktop 基于 **Tauri v2 + React + Rust (`zv-core`)** 构建，直接复用了 `@zerovault/ui` 界面组件与 `@zerovault/client` 零知识同步会话状态机，并将全部密码学运算与本地离线存储下沉至原生 Rust 后端。

---

## 目录结构

```text
apps/desktop/
├── package.json                       # @zerovault/desktop 前端工程配置
├── tsconfig.json                      # TypeScript 编译配置
├── vite.config.ts                     # Vite 配置（端口 1420 + zv-wasm 垫片别名）
├── index.html                         # 严格 CSP 桌面入口页
├── README.md                          # 本文档
├── scripts/
│   └── generate-icons.py              # 从 SVG 生成全平台 PNG/ICNS/ICO 图标
├── src/
│   ├── main.tsx                       # React 挂载入口
│   ├── DesktopApp.tsx                 # Tauri 事件订阅与 VaultSession 生命周期桥接
│   ├── crypto/tauri-crypto-provider.ts    # CryptoProvider 原生 IPC 实现（21 个指令）
│   ├── storage/tauri-storage-provider.ts  # StorageProvider SQLite WAL IPC 实现
│   ├── platform/tauri-platform-adapter.ts # 原生剪贴板、系统浏览器、原生文件对话框
│   ├── desktop/native-bridge.ts       # 类型安全的 Tauri IPC 封装
│   └── shims/zv_wasm.ts               # 桌面端无需加载 WASM 的轻量垫片与类型映射
└── src-tauri/
    ├── Cargo.toml                     # 独立 Cargo workspace，直连 crates/zv-core
    ├── build.rs                       # tauri-build 构建脚本
    ├── tauri.conf.json                # Tauri v2 应用标识、窗口、严格 CSP 与打包配置
    ├── capabilities/default.json      # 最小权限清单（仅事件与主窗口控制）
    ├── icons/                         # icon.svg、tray-icon.svg 及生成的多尺寸图标
    └── src/
        ├── lib.rs                     # Tauri 插件装配、窗口关闭隐藏与指令注册
        ├── main.rs                    # 桌面二进制入口
        ├── error.rs                   # 结构化 DesktopError（与 ZvCryptoError 对齐）
        ├── crypto.rs                  # zv-core 原生包装 + ZeroizeOnDrop + 黄金向量单测
        ├── storage.rs                 # rusqlite WAL 离线加密缓存 + 原子 0600 权限
        ├── clipboard.rs               # arboard 安全剪贴板 + SHA-256 比对定时清理
        ├── keychain.rs                # macOS 本机解锁指令与其他平台主密码回退
        ├── platform.rs                # http(s) 外链校验与原生保存/读取文件对话框
        ├── tray.rs                    # 系统托盘菜单（显示/锁定/同步/退出）
        └── shortcuts.rs               # 全局热键注册（CmdOrCtrl+Shift+L / CmdOrCtrl+Alt+V）
```

---

## 原生安全特性

- **零知识原生密码学**：全部 Argon2id、HKDF-SHA256、XChaCha20-Poly1305、TOTP、生成、审计与导入导出均在原生 Rust `zv-core` 执行，生产策略强制校验 Argon2id 参数。
- **内存安全清零**：Rust 侧含敏感口令/密钥的结构体与 `SessionKeyGuard` 均实现 `Zeroize` + `ZeroizeOnDrop`，手动脱敏 `Debug` 输出；锁屏、登出及退出应用时立即清零，绝不将主密码或 `VaultKey` 写入日志。
- **原子安全离线数据库**：本地 `vault.db` 使用 `rusqlite`（`bundled` + WAL + `secure_delete = ON`），仅存密文信封与非敏感账户元数据，类型层面通过 `deny_unknown_fields` 禁止落盘明文密码或 `VaultKey`。Unix 下数据目录强制 `0700`，数据库文件原子创建为 `0600`（无 `0644 -> 0600` 竞态窗口）。
- **防误清安全剪贴板**：复制敏感文本后仅在 Rust 内存驻留其 SHA-256 摘要，并在倒计时结束或锁定时进行常量时间比对——**仅当剪贴板内容仍等于上次写入值时才清空**，绝不误清用户后续复制的其他内容。
- **系统托盘与关闭最小化**：点击窗口关闭按钮默认隐藏到系统托盘保持后台即时锁定能力；通过托盘菜单可执行“立即锁定密码库”（触发 `zv://lock` 事件与内存清零）、“立即同步”（`zv://sync`）或彻底退出。
- **全局热键（支持优雅降级）**：默认尝试注册 `CmdOrCtrl+Shift+L`（立即锁定）与 `CmdOrCtrl+Alt+V`（唤醒主窗口）；若系统权限受限或键位被占用，自动降级而不崩溃。
- **macOS 本机解锁**：指纹 ACL 和应用私有钥匙串分别保护 Touch ID 与 PIN。其他桌面平台继续使用主密码。
- **严格最小权限与 CSP**：`capabilities/default.json` 未向 WebView 暴露任何宽泛 `fs` / `shell` 权限，所有外链打开强制校验证书为 `http://` 或 `https://`，CSP 禁用 `wasm-unsafe-eval` 与任意 `object-src`。

---

## 服务端 CORS 配置（`zv-server`）

部署或本地启动 `zv-server` 时，需在环境变量 `ZV_CORS_ORIGINS` 中加入 Tauri v2 桌面端在各系统 WebView 及开发模式下的 Origin（逗号分隔）：

```bash
ZV_CORS_ORIGINS="tauri://localhost,http://tauri.localhost,http://localhost:1420"
```

> 说明：macOS / Linux WebKit 默认使用 `tauri://localhost`，Windows WebView2 默认使用 `http://tauri.localhost`（或 `https://tauri.localhost`），开发模式 Vite 使用 `http://localhost:1420`。

---

## 本地开发与校验

在仓库根目录安装依赖并生成/更新图标：

```bash
bun install
cd apps/desktop
bun run icons
```

开发联调与静态校验：

```bash
# 前端 TypeScript 检查与构建
cd apps/desktop
bun run typecheck
bun run build

# Rust 检查、单测与二进制编译
cd src-tauri
cargo clippy --all-targets -- -D warnings
cargo test
cargo build

# 启动桌面端实时开发（需安装 tauri-cli：`cargo install tauri-cli --version ^2`）
cd ..
bun run tauri:dev
```

---

## 全平台打包发布（macOS / Windows / Linux）

打包前需安装 Tauri CLI（`cargo install tauri-cli --version "^2"` 或使用 `bunx @tauri-apps/cli`）。

### macOS（`.app` / `.dmg`）

- **前置依赖**：Xcode Command Line Tools（`xcode-select --install`）、Rust target（可选 `aarch64-apple-darwin` / `x86_64-apple-darwin`）。
- **构建命令**：
  ```bash
  cd apps/desktop
  cargo tauri build
  # 通用二进制（Apple Silicon + Intel）：
  # cargo tauri build --target universal-apple-darwin
  ```
- **产物路径**：`apps/desktop/src-tauri/target/release/bundle/macos/ZeroVault.app` 与 `.../bundle/dmg/ZeroVault_*.dmg`。

#### macOS 本机解锁

- 首次连接可在登录页填写服务器地址。已有设备用主密码进入后，在「安全与设置中心」的「本机解锁」区域开启 Touch ID、设置 PIN，或分别关闭。试用服务可填写 `https://zerovault.aiwfg.cc`。
- Touch ID 使用当前指纹集合绑定的系统钥匙串 ACL。PIN 使用同一 Mac 上的独立应用钥匙串项，每次尝试前持久记账，连续错误五次后可用主密码进设置重置。配额由应用和系统钥匙串协作执行。首次登录、新设备与过期设备会话仍走服务端登录。
- 正式签名需提供 Apple 签名身份和授权该 App ID 的 macOS provisioning profile。配置签名 entitlements，使 `com.apple.application-identifier` 与实际签名 App ID 一致，后缀对应 `app.zerovault.desktop`。应用使用该 App ID 作为独立钥匙串访问组。用 `codesign -d --entitlements :- ZeroVault.app` 检查成品。临时签名包可试用主密码和同步，系统拒绝访问应用钥匙串时设置会显示签名授权提示。
- 受保护的钥匙只驻留原生进程，WebView 在本机解锁后接收会话句柄。锁定清除该句柄和原生密钥。旧的快速解锁条目不会被读取或迁移，账户退出时尝试删除旧项。同步仍依赖现有设备会话。

### Windows（`.msi` / `.exe` NSIS）

- **前置依赖**：Visual Studio Build Tools（MSVC + Windows SDK）、Microsoft Edge WebView2 Runtime（Windows 11 默认自带）。
- **构建命令**：
  ```powershell
  cd apps/desktop
  cargo tauri build
  ```
- **产物路径**：`apps/desktop/src-tauri/target/release/bundle/msi/*.msi` 与 `.../bundle/nsis/*-setup.exe`。

### Linux（`.AppImage` / `.deb`）

- **前置依赖（Debian / Ubuntu 示例）**：
  ```bash
  sudo apt-get update
  sudo apt-get install -y \
    libwebkit2gtk-4.1-dev \
    build-essential \
    curl \
    wget \
    file \
    libxdo-dev \
    libssl-dev \
    libayatana-appindicator3-dev \
    librsvg2-dev \
    libsecret-1-dev
  ```
- **构建命令**：
  ```bash
  cd apps/desktop
  cargo tauri build
  ```
- **产物路径**：`apps/desktop/src-tauri/target/release/bundle/appimage/*.AppImage` 与 `.../bundle/deb/*.deb`。
