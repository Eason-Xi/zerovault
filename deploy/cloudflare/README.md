# ZeroVault Cloudflare 试用

公网入口为 [https://zerovault.aiwfg.cc/](https://zerovault.aiwfg.cc/)。Cloudflare 命名隧道 zerovault-mac-trial 接收 HTTPS 和 WSS 请求，经本机回环端口把 Web PWA 与 API 发布在同一来源。Axum 使用生产配置和独立的 SQLite 文件。回环端口 17981、17982、17983 分别用于站点、Axum 和隧道就绪检查。

安装目录为 ~/Library/Application Support/ZeroVault-Cloudflare。三个用户级 LaunchAgent 在该 macOS 用户登录期间运行，会重启意外退出的进程。Mac 需保持开机、唤醒、联网和用户登录。当前实例仅供合成数据试用。

## 注册和访问

在本机通过访达前往安装目录，从权限为 0600 的 registration-code 文件读取邀请码。首次用浏览器选择「注册账号」，随后在其他设备打开同一 HTTPS 地址并登录同一账号。在本机更新邀请码文件后，重启 Axum 才会生效。邀请码、恢复码和测试账号凭据均应私下保管。

公网明文 HTTP 的页面请求跳转至 HTTPS，明文 API 请求返回 403。认证、健康检查、WebSocket 和密库 API 保留 Cache-Control: no-store，带内容哈希的静态构建资源允许长时间缓存。WebSocket 使用 ZeroVault 现有首帧认证。当前部署的浏览器来源白名单仅放行站点自身。

## 本地构建和安装

~~~sh
bun install --frozen-lockfile
bun run build:wasm
VITE_DEFAULT_SERVER_URL=https://zerovault.aiwfg.cc VITE_REQUIRE_REGISTRATION_CODE=true bun run build:web
cargo build --locked --release --bin zv-server
~~~

需要 Bun、Rust 和与 Cargo.lock 中 wasm-bindgen 版本匹配的 wasm-bindgen CLI（或 wasm-pack），以及 Go 和 cloudflared。构建后，将目标命名隧道令牌以 0600 权限放在私有安装目录下的 tunnel.token，再执行 python3 deploy/cloudflare/install-local.py。安装器为全新实例生成应用密钥、邀请码和 LaunchAgent，已有实例走升级流程。Cloudflare ingress 首条匹配 zerovault.aiwfg.cc 并转发至 http://127.0.0.1:17981，末条返回 404。DNS 为指向相应隧道的代理 CNAME。

## 停机、重启和升级

停机从入口开始。以下命令也禁用后续登录自动启动，保留 SQLite 与私有配置。

~~~sh
for role in tunnel origin server; do
  launchctl disable "gui/$(id -u)/cc.aiwfg.zerovault.$role"
  launchctl bootout "gui/$(id -u)/cc.aiwfg.zerovault.$role"
done
~~~

恢复时先启动后端，再启动入口。

~~~sh
for role in server origin tunnel; do
  launchctl enable "gui/$(id -u)/cc.aiwfg.zerovault.$role"
  launchctl bootstrap "gui/$(id -u)" "$HOME/Library/LaunchAgents/cc.aiwfg.zerovault.$role.plist"
done
curl --fail --silent --show-error https://zerovault.aiwfg.cc/health
~~~

升级时先在独立工作区构建新版本，并用 go build -o origin deploy/cloudflare/origin.go 构建代理。停机后，把现有 web/、zv-server 和 origin 连同当前数据库备份到仅本机用户可读的目录。应在 Axum 停止后一起备份 SQLite 主文件与存在的 WAL、SHM 文件。用新构建替换上述三个运行产物，保留 server.env、registration-code、tunnel.token 和 SQLite 状态，然后恢复服务。回退时停机并恢复上一版产物。涉及数据库迁移的版本需同时根据迁移兼容性决定是否恢复升级前的备份。

解除公网发布时，先按上述方式停机。Cloudflare 侧只需移除本次新增的 zerovault.aiwfg.cc CNAME 和 zerovault-mac-trial 隧道。安装目录内的 cloudflare.json 和 dns.json 记录了资源标识。

## 2026-12-06 验收

- 本地 main 和部署分支起点均为 9b1d45a。使用锁定依赖构建 Rust Release、WASM 与 Vite PWA，全工作区 TypeScript 检查通过；Rust 服务端 4 项测试、客户端 21 项测试通过。
- 从同一 Cloudflare 公网 HTTPS 地址加载桌面与移动布局，并验证 manifest、Service Worker 和浏览器缓存边界。错误邀请码返回 403，正确邀请码注册返回 201。两个独立浏览器上下文各自完成 WSS 认证，A 写入合成笔记后，B 收到实时通知并自动解密原文。
- 单独重启 Axum 并确认 PID 更换，使用第三个空存储浏览器上下文经原网址登录并再次解密该条目。另运行了改用邀请码的现有公网协议端到端脚本，验证分页同步、并发冲突、会话吊销、修改密码、恢复与主动登出。
- 公网验证通过 Cloudflare 边缘完成，移动布局使用 Chromium 设备模拟。未在实体手机、异地网络或打包版桌面应用上验收，也未验证休眠后恢复。

[Cloudflare Tunnel 部署文档](https://developers.cloudflare.com/tunnel/get-started/)
