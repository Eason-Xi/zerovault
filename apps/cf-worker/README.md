# ZeroVault Cloudflare 同步后端

Hono 提供现有 `/api/v1` 接口，D1 保存加密记录与会话元数据，`VaultHub` 按用户串行提交修订并通过可休眠的 WebSocket 推送变更。主密码、VaultKey 和条目明文只在客户端处理。Workers 使用 WebCrypto PBKDF2-SHA256 二次存储认证凭证。算法差异和运行边界见 [安全说明](SECURITY_NOTES.md)。

| 路径 | 内容 |
| --- | --- |
| `src/routes/`、`src/crypto/` | HTTP 与 WebSocket 入口、凭证校验 |
| `src/storage/d1.ts`、`migrations/0001_init.sql` | D1 查询、原子事务和迁移 |
| `src/durable/vault-hub.ts` | 单用户修订队列、WebSocket 广播和撤销 |
| `wrangler.jsonc`、`.dev.vars.example` | 资源绑定、同域静态托管及本地配置 |
| `tests/` | SQLite 适配器、真实 workerd、WASM 客户端及 CLI 回归 |

## 本地验证

准备 Node.js 22 或更新版本、Bun、Rust 的 `wasm32-unknown-unknown` target，以及与根 `Cargo.lock` 中版本一致的 `wasm-bindgen-cli`。

```sh
cd apps/cf-worker
npm ci --workspaces=false
npm run typecheck
npm test
```

`npm test` 默认从当前 checkout 编译真实 WASM 和 `zv`，缓存写入本目录的 `.wrangler/`。也可用 `ZV_WASM_PKG_DIR` 和 `ZV_CLI_BIN` 指向同版本的现成产物。构建依赖已缓存时可设 `CARGO_NET_OFFLINE=true` 运行。

本地调试可复制 `.dev.vars.example` 为 `.dev.vars`，填入两个独立的随机 secret，再运行 `npm run db:migrate:local` 和 `npm run dev`。本地 D1 和 Durable Object 状态保存在 `.wrangler/`。

## Cloudflare 部署

`production` 环境在 `https://zerovault.aiwfg.cc` 提供 Web PWA 和同步 API。Worker 为 `zerovault-sync`，D1 为 `zerovault-db`，Durable Object 为 SQLite-backed `VaultHub`（迁移 `v1`）。`/health` 和 `/api/*` 进入 Worker，其余路径由 Workers Static Assets 提供。正式域名通过精确 Worker Route 接管，Tunnel 和代理 CNAME 保留用于回滚。 [Web 入口](https://zerovault.aiwfg.cc/) · [健康检查](https://zerovault.aiwfg.cc/health) · [Cloudflare 静态资源](https://developers.cloudflare.com/workers/static-assets/)

从仓库根目录构建 WASM 和 Web。将邀请码表单绑定到构建所采用的服务端地址。

```sh
bun install --frozen-lockfile
bun run build:wasm
VITE_DEFAULT_SERVER_URL=https://zerovault.aiwfg.cc \
  VITE_REQUIRE_REGISTRATION_CODE=true bun run build:web
```

在 `apps/cf-worker/` 核对已登录账号，再执行迁移、预检和部署。

```sh
npm ci --workspaces=false
npx wrangler whoami
npm run db:migrate:remote
npx wrangler deploy --env production --dry-run
npx wrangler deploy --env production
```

首次部署到空白账号时，用 `wrangler d1 create` 新建 D1，把 UUID 写入对应环境的绑定。为 `ZV_JWT_SECRET`、`ZV_PRELOGIN_PEPPER` 和 `ZV_REGISTRATION_CODE` 各生成 32 字节随机值，把权限为 `0600` 的仓库外文件传给 `wrangler deploy --secrets-file <路径>`。正常更新会保留已有 Secrets。可用 `wrangler secret list --env production` 核对 Secret 名称。 [D1 迁移](https://developers.cloudflare.com/d1/reference/migrations/) · [Cloudflare Secrets](https://developers.cloudflare.com/workers/configuration/secrets/)

`ZV_CORS_ORIGINS` 精确放行两个 Tauri 来源、Workers Web、原 Web 来源，以及本次 Chromium 分发包的固定扩展来源。使用该构建的 `manifest.key` 公钥可重建同 ID 分发包。Firefox 的来源由实际安装 UUID 决定，取得真实 `moz-extension://` 来源后再加入白名单。

### 2026-12-09 公网验收

- 部署版本 `6bece10c-03c9-42f0-ae5f-3c384fc69205`。远端 D1 已应用 `0001_init.sql`，`/health` 返回 `runtime: cloudflare-workers` 并带 `Cache-Control: no-store`。
- 浏览器和实际 `zv` CLI 均拒绝错误邀请码，使用正确邀请码注册后可退出重登。两端各创建一条合成记录并成功跨端解密。CLI 从上一修订拉取 1 条，再次同步拉取 0 条，修订不变。
- 公网 WSS 首帧返回 `auth_ok`，收到 `vault_updated` 后 Web 自动拉取。Web 踢出 CLI 后，WSS 返回 `4003 session_revoked`，原 Access 与 Refresh Token 均返回 HTTP 401。
- CORS 预检对五个白名单来源均返回精确的 `Access-Control-Allow-Origin`。陌生来源未获得 CORS 放行，WSS 握手返回 403。旧 Tunnel 的 `/health` 同时通过。
- 本地 Worker 测试 24 项通过，包括真实 workerd、D1、Durable Object、WASM 和 `zv` CLI 互操作。
- 两个合成账户及关联测试记录已从新 D1 定向清理，外键检查通过。

## 切换与回滚

1. 先以新试用账户访问 Worker Web，或将客户端的服务端地址配置为 Worker URL。若需要 `vault.aiwfg.cc`，先经确认在独立子域绑定 Worker，使用新域名重建 Web，并更新 CORS 与客户端地址。现有 Tunnel 域名可以继续用于回退。 [Cloudflare Custom Domains](https://developers.cloudflare.com/workers/configuration/routing/custom-domains/)
2. 迁移旧账号前先确认范围。用户在旧库完成同步并暂停写入，在可信客户端导出加密 `.zvbak`，另保存旧库快照。新库用同邮箱受邀注册，客户端解密备份后立即用新 VaultKey 加密同步，跨端核对条目、文件夹与 TOTP。旧认证哈希和会话留在旧库。 [密文迁移步骤](SECURITY_NOTES.md#从-sqlite-迁移至-d1)
3. 若试用需要回退，先保存新库新增记录的加密备份，再把客户端指回 `https://zerovault.aiwfg.cc` 并登录旧账号。两库之间需要人工核对和导入。后续 Worker 发布出问题时，可用 `wrangler rollback --env production <上一版本ID>` 回退代码，D1 与 Durable Object 数据需要单独恢复。 [Cloudflare 版本回滚](https://developers.cloudflare.com/workers/versions-and-deployments/rollbacks/)

### 将现有域名切换到 Workers

2026-12-09（北京时间）使用 Workers 已有 D1 作为正式库，切换前的两个 D1 账户均保留。旧库保留在本机。冻结前生成 `~/Library/Application Support/ZeroVault-Cloudflare/migration-backups/zerovault-20261209-103141.sqlite3.p7m`，对应 JSON 清单记录校验结果。备份通过逐字节还原、SQLite 完整性与外键检查。冻结后复核旧库账户修订和记录元数据与备份一致。

- Worker 版本 `0f239acd-ef93-4761-9133-d811777dd108`，精确 Route 为 `https://zerovault.aiwfg.cc/*`，现有 Tunnel 代理 CNAME 保持。
- 正式域名 `/health` 返回 `runtime: cloudflare-workers`。正式 Web 域名、`tauri://localhost`、`http://tauri.localhost` 均通过 CORS 预检。默认使用正式域名的既有桌面 DMG 可继续使用原地址。
- 使用独立合成账号通过 Web 注册与重新登录，Web 和 `zv` CLI 双向同步及解密。浏览器 WSS 收到 `auth_ok` 和 `vault_updated`。验收后按 UUID 和邮箱定向清理测试账号，D1 外键检查通过。

需要迁移旧库账号时，先执行导出、导入及核对。使用 Workers 现有库时，从备份并冻结旧库开始。

1. 用各账户的可信客户端完成旧库最后一次同步，暂停客户端编辑并导出 `.zvbak`。保留旧库加密快照，在导出和导入时计算同一 `.zvbak` 文件的 SHA-256。导入会重新加密条目并分配新 ID，使用账户、有效条目和文件夹计数及客户端解密验收核对结果。已删除条目保留在旧库快照中。
2. 完成切换前备份后，停止并禁用旧 Axum LaunchAgent 来阻断旧库写入。Cloudflare Tunnel 与本机代理继续运行。在此阶段正式域名 API 短时不可用。冻结后核对旧库计数及修订，如发现与备份时不符，先恢复旧服务再重新备份。迁移账号时还需重新同步并导出。

   ```sh
   launchctl bootout "gui/$(id -u)/cc.aiwfg.zerovault.server"
   launchctl disable "gui/$(id -u)/cc.aiwfg.zerovault.server"
   ```

3. 以 `VITE_DEFAULT_SERVER_URL=https://zerovault.aiwfg.cc` 重新构建 Web，保留 CORS 中的该域名与客户端来源。部署 Worker 后，在 Cloudflare 为 `zerovault-sync` 创建精确 HTTPS Worker Route `https://zerovault.aiwfg.cc/*`，保留 Tunnel 的代理 CNAME。检查正式域名 `/health` 的 `runtime` 为 `cloudflare-workers`，随后用 Web、CLI 和 WSS 复测同步。迁移账号时再用可信客户端核对迁移结果。 [Cloudflare Worker Routes](https://developers.cloudflare.com/workers/configuration/routing/routes/)

4. 若需回滚，先重启旧 Axum 并检查回环健康接口。然后用切换时记录的 `ZV_CF_ZONE_ID` 和 `ZV_CF_ROUTE_ID` 撤销该域名的新增 Worker Route。命令用环境中的 Cloudflare API Token，权限需包含 `Workers Routes Write`。最后确认公网 `/health` 已由旧隧道服务响应。 [删除 Worker Route](https://developers.cloudflare.com/api/workers/routes/methods/delete/)

   ```sh
   ZV_CF_ZONE_ID=c5196c8841bb0451535f38404f7f05aa
   ZV_CF_ROUTE_ID=59349c32df224de4bc812b027c34f9c9

   launchctl enable "gui/$(id -u)/cc.aiwfg.zerovault.server"
   launchctl bootstrap "gui/$(id -u)" "$HOME/Library/LaunchAgents/cc.aiwfg.zerovault.server.plist"
   curl -fsS --retry 5 --retry-connrefused http://127.0.0.1:17982/health

   printf 'Authorization: Bearer %s\n' "$CLOUDFLARE_API_TOKEN" |
     curl -fsS --header @- -X DELETE \
       "https://api.cloudflare.com/client/v4/zones/${ZV_CF_ZONE_ID:?}/workers/routes/${ZV_CF_ROUTE_ID:?}" |
     jq -e '.success == true'

   curl -fsS https://zerovault.aiwfg.cc/health | jq -e '.status == "ok" and .runtime != "cloudflare-workers"'
   ```

   已通过 Wrangler 登录并且账号有 `Workers Routes Write` 时，可在 `apps/cf-worker` 下使用下面的命令替换上面的 Route 删除命令。用前述步骤恢复旧 Axum 并确认回环健康，再删除 Route。重新切换会生成新的 Route ID，删除前先核对 Route ID 和匹配模式。

   ```sh
   npx wrangler auth token --json | jq -er '"Authorization: Bearer " + .token' |
     curl -fsS --header @- -X DELETE \
       "https://api.cloudflare.com/client/v4/zones/${ZV_CF_ZONE_ID:?}/workers/routes/${ZV_CF_ROUTE_ID:?}" |
     jq -e '.success == true'
   ```

   如还需将 Workers 入口恢复到切换前的应用版本，在 `apps/cf-worker` 下执行 `npx wrangler rollback 6bece10c-03c9-42f0-ae5f-3c384fc69205 --env production`。版本回滚保留 D1 和 Durable Object 数据。 [Cloudflare 版本回滚](https://developers.cloudflare.com/workers/versions-and-deployments/rollbacks/)

## Free 与 Paid

Cloudflare Workers Paid 的基础价格为每账户每月 5 美元。以下为 2026-12-07 核对的主要配额，超额费率见各官方计费页。

| 项目 | Free | Paid 含量 |
| --- | --- | --- |
| Workers 请求 | 100,000 次/日 | 1,000 万次/月 |
| Workers CPU | 每次最多 10 ms | 每月含 3,000 万 CPU ms，单次默认上限 30 s，可调到 5 min |
| D1 读取 / 写入 | 500 万 / 10 万行/日 | 250 亿 / 5,000 万行/月 |
| D1 库体积 / Time Travel | 每库 500 MB / 7 天 | 每库 10 GB / 30 天 |
| SQLite Durable Objects 请求 / 时长 | 100,000 次 / 13,000 GB-s 每日 | 100 万次 / 400,000 GB-s 每月 |

WebSocket 升级计入请求，Durable Object 入站数据消息按 20 条折算一次请求，出站帧和入站协议级 Ping 不计入该项。可休眠期间不计 DO 时长。Free 支持本项目的 SQLite Durable Objects，但上线前应验证生产 PBKDF2 和大批量同步的 CPU 用量。若经常触及 10 ms，选择 Paid。 [Workers 定价](https://developers.cloudflare.com/workers/platform/pricing/)、[D1 定价](https://developers.cloudflare.com/d1/platform/pricing/)、[D1 限额](https://developers.cloudflare.com/d1/platform/limits/)、[Durable Objects 定价](https://developers.cloudflare.com/durable-objects/platform/pricing/)
