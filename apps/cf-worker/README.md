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

## 首次部署

以下命令用于获准上线后。从 `apps/cf-worker/` 执行。

1. 使用 `npx wrangler login` 登录目标 Cloudflare 账号。运行 `npx wrangler d1 create zerovault-db` 后，把返回的 `database_id` 填入模板，再执行 `npx wrangler d1 migrations apply zerovault-db --remote`。
2. 在 `wrangler.jsonc` 配置 `ZV_CORS_ORIGINS`，逗号分隔填写实际前端来源。Web 同域无需填写。桌面和扩展按实际运行环境填写 `tauri://localhost`、`http://tauri.localhost`、`chrome-extension://<扩展 ID>` 等确切来源。设置 `ZV_ALLOW_REGISTRATION=false` 会关闭注册，即使已配置邀请码。
3. 分别用 `openssl rand -hex 32` 生成 `ZV_JWT_SECRET` 与 `ZV_PRELOGIN_PEPPER`。邀请码通过可选的 `ZV_REGISTRATION_CODE` 启用，使用另一个随机值。首次可将这些变量写到权限为 `0600` 的 `.env.production`，通过 `npx wrangler deploy --secrets-file .env.production` 随代码注入。现有 Worker 可用以下命令逐项更新，命令会立即部署新版本。[Cloudflare Secrets](https://developers.cloudflare.com/workers/configuration/secrets/)
   ```sh
   npx wrangler secret put ZV_JWT_SECRET
   npx wrangler secret put ZV_PRELOGIN_PEPPER
   npx wrangler secret put ZV_REGISTRATION_CODE
   ```
4. 用 `workers.dev` 或临时子域测试 `/health`、邀请码、加密同步、刷新和 WebSocket，再安排正式切换。公开域名可对 `/api/v1/auth/*` 及 `/api/v1/vault/ws` 配置 Cloudflare WAF 速率规则，按区的套餐选择可用计数维度及周期。正式只使用自定义域名时，将 `workers_dev` 与 `preview_urls` 设为 `false`，让公开流量统一经过自定义域名的 WAF。

## 前端与域名切换

- **Workers Static Assets**。先在仓库根目录生成 WASM 并构建 Web（`bun run build:wasm`、`bun run build:web`），启用模板中的 `assets` 块，使 `../web/dist` 和 API 同域。模板让 `/health` 和 `/api/*` 优先进入 Worker，其余路径使用静态资源和 SPA 回退。[Cloudflare 静态资源](https://developers.cloudflare.com/workers/static-assets/)
- **Cloudflare Pages**。可独立托管 Web 构建产物。将 Pages 的真实来源加入 API 白名单，并在客户端配置 Worker 服务地址。
- **迁移密码库**。切换前暂停旧库写入、完成最后一次同步，并逐账号导出 `.zvbak`。在新库以同邮箱重新注册，保存新恢复码，再导入备份并核对条目、文件夹及 TOTP。详细步骤见 [迁移说明](SECURITY_NOTES.md#从-sqlite-迁移至-d1)。
- **迁移主机名**。保留旧 Tunnel 配置和 CNAME 值以便回退。先解除 `zerovault.aiwfg.cc` 的旧 Tunnel 主机名及冲突 CNAME，再启用模板中的 Custom Domain 路由。用 `https://zerovault.aiwfg.cc/health` 确认 `runtime` 为 `cloudflare-workers`，随后在 Mac 离线时验证交付客户端仍能同步。验收后再停用旧服务。若回退，先保留新库新增记录的加密备份，再解除 Worker 域名、恢复 Tunnel 路由。[Cloudflare Custom Domains](https://developers.cloudflare.com/workers/configuration/routing/custom-domains/)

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
