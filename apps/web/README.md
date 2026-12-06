# ZeroVault Web PWA (`@zerovault/web`)

ZeroVault 端到端零知识加密密码库的 Web / PWA 入口，复用 `@zerovault/client`（基于 `zv-wasm`）与 `@zerovault/ui` 跨端工作台。

## 前置准备

1. 构建 `zv-wasm`（首次或修改 Rust 核心后执行）：

```bash
bun run build:wasm
```

2. 安装前端工作区依赖：

```bash
bun install
```

## 本地开发

默认连接地址可通过环境变量 `VITE_DEFAULT_SERVER_URL` 指定（默认 `http://127.0.0.1:8080`）：

```bash
VITE_DEFAULT_SERVER_URL=http://127.0.0.1:8080 bun run dev:web
```

### 配合 `zv-server` 的 CORS 配置

由于浏览器同源策略限制，启动 `zv-server` 时必须通过 `ZV_CORS_ORIGINS` 放行本地开发或预览源地址（多个源用逗号分隔）：

```bash
ZV_BIND=127.0.0.1:8080 \
ZV_DB_PATH=/tmp/zerovault.db \
ZV_CORS_ORIGINS="http://localhost:5173,http://127.0.0.1:5173,http://localhost:4173,http://127.0.0.1:4173" \
cargo run -p zv-server
```

## 生产构建与预览

```bash
bun run build:web
bun run preview:web
```

构建产物位于 `apps/web/dist/`，包含内联或独立分块的 `.wasm` 资产、`manifest.webmanifest` 与 `sw.js`（Service Worker 仅缓存静态壳资源，绝不缓存 `/api/` 与 `/health`）。
