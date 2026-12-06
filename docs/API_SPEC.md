# ZeroVault HTTP & WebSocket API 契约（API_SPEC v1）

本文档精确描述 `zv-server`（`/api/v1`）的所有 REST 与 WebSocket 接口契约，供 Stage 2（Web PWA / Tauri v2 Desktop / Chrome MV3 Extension）与 CLI 零歧义对接。

---

## 1. 全局传输约定

- **基础前缀**：`/api/v1`（仅健康检查为 `GET /health`）。
- **请求/响应格式**：`Content-Type: application/json`，UTF-8 编码；时间字段均为 RFC 3339 UTC 字符串。
- **请求体大小上限**：`4 MiB`（`4 * 1024 * 1024` 字节），超限返回 `413 Payload Too Large`。
- **安全响应头**：所有响应均注入：
  - `X-Content-Type-Options: nosniff`
  - `X-Frame-Options: DENY`
  - `Cache-Control: no-store`
  - `Referrer-Policy: no-referrer`
- **认证机制**：受保护接口需携带 `Authorization: Bearer <access_token>`。Access Token 为 HS256 JWT（默认有效期 900 秒，含 `sub = user_id`、`dev = device_id`），服务端验签后**实时检查 `devices.revoked == 0`**，因此登出、踢出设备、改密、恢复、Refresh 重放撤销均立即生效（同时即时断开对应的活跃 WebSocket 连接）。
- **速率限制**：认证与高开销保护路由（`prelogin`、`register`、`login`、`refresh`、`rotate-password`、`recover/*`、`vault/ws`）按真实客户端 IP 与规范化邮箱双维度限流（默认 `ZV_RATE_LIMIT_PER_MIN=30` 次/分钟）。超限返回 `429 Too Many Requests` 并附带 `Retry-After`（秒）。
- **可信代理解析（`ZV_TRUSTED_PROXIES`）**：默认仅使用 TCP 对端地址作为限流客户 IP（不盲信可伪造的请求头）；若服务部署于反向代理后，需在 `ZV_TRUSTED_PROXIES` 配置反代 CIDR/IP 列表（逗号分隔），服务端仅在直连对端命中可信代理时自右向左跳过可信代理提取真实客户端 IP。
- **并发与工作池保护**：认证 Argon2id 校验在阻塞线程池配合有界并发信号量执行，排队超时返回 `503 SERVICE_UNAVAILABLE`。

---

## 2. 统一错误体格式与错误码

**所有非 2xx 响应**（包括业务逻辑错误以及 JSON/Query/Path 反序列化拒绝、`404`、`405`、`413`、`415` 等框架级响应）均统一返回以下 `Content-Type: application/json` 错误结构（绝不返回 `text/plain`）：

```json
{
  "error": {
    "code": "INVALID_CREDENTIALS",
    "message": "邮箱或认证凭证无效"
  }
}
```

### 常见错误码对照表

| HTTP 状态码 | `error.code` | 说明 |
| :--- | :--- | :--- |
| `400` | `INVALID_EMAIL` | 邮箱格式非法（含长度超 254、控制字符/空白或结构无效） |
| `400` | `INVALID_KDF_PARAMS` | KDF 参数不满足服务端策略（生产策略下拒绝过弱或超上限参数） |
| `400` | `INVALID_KDF_SALT` | `kdf_salt` Base64url 解码失败或长度不在 `16..=64` 字节 |
| `400` | `INVALID_VERIFIER` | 认证凭证编码或长度非 32 字节（查库前统一返回，防账号枚举），或主凭证与恢复凭证相同 |
| `400` | `INVALID_ENVELOPE` | `CipherEnvelope` 版本、算法、nonce(24B) 或 ct 长度非法（封装 VaultKey 信封 `ct` 必须固定 48 字节） |
| `400` | `ENVELOPE_TOO_LARGE` | 单条同步记录 `envelope.ct` 解码后超过 `256 KiB`（262,144 字节）上限 |
| `400` | `INVALID_REVISION` | `since_revision < 0`、`expected_revision < 0`，或新建记录时 `expected_revision != 0` |
| `400` | `BATCH_TOO_LARGE` | 单次 `POST /vault/sync` 超过 1000 条记录上限 |
| `400` | `SCOPE_MISMATCH` | 尝试修改既有记录的 `record_scope` |
| `400` | `INVALID_JSON` / `INVALID_QUERY` / `INVALID_PATH` | JSON 请求体、URL 查询参数或路径参数格式/类型非法 |
| `400` | `INVALID_CONTENT_TYPE` / `REQUEST_ERROR` | 缺失 `Content-Type: application/json`、缺 WS 升级头或其他格式错误 |
| `400` | `QUERY_TOKEN_FORBIDDEN` | 请求 `/api/v1/vault/ws` 时试图通过 `?token=` 查询参数传递 JWT |
| `401` | `MISSING_TOKEN` / `INVALID_AUTH_HEADER` / `INVALID_TOKEN` | 缺失、格式错误或已过期/签名无效的 Access JWT |
| `401` | `DEVICE_NOT_FOUND` / `SESSION_REVOKED` / `USER_NOT_FOUND` | 设备或用户记录不存在，或会话已被撤销 |
| `401` | `INVALID_CREDENTIALS` | 登录或改密原密码校验失败 |
| `401` | `INVALID_RECOVERY_CREDENTIALS` | 恢复码或邮箱校验失败 |
| `401` | `INVALID_REFRESH_TOKEN` | Refresh Token 无效、过期或对应设备已注销 |
| `401` | `REFRESH_TOKEN_REUSED` | 检测到已轮换旧 Refresh Token 重放，该设备会话已被立即吊销 |
| `403` | `REGISTRATION_DISABLED` | 服务端配置 `ZV_ALLOW_REGISTRATION=false` 关闭注册 |
| `403` | `ORIGIN_NOT_ALLOWED` | WebSocket 握手 `Origin` 不在 `ZV_CORS_ORIGINS` 白名单或编码非法 |
| `404` | `NOT_FOUND` / `DEVICE_NOT_FOUND` | 请求的路由不存在，或踢出设备时未找到目标设备 |
| `405` | `METHOD_NOT_ALLOWED` | 请求的 HTTP 方法不被该路由支持 |
| `409` | `EMAIL_OR_USER_EXISTS` | 邮箱或 `user_id` 已被注册 |
| `413` | `PAYLOAD_TOO_LARGE` | 请求体超过 `4 MiB` 上限 |
| `429` | `RATE_LIMITED` | 触发速率限制或 WS 并发连接配额上限，附带 `Retry-After` 响应头 |
| `500` | `INTERNAL_ERROR` | 服务端内部异常（不暴露内部细节） |
| `503` | `SERVER_BUSY` | Argon2id 并发认证信号量排队超时，请稍后重试（附带 `Retry-After`） |

---

## 3. 健康检查

### `GET /health`
- **认证**：无
- **响应 `200 OK`**：
```json
{
  "status": "ok",
  "version": "0.1.0"
}
```

---

## 4. 认证与账户接口

### `POST /api/v1/auth/prelogin`
获取用户 KDF 参数与 Salt（未知邮箱返回确定性伪 Salt，防账号枚举）。
- **请求体**：
```json
{
  "email": "alice@example.com"
}
```
- **响应 `200 OK`**：
```json
{
  "kdf": {
    "algorithm": "argon2id",
    "version": 19,
    "m_cost_kib": 65536,
    "t_cost": 3,
    "p_cost": 1
  },
  "kdf_salt": "<43-char base64url>"
}
```

### `POST /api/v1/auth/register`
注册零知识账户并签发首台设备会话令牌。
- **请求体**：
```json
{
  "user_id": "550e8400-e29b-41d4-a716-446655440000",
  "email": "alice@example.com",
  "kdf": { "algorithm": "argon2id", "version": 19, "m_cost_kib": 65536, "t_cost": 3, "p_cost": 1 },
  "kdf_salt": "<43-char base64url>",
  "auth_verifier": "<43-char base64url>",
  "recovery_auth_verifier": "<43-char base64url>",
  "master_wrapped_vault_key": { "v": 1, "alg": "xchacha20poly1305", "nonce": "...", "ct": "..." },
  "recovery_wrapped_vault_key": { "v": 1, "alg": "xchacha20poly1305", "nonce": "...", "ct": "..." },
  "device_name": "Web Browser",
  "platform": "web"
}
```
- **响应 `201 Created`**：
```json
{
  "user_id": "550e8400-e29b-41d4-a716-446655440000",
  "device_id": "7d4b8c10-...",
  "access_token": "<JWT>",
  "expires_in": 900,
  "refresh_token": "<43-char base64url>",
  "refresh_expires_at": "2027-01-05T05:00:00Z"
}
```

### `POST /api/v1/auth/login`
校验主密码派生的 `auth_verifier`，新建设备会话并返回 `master_wrapped_vault_key`。
- **请求体**：
```json
{
  "email": "alice@example.com",
  "auth_verifier": "<43-char base64url>",
  "device_name": "Chrome Extension",
  "platform": "extension"
}
```
- **响应 `200 OK`**：
```json
{
  "user_id": "550e8400-e29b-41d4-a716-446655440000",
  "device_id": "9f12a340-...",
  "access_token": "<JWT>",
  "expires_in": 900,
  "refresh_token": "<43-char base64url>",
  "refresh_expires_at": "2027-01-05T05:00:00Z",
  "kdf": { "algorithm": "argon2id", "version": 19, "m_cost_kib": 65536, "t_cost": 3, "p_cost": 1 },
  "kdf_salt": "<43-char base64url>",
  "master_wrapped_vault_key": { "v": 1, "alg": "xchacha20poly1305", "nonce": "...", "ct": "..." }
}
```

### `POST /api/v1/auth/refresh`
Refresh Token 轮换。旧 `refresh_token` 仅允许成功使用一次，重复提交会触发重放检测并吊销整台设备。
- **请求体**：`{ "refresh_token": "<43-char base64url>" }`
- **响应 `200 OK`**：同 `register` 响应结构（`user_id`, `device_id`, `access_token`, `expires_in`, `refresh_token`, `refresh_expires_at`）。

### `POST /api/v1/auth/logout`
- **认证**：Bearer JWT
- **请求体**：空
- **响应 `200 OK`**：`{ "revoked": true }`

### `POST /api/v1/auth/rotate-password`
已登录状态下修改主密码，原子更新新密码认证资料并撤销除当前设备外的所有其他设备会话。
- **认证**：Bearer JWT
- **请求体**：
```json
{
  "old_auth_verifier": "<43-char base64url>",
  "new_kdf": { "algorithm": "argon2id", "version": 19, "m_cost_kib": 65536, "t_cost": 3, "p_cost": 1 },
  "new_kdf_salt": "<43-char base64url>",
  "new_auth_verifier": "<43-char base64url>",
  "new_master_wrapped_vault_key": { "v": 1, "alg": "xchacha20poly1305", "nonce": "...", "ct": "..." }
}
```
- **响应 `200 OK`**：`{ "rotated": true }`

### `POST /api/v1/auth/recover/challenge`
恢复第一步：校验恢复码派生的 `recovery_auth_verifier`，换取恢复封装的 `VaultKey` 信封。
- **请求体**：
```json
{
  "email": "alice@example.com",
  "recovery_auth_verifier": "<43-char base64url>"
}
```
- **响应 `200 OK`**：
```json
{
  "user_id": "550e8400-e29b-41d4-a716-446655440000",
  "recovery_wrapped_vault_key": { "v": 1, "alg": "xchacha20poly1305", "nonce": "...", "ct": "..." }
}
```

### `POST /api/v1/auth/recover/complete`
恢复第二步：使用客户端解封后重新封装的 `new_master_wrapped_vault_key` 重置主密码，原子撤销所有设备旧会话（既有加密数据零丢失）。
- **请求体**：
```json
{
  "email": "alice@example.com",
  "recovery_auth_verifier": "<43-char base64url>",
  "new_kdf": { "algorithm": "argon2id", "version": 19, "m_cost_kib": 65536, "t_cost": 3, "p_cost": 1 },
  "new_kdf_salt": "<43-char base64url>",
  "new_auth_verifier": "<43-char base64url>",
  "new_master_wrapped_vault_key": { "v": 1, "alg": "xchacha20poly1305", "nonce": "...", "ct": "..." }
}
```
- **响应 `200 OK`**：`{ "recovered": true }`

---

## 5. 零知识同步与 WebSocket 接口

### 修订号（`revision`）与乐观并发语义

- 每个用户拥有单调严格递增的整数 `current_revision`（初始 `0`）。
- 每条密文记录（`item` 或 `folder`）持有其最后一次成功写入时的全局 `revision`。
- 推送变更时客户端必须携带上次拉取已知的服务端 `expected_revision`（**本地新建记录为 `0`**）：
  - 若 `existing.revision == expected_revision`（或记录不存在且 `expected_revision == 0`），则接受该条并将用户 `current_revision` 加 `1` 赋予该记录；
  - 若 `existing.revision != expected_revision`，则拒绝写入该条（绝不静默覆盖），将其放进 `conflicts` 并附带完整的 `server_record`（含服务端最新 `revision` 与 `envelope`），由客户端安全保留冲突副本并合并刷新。
  - 若一批中无任何记录被接受，用户的 `current_revision` 保持不变。

### `GET /api/v1/vault/sync?since_revision=<n>[&limit=<m>]`
- **认证**：Bearer JWT（`since_revision` 默认为 `0`，不得 `< 0`；可选 `limit` 范围为 `1..=1000`，越界返回 `400 INVALID_QUERY`）
- **响应 `200 OK`**：在单次一致的只读快照事务内返回所有 `revision > since_revision` 的加密记录（按 `revision` 升序）：
```json
{
  "latest_revision": 42,
  "has_more": false,
  "records": [
    {
      "id": "aaaaaaaa-...",
      "record_scope": "item",
      "revision": 42,
      "deleted": false,
      "updated_at": "2026-12-06T05:10:00Z",
      "envelope": { "v": 1, "alg": "xchacha20poly1305", "nonce": "...", "ct": "..." }
    }
  ]
}
```
> **分页游标说明**：若 `has_more == true`，客户端应将下次请求的 `since_revision` 推进至本页 `records.last().revision` 继续拉取；仅当 `has_more == false` 时再将本地 `last_synced_revision` 推进至 `latest_revision`。

### `POST /api/v1/vault/sync`
- **认证**：Bearer JWT
- **请求体**（单批最多 1000 条、单条 `ct` 解码长度 `<= 256 KiB`、整批请求体 `<= 4 MiB`）：
```json
{
  "changes": [
    {
      "id": "aaaaaaaa-...",
      "record_scope": "item",
      "expected_revision": 0,
      "deleted": false,
      "envelope": { "v": 1, "alg": "xchacha20poly1305", "nonce": "...", "ct": "..." }
    }
  ]
}
```
- **响应 `200 OK`**：
```json
{
  "new_revision": 43,
  "accepted": [
    {
      "id": "aaaaaaaa-...",
      "record_scope": "item",
      "revision": 43,
      "updated_at": "2026-12-06T05:12:00Z"
    }
  ],
  "conflicts": [
    {
      "id": "bbbbbbbb-...",
      "record_scope": "item",
      "expected_revision": 12,
      "server_record": {
        "id": "bbbbbbbb-...",
        "record_scope": "item",
        "revision": 15,
        "deleted": false,
        "updated_at": "2026-12-06T05:11:00Z",
        "envelope": { "v": 1, "alg": "xchacha20poly1305", "nonce": "...", "ct": "..." }
      }
    }
  ]
}
```

### `GET /api/v1/vault/ws`
WebSocket 实时同步变更订阅（只通知增量信号，不传密文或明文）。
- **禁止查询参数**：**严禁通过 `?token=` 传递 JWT**（避免泄露至反代日志、浏览器历史或 Tracing），携带 `?token=` 将直接返回 `400 QUERY_TOKEN_FORBIDDEN`。
- **Origin 校验**：当 `ZV_CORS_ORIGINS` 非空且非 `*` 时，若请求 `Origin` 不在白名单中（或非有效 UTF-8），返回 `403 ORIGIN_NOT_ALLOWED`。
- **并发连接配额**：单用户最多 `16` 条并发 WS 连接，全局最多 `10,000` 条并发 WS 连接。
- **认证方式**（二选一）：
  1. **原生客户端 / CLI / Desktop**：在升级握手时附带 `Authorization: Bearer <access_token>`（非 `Bearer` 前缀返回 `401 INVALID_AUTH_HEADER`；并发超限返回 HTTP `429 RATE_LIMITED`）。
  2. **浏览器端（Web PWA / 扩展）**：直接建立无鉴权头 WebSocket 连接后，**必须在 5 秒内发送首帧 JSON 认证文本**：
     ```json
     {
       "type": "auth",
       "access_token": "<access_token>"
     }
     ```
     - 认证成功：服务端发送 `{ "type": "auth_ok" }` 文本帧后开始推送业务事件；
     - 认证失败 / 超时 / 并发超限：服务端先发送 `{ "type": "auth_error", "code": "...", "message": "..." }`，随后立即发送 Close Frame 断连。
- **主动断连与 Close Code 约定**：
  - `4001`（`auth_error` / `token_expired`）：首帧认证失败，或会话内 Access JWT 到达过期时间 `exp`；
  - `4003`（`session_revoked`）：触发 `logout`、`DELETE /devices/{id}`、Refresh 重放撤销、改密（踢出其他设备）或恢复重置（踢出全设备）时**立即主动断开活跃连接**；
  - `4008`（`AUTH_TIMEOUT`）：浏览器连接建立超过 5 秒未发送首帧认证消息；
  - `4029`（`RATE_LIMITED`）：首帧认证后超出单用户/全局 WS 并发上限。
  - 心跳探测：服务端每 30 秒发送 WebSocket `Ping` 保活，连接退出自动清理通道。
- **服务端下发业务变更文本帧格式**：当该用户通过 `POST /api/v1/vault/sync` 有至少一条记录被接受时，立即广播给名下全部在线连接：
```json
{
  "type": "vault_updated",
  "revision": 43,
  "source_device_id": "7d4b8c10-..."
}
```
客户端收到通知后比对 `revision > local_last_synced_revision`（可跳过自身 `source_device_id`）并触发 `GET /api/v1/vault/sync?since_revision=...`。

---

## 6. 设备管理接口

### `GET /api/v1/devices`
- **认证**：Bearer JWT（注：`last_seen_at` 在注册、登录与 `refresh` 轮换令牌时刷新）
- **响应 `200 OK`**（不含敏感 token 哈希）：
```json
{
  "devices": [
    {
      "id": "7d4b8c10-...",
      "device_name": "MacBook Pro",
      "platform": "desktop",
      "revoked": false,
      "created_at": "2026-12-06T04:00:00Z",
      "last_seen_at": "2026-12-06T05:00:00Z",
      "is_current": true
    }
  ]
}
```

### `DELETE /api/v1/devices/{id}`
- **认证**：Bearer JWT
- **响应 `200 OK`**：`{ "revoked": true, "device_id": "7d4b8c10-..." }`（设备不存在或不属于当前用户返回 `404 DEVICE_NOT_FOUND`）。

---

## 7. Stage 2 对接重要注意事项

1. **CORS 与前置 TLS 反代建议**：服务端默认不开放跨域；部署测试 Web PWA（如 `http://localhost:5173`）、Tauri（`tauri://localhost` / `http://tauri.localhost`）或浏览器扩展（`chrome-extension://<id>`）时，必须在服务端配置 `ZV_CORS_ORIGINS`（逗号分隔）。生产环境必须在前置 Nginx/Caddy/Traefik 终止 TLS（HTTPS），并建议补充 `Strict-Transport-Security: max-age=63072000; includeSubDomains` 与 `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'`，同时配置 `ZV_TRUSTED_PROXIES`。
2. **WebSocket 首帧认证迁移（重要）**：浏览器客户端（Web PWA / 扩展）请连接不带任何查询参数的 `wss://<host>/api/v1/vault/ws`，在 `onopen` 后立即发送 `JSON.stringify({ type: "auth", access_token })`，收到 `type === "auth_ok"` 后开启同步监听；若收到 Close `4001`（过期）需自动静默 Refresh 并重连，收到 `4003`（被踢出/已撤销）需触发本地登出锁定。
3. **禁止空降或省略 AAD**：调用 `zv-wasm` 或 `zv-core` 加解密任何记录时，`user_id`、`record_id` 与 `record_scope`（`"item"` | `"folder"`）必须与服务端存储一致，且解密后必须校验 `decrypted.id === record_id` 并以密文内 `deleted_at` 作为权威删除态。
4. **冲突保护**：推变更前先执行本地变更加密再推；遇到 `conflicts` 时必须先把本地冲突记录另存为新 UUID 副本或提示用户合并，再覆盖本地旧 `revision` 记录。
