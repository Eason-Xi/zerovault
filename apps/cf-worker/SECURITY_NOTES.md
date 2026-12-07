# ZeroVault Workers 安全与迁移说明

## 零知识与二次凭证哈希

客户端在本地用 Argon2id v19 派生主密钥，默认使用 64 MiB、3 次迭代和 1 个并行通道，再用 HKDF-SHA256 域分离。恢复码来自独立的 256 位随机数。VaultKey 封装和条目加解密都由客户端使用 XChaCha20-Poly1305 完成。D1 保存原样密文信封、邮箱、同步元数据和二次哈希后的验证凭证。

Rust 服务端将 32 字节认证凭证存为二次 Argon2id PHC 哈希。Workers 使用原生 WebCrypto 的 PBKDF2-SHA256，100,000 次迭代、独立 32 字节随机盐，保存为 `pbkdf2-sha256$100000$<salt_b64u>$<dk_b64u>` 并用 `crypto.subtle.timingSafeEqual` 比较。该选择避免在共享 Workers isolate 中运行内存密集的二次 Argon2id。存储哈希无法直接作为认证凭证使用。随机恢复凭证具有高熵，主密码认证凭证虽有 256 位输出，其抗猜测强度仍取决于实际主密码及客户端 Argon2id。 [Cloudflare WebCrypto](https://developers.cloudflare.com/workers/runtime-apis/web-crypto/)

未知邮箱的预登录伪盐由 `HMAC-SHA256(pepper, "zerovault-v1-prelogin-salt|" || canonical_email)` 生成。未知账号与错误凭证使用相同状态码和单次 PBKDF2 校验。自定义 KDF 参数或自定义盐长度可与默认 KDF 轮廓不同。实际数据库查询和边缘调度也会有波动。

短效 JWT 检查 HS256 签名、`sub`、`dev`、`iat`、`exp` 和 `jti`。设备是撤销单元。Refresh Token 只保留 SHA-256 摘要，D1 在同一事务中判定已消费令牌、轮换或撤销设备。密码和恢复码更新使用已校验的凭证哈希作为写入条件，避免并发改密后接受旧凭证。应用日志仅记录结构化事件，关闭默认请求访问日志与追踪以降低误传查询令牌被采集的风险。

## 同步与 WebSocket

- 同一用户的同步写入进入同一 `VaultHub` 队列。DO 读取已存在的修订并逐条校验 `expected_revision`。D1 `batch` 原子更新用户修订号及密文，修订或会话条件失效时由 SQL 约束回滚整批。冲突返回服务端记录，成功提交后广播最新修订。 [D1 batch](https://developers.cloudflare.com/d1/worker-api/d1-database/)
- 单条密文最多 256 KiB、单批最多 1,000 条、请求体最多 4 MiB。拉取按请求的条数及 8 MiB 信封预算分页，`has_more` 为真时现有客户端继续用末条修订号拉取。极端情况下冲突信封超过 8 MiB 会返回 JSON `413 PAYLOAD_TOO_LARGE`，整批无写入，拆小批次后可重试。
- 原生 Bearer 握手直连 `VaultHub`。浏览器在 Worker 内 5 秒首帧认证，再桥接到同一用户的休眠连接。每用户最多 16 条，D1 对全服务的 10,000 条连接租约做原子配额检查。连接关闭会释放租约，遗漏的租约随 JWT 到期回收。DO 用 WebSocket 附件保存设备和过期时间，可从休眠恢复，撤销发送 Close `4003`，到期发送 `4001`。
- Workers WebSocket API 自动应答入站协议级 Ping，也支持唤醒前自动应答应用层文本 `ping`。与 Rust 服务端的传输差异是 Workers 无公开 API 主动按 30 秒发送协议级 Ping。已验证客户端使用通知、断线重连和 REST 游标继续同步。浏览器桥接端本身走标准 Workers WebSocket，休眠发生在用户的 Durable Object 端。 [Cloudflare WebSockets](https://developers.cloudflare.com/durable-objects/best-practices/websockets/)
- 限流器在单 isolate 内按 `CF-Connecting-IP` 和规范化账号分别计数，IPv6 归并至 /64，公网可叠加 Cloudflare WAF。Origin 白名单只接受确切来源，同源浏览器和无 Origin 的原生客户端依照各自握手协议进入。
- Worker 路由产生的错误返回统一 JSON。Cloudflare 在请求进入 Worker 前拒绝或在平台限制触发时中止请求，响应格式由 Cloudflare 决定。WS 撤销通知遇到临时 RPC 失败会重试，HTTP 会话撤销以已提交的 D1 状态为准。

## 从 SQLite 迁移至 D1

1. 旧服务仍在线时，逐账号同步所有设备，暂停编辑并导出 `.zvbak`，保管独立的备份密码与原始 SQLite 快照。
2. 原服务的 Argon2id PHC 与 Workers 的 PBKDF2 格式不同，旧账号和会话不能直接搬用。每位用户用原邮箱在 D1 重新注册，单独保存新恢复码。
3. 在客户端用备份密码解密导入 `.zvbak`。客户端使用新 VaultKey 重新加密再同步。逐账号用第二台设备检查条目、文件夹及 TOTP，确认备份覆盖了需要迁移的数据。新账户会重新建立 UUID、会话和修订历史。
4. 域名切换后，各端用新账户重新登录。Mac 离线验收成功后归档旧服务。若恢复旧 Tunnel，先备份切换后在新库写入的条目，两套后台之间不存在自动合并。
