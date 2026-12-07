package cc.aiwfg.zerovault.network

import cc.aiwfg.zerovault.model.ZeroVaultException
import java.net.URI
import java.util.Locale

/**
 * 服务端地址规范化与安全校验器：
 * - 默认入口：`https://zerovault.aiwfg.cc`
 * - 强制禁止嵌入 `user:pass@` 凭据或查询参数/片段
 * - 默认阻断非回环明文 `http://`，除非用户显式勾选确认风险
 */
object ServerUrlValidator {
    const val DEFAULT_SERVER_URL: String = "https://zerovault.aiwfg.cc"

    private val LOOPBACK_HOSTS = setOf("localhost", "127.0.0.1", "::1", "[::1]", "10.0.2.2")

    fun isLoopbackHost(host: String): Boolean {
        val lower = host.lowercase(Locale.ROOT).trim()
        return lower in LOOPBACK_HOSTS || Regex("""127(?:\.\d{1,3}){3}""").matches(lower) &&
            lower.split('.').all { (it.toIntOrNull() ?: -1) in 0..255 }
    }

    /**
     * 校验并规范化服务端基础 URL（移除末尾 `/`）。
     * 若为非回环 `http://` 且 [allowInsecureHttp] 为 false，抛出 `INSECURE_URL_BLOCKED`。
     */
    fun normalizeAndValidate(rawUrl: String, allowInsecureHttp: Boolean = false): String {
        val trimmed = rawUrl.trim()
        if (trimmed.isEmpty()) {
            throw ZeroVaultException("INVALID_SERVER_URL", "服务端地址不能为空")
        }
        val uri = try {
            URI(trimmed)
        } catch (e: Exception) {
            throw ZeroVaultException("INVALID_SERVER_URL", "服务端地址格式无效", cause = e)
        }

        val scheme = uri.scheme?.lowercase(Locale.ROOT)
            ?: throw ZeroVaultException("INVALID_SERVER_URL", "服务端地址必须包含 https:// 或 http:// 协议")
        if (scheme != "https" && scheme != "http") {
            throw ZeroVaultException("INVALID_SERVER_URL", "仅支持 https:// 或 http:// 协议")
        }
        if (uri.rawUserInfo != null) {
            throw ZeroVaultException("INVALID_SERVER_URL", "服务端地址禁止包含用户名或密码凭据")
        }
        if (uri.rawQuery != null || uri.rawFragment != null) {
            throw ZeroVaultException("INVALID_SERVER_URL", "服务端基础地址不得包含查询参数或锚点")
        }

        val host = uri.host?.lowercase(Locale.ROOT)
            ?: throw ZeroVaultException("INVALID_SERVER_URL", "服务端地址缺少合法主机名")

        if (scheme == "http" && !isLoopbackHost(host) && !allowInsecureHttp) {
            throw ZeroVaultException(
                "INSECURE_URL_BLOCKED",
                "已阻止非本机明文 HTTP 地址（$trimmed），请改用 HTTPS 或显式确认不安全连接"
            )
        }

        val portPart = if (uri.port != -1) ":${uri.port}" else ""
        val cleanPath = (uri.rawPath ?: "").trimEnd('/')
        return "$scheme://$host$portPart$cleanPath"
    }

    /**
     * 根据规范化 HTTP(S) 基础地址构建安全的 WebSocket 端点（严禁附带 `?token=` 查询参数）。
     */
    fun buildWebSocketUrl(normalizedBaseUrl: String, allowInsecureHttp: Boolean = false): String {
        val clean = normalizeAndValidate(normalizedBaseUrl, allowInsecureHttp)
        val wsBase = when {
            clean.startsWith("https://") -> "wss://" + clean.removePrefix("https://")
            clean.startsWith("http://") -> "ws://" + clean.removePrefix("http://")
            else -> throw ZeroVaultException("INVALID_SERVER_URL", "无法构建 WebSocket 地址")
        }
        val wsUrl = "$wsBase/api/v1/vault/ws"
        require(!wsUrl.contains("?token=")) { "安全违例：WebSocket 地址严禁包含 ?token= 查询参数" }
        return wsUrl
    }
}
