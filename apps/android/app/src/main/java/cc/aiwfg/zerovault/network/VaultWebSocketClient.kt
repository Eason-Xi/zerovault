package cc.aiwfg.zerovault.network

import cc.aiwfg.zerovault.crypto.NativeCryptoBridge
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.longOrNull
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import kotlin.math.min

sealed interface VaultWsEvent {
    data object Authenticated : VaultWsEvent
    data class VaultUpdated(val revision: Long, val sourceDeviceId: String?) : VaultWsEvent
    data class SessionRevoked(val reason: String) : VaultWsEvent
    data class Disconnected(val code: Int, val reason: String, val willReconnect: Boolean) : VaultWsEvent
}

@Serializable
private class FirstFrameAuth(
    val type: String = "auth",
    @SerialName("access_token") val accessToken: String
)

/**
 * ZeroVault 实时同步 WebSocket 客户端，严格遵循 `docs/API_SPEC.md` 安全约定：
 * 1. **严禁 `?token=` 查询参数**：直接连接纯净 `/api/v1/vault/ws`；
 * 2. **首帧 JSON 认证**：连接打开后立即发送 `{"type":"auth","access_token":"..."}`，等待 `auth_ok`；
 * 3. **Close `4003`（`session_revoked`）立即主动永久停连**：彻底杜绝被踢设备重连风暴，并回调强制登出；
 * 4. **Close `4001`（过期/认证失败）**：单飞刷新令牌成功后指数退避重连，失败即停连。
 */
class VaultWebSocketClient(
    normalizedBaseUrl: String,
    private val scope: CoroutineScope,
    private val accessTokenProvider: () -> String?,
    private val refreshAccessToken: suspend (rejectedToken: String) -> String?,
    private val onEvent: (VaultWsEvent) -> Unit,
    private val httpClient: OkHttpClient = defaultWsHttpClient(),
    private val json: Json = NativeCryptoBridge.DefaultJson,
    private val baseReconnectDelayMs: Long = 2_000L,
    private val maxReconnectDelayMs: Long = 60_000L,
    private val maxReconnectAttempts: Int = 10,
    allowInsecureHttp: Boolean = false
) {
    val wsUrl: String = ServerUrlValidator.buildWebSocketUrl(normalizedBaseUrl, allowInsecureHttp)

    private val permanentlyStopped = AtomicBoolean(false)
    private val reconnectAttempts = AtomicInteger(0)
    private val authenticated = AtomicBoolean(false)

    @Volatile
    private var activeSocket: WebSocket? = null

    @Volatile
    private var reconnectJob: Job? = null

    fun connect() {
        permanentlyStopped.set(false)
        reconnectAttempts.set(0)
        openSocket()
    }

    fun disconnect(permanent: Boolean = true) {
        if (permanent) {
            permanentlyStopped.set(true)
        }
        reconnectJob?.cancel()
        reconnectJob = null
        activeSocket?.close(1000, "client_disconnect")
        activeSocket = null
    }

    private fun openSocket() {
        if (permanentlyStopped.get()) return
        val token = accessTokenProvider() ?: return
        check(!wsUrl.contains("?token=")) { "安全违例：禁止通过 ?token= 传递认证令牌" }

        activeSocket?.cancel()
        authenticated.set(false)
        val request = Request.Builder()
            .url(wsUrl)
            .build()

        activeSocket = httpClient.newWebSocket(request, object : WebSocketListener() {
            override fun onOpen(webSocket: WebSocket, response: Response) {
                if (!permanentlyStopped.get()) {
                    webSocket.send(json.encodeToString(FirstFrameAuth(accessToken = token)))
                }
            }

            override fun onMessage(webSocket: WebSocket, text: String) {
                if (activeSocket === webSocket && !permanentlyStopped.get()) handleTextFrame(text)
            }

            override fun onClosing(webSocket: WebSocket, code: Int, reason: String) {
                webSocket.close(code, reason)
                if (activeSocket === webSocket && code == CLOSE_SESSION_REVOKED) {
                    stopPermanentlyForRevocation(reason.ifBlank { "session_revoked" })
                }
            }

            override fun onClosed(webSocket: WebSocket, code: Int, reason: String) {
                if (activeSocket !== webSocket) return
                activeSocket = null
                handleCloseCode(code, reason, token)
            }

            override fun onFailure(webSocket: WebSocket, t: Throwable, response: Response?) {
                if (activeSocket !== webSocket) return
                activeSocket = null
                if (permanentlyStopped.get()) return
                scheduleReconnect(code = -1, reason = t.message ?: "network_failure")
            }
        })
    }

    private fun handleTextFrame(text: String) {
        if (text.length > 8192) return
        val obj = try {
            json.parseToJsonElement(text).jsonObject
        } catch (_: Exception) {
            return
        }
        when ((obj["type"] as? JsonPrimitive)?.content) {
            "auth_ok" -> {
                if (!authenticated.compareAndSet(false, true)) return
                reconnectAttempts.set(0)
                onEvent(VaultWsEvent.Authenticated)
            }
            "auth_error" -> {
                val code = (obj["code"] as? JsonPrimitive)?.content.orEmpty()
                if (code == "SESSION_REVOKED" || code == "REFRESH_TOKEN_REUSED") {
                    stopPermanentlyForRevocation(code)
                }
            }
            "vault_updated" -> {
                if (!authenticated.get()) return
                val revision = (obj["revision"] as? JsonPrimitive)?.longOrNull ?: return
                val sourceDeviceId = (obj["source_device_id"] as? JsonPrimitive)?.content
                onEvent(VaultWsEvent.VaultUpdated(revision, sourceDeviceId))
            }
        }
    }

    private fun handleCloseCode(code: Int, reason: String, token: String) {
        if (permanentlyStopped.get()) return
        when (code) {
            CLOSE_SESSION_REVOKED -> {
                // Close 4003：强制永久停止重连，防止重连风暴
                stopPermanentlyForRevocation(reason.ifBlank { "session_revoked" })
            }
            CLOSE_AUTH_EXPIRED -> {
                // Close 4001：先尝试单飞静默刷新 token，再退避重连
                scheduleReconnect(code = code, reason = reason, rejectedToken = token)
            }
            1000 -> {
                onEvent(VaultWsEvent.Disconnected(code, reason, willReconnect = false))
            }
            else -> {
                scheduleReconnect(code = code, reason = reason)
            }
        }
    }

    private fun stopPermanentlyForRevocation(reason: String) {
        permanentlyStopped.set(true)
        reconnectJob?.cancel()
        reconnectJob = null
        activeSocket?.close(1000, "session_revoked")
        activeSocket = null
        onEvent(VaultWsEvent.SessionRevoked(reason))
        onEvent(VaultWsEvent.Disconnected(CLOSE_SESSION_REVOKED, reason, willReconnect = false))
    }

    private fun scheduleReconnect(code: Int, reason: String, rejectedToken: String? = null) {
        if (permanentlyStopped.get()) return
        val attempt = reconnectAttempts.incrementAndGet()
        if (attempt > maxReconnectAttempts) {
            onEvent(VaultWsEvent.Disconnected(code, reason, willReconnect = false))
            return
        }
        onEvent(VaultWsEvent.Disconnected(code, reason, willReconnect = true))
        val backoffMs = min(baseReconnectDelayMs * (1L shl min(attempt - 1, 5)), maxReconnectDelayMs)

        reconnectJob?.cancel()
        reconnectJob = scope.launch {
            delay(backoffMs)
            if (permanentlyStopped.get()) return@launch
            if (rejectedToken != null) {
                val refreshed = try {
                    refreshAccessToken(rejectedToken)
                } catch (_: Exception) {
                    null
                }
                if (refreshed == null) {
                    permanentlyStopped.set(true)
                    onEvent(VaultWsEvent.Disconnected(code, "refresh_failed", willReconnect = false))
                    return@launch
                }
            }
            openSocket()
        }
    }

    companion object {
        const val CLOSE_AUTH_EXPIRED = 4001
        const val CLOSE_SESSION_REVOKED = 4003
        const val CLOSE_AUTH_TIMEOUT = 4008
        const val CLOSE_RATE_LIMITED = 4029

        fun defaultWsHttpClient(): OkHttpClient = OkHttpClient.Builder()
            .pingInterval(30, TimeUnit.SECONDS)
            .connectTimeout(15, TimeUnit.SECONDS)
            .readTimeout(0, TimeUnit.MILLISECONDS)
            .followRedirects(false)
            .followSslRedirects(false)
            .build()
    }
}
