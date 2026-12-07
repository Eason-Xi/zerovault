package cc.aiwfg.zerovault.network

import cc.aiwfg.zerovault.crypto.NativeCryptoBridge
import cc.aiwfg.zerovault.model.ApiErrorEnvelope
import cc.aiwfg.zerovault.model.AuthSessionResponse
import cc.aiwfg.zerovault.model.DeviceListResponse
import cc.aiwfg.zerovault.model.HealthResponse
import cc.aiwfg.zerovault.model.LoginRequest
import cc.aiwfg.zerovault.model.LoginResponse
import cc.aiwfg.zerovault.model.LogoutResponse
import cc.aiwfg.zerovault.model.PasswordRotationPayload
import cc.aiwfg.zerovault.model.PreloginRequest
import cc.aiwfg.zerovault.model.PreloginResponse
import cc.aiwfg.zerovault.model.RecoverChallengeRequest
import cc.aiwfg.zerovault.model.RecoverChallengeResponse
import cc.aiwfg.zerovault.model.RecoverCompleteRequest
import cc.aiwfg.zerovault.model.RecoverCompleteResponse
import cc.aiwfg.zerovault.model.RecoveryRotationPayload
import cc.aiwfg.zerovault.model.RefreshRequest
import cc.aiwfg.zerovault.model.RegisterRequest
import cc.aiwfg.zerovault.model.RevokeDeviceResponse
import cc.aiwfg.zerovault.model.RotatePasswordResponse
import cc.aiwfg.zerovault.model.SyncPullResponse
import cc.aiwfg.zerovault.model.SyncPushChange
import cc.aiwfg.zerovault.model.SyncPushRequest
import cc.aiwfg.zerovault.model.SyncPushResponse
import cc.aiwfg.zerovault.model.ZeroVaultException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import java.io.IOException
import java.util.concurrent.TimeUnit

data class SessionTokens(
    val userId: String,
    val deviceId: String,
    val accessToken: String,
    val refreshToken: String,
    val expiresIn: Long,
    val refreshExpiresAt: String
) {
    override fun toString(): String = "SessionTokens(userId=$userId, deviceId=$deviceId, tokens=[REDACTED])"
}

/**
 * 令牌托管回调接口：与客户端会话存储解耦，支持单飞 Refresh 原子更新与重放异常强制登出。
 */
interface TokenSessionStore {
    fun currentTokens(): SessionTokens?
    fun saveTokens(tokens: SessionTokens)
    fun clearTokens()
    fun onForceLogout(reasonCode: String, message: String)

    fun replaceTokens(expected: SessionTokens, replacement: SessionTokens): Boolean {
        if (currentTokens() != expected) return false
        saveTokens(replacement)
        return true
    }

    fun terminate(expected: SessionTokens, error: ZeroVaultException) {
        if (currentTokens() != expected) return
        clearTokens()
        onForceLogout(error.code, error.localizedMessageZh)
    }
}

/**
 * ZeroVault REST API 客户端，严格对齐 `docs/API_SPEC.md`：
 * - 禁用自动重定向（防止 Authorization Bearer 泄露）
 * - 支持受邀注册码 `registration_code`
 * - 单飞 [refreshMutex] 并发锁：多协程并发遇到 401 时仅发出一次 `POST /api/v1/auth/refresh`，杜绝轮换重放误杀
 * - 收到 `401 REFRESH_TOKEN_REUSED` / `SESSION_REVOKED` 立即强制本地登出并清理令牌
 */
class ZeroVaultApiClient(
    baseUrl: String,
    allowInsecureHttp: Boolean = false,
    private val tokenStore: TokenSessionStore? = null,
    private val httpClient: OkHttpClient = defaultHttpClient(),
    private val json: Json = NativeCryptoBridge.DefaultJson
) {
    val normalizedBaseUrl: String = ServerUrlValidator.normalizeAndValidate(baseUrl, allowInsecureHttp)
    private val refreshMutex = Mutex()

    suspend fun health(): HealthResponse = executeJson("GET", "/health", bodyJson = null, auth = false)

    suspend fun prelogin(email: String): PreloginResponse =
        executeJson("POST", "/api/v1/auth/prelogin", json.encodeToString(PreloginRequest(email)), auth = false)

    suspend fun register(request: RegisterRequest): AuthSessionResponse {
        val resp: AuthSessionResponse =
            executeJson("POST", "/api/v1/auth/register", json.encodeToString(request), auth = false)
        tokenStore?.saveTokens(
            SessionTokens(
                userId = resp.userId,
                deviceId = resp.deviceId,
                accessToken = resp.accessToken,
                refreshToken = resp.refreshToken,
                expiresIn = resp.expiresIn,
                refreshExpiresAt = resp.refreshExpiresAt
            )
        )
        return resp
    }

    suspend fun login(request: LoginRequest): LoginResponse {
        val resp: LoginResponse =
            executeJson("POST", "/api/v1/auth/login", json.encodeToString(request), auth = false)
        tokenStore?.saveTokens(
            SessionTokens(
                userId = resp.userId,
                deviceId = resp.deviceId,
                accessToken = resp.accessToken,
                refreshToken = resp.refreshToken,
                expiresIn = resp.expiresIn,
                refreshExpiresAt = resp.refreshExpiresAt
            )
        )
        return resp
    }

    /**
     * 单飞 Refresh Token 轮换：
     * 若调用方传入导致 401 的旧 [failedAccessToken]，且此时另一并发协程已完成刷新，
     * 则直接复用最新有效令牌而不重复提交已轮换的旧 refresh_token！
     */
    suspend fun refreshSingleFlight(failedAccessToken: String? = null): SessionTokens {
        val store = tokenStore
            ?: throw ZeroVaultException("INVALID_REFRESH_TOKEN", "当前未配置令牌会话存储")

        return refreshMutex.withLock {
            val latest = store.currentTokens()
                ?: throw ZeroVaultException("INVALID_REFRESH_TOKEN", "本地会话令牌缺失，请重新登录")

            if (failedAccessToken != null && latest.accessToken != failedAccessToken) {
                return@withLock latest
            }

            try {
                val resp: AuthSessionResponse = executeJsonRaw(
                    method = "POST",
                    path = "/api/v1/auth/refresh",
                    bodyJson = json.encodeToString(RefreshRequest(latest.refreshToken)),
                    bearerToken = null
                )
                val updated = SessionTokens(
                    userId = resp.userId,
                    deviceId = resp.deviceId,
                    accessToken = resp.accessToken,
                    refreshToken = resp.refreshToken,
                    expiresIn = resp.expiresIn,
                    refreshExpiresAt = resp.refreshExpiresAt
                )
                check(updated.userId == latest.userId && updated.deviceId == latest.deviceId) { "刷新令牌响应与当前会话不一致" }
                check(store.replaceTokens(latest, updated)) { "会话已变更，刷新结果已丢弃" }
                updated
            } catch (e: ZeroVaultException) {
                if (e.isSessionTerminated || e.httpStatus == 401) {
                    store.terminate(latest, e)
                }
                throw e
            }
        }
    }

    suspend fun logout(): LogoutResponse {
        val resp: LogoutResponse = executeJson("POST", "/api/v1/auth/logout", bodyJson = "", auth = true)
        tokenStore?.clearTokens()
        return resp
    }

    suspend fun rotatePassword(payload: PasswordRotationPayload): RotatePasswordResponse =
        executeJson("POST", "/api/v1/auth/rotate-password", json.encodeToString(payload), auth = true)

    suspend fun rotateRecoveryKey(payload: RecoveryRotationPayload): Map<String, Boolean> =
        executeJson("POST", "/api/v1/auth/rotate-recovery", json.encodeToString(payload), auth = true)

    suspend fun recoverChallenge(request: RecoverChallengeRequest): RecoverChallengeResponse =
        executeJson("POST", "/api/v1/auth/recover/challenge", json.encodeToString(request), auth = false)

    suspend fun recoverComplete(request: RecoverCompleteRequest): RecoverCompleteResponse =
        executeJson("POST", "/api/v1/auth/recover/complete", json.encodeToString(request), auth = false)

    suspend fun pullSync(sinceRevision: Long, limit: Int = 200): SyncPullResponse {
        require(sinceRevision >= 0) { "sinceRevision 不得为负数" }
        require(limit in 1..1000) { "limit 必须在 1..1000 之间" }
        return executeJson(
            method = "GET",
            path = "/api/v1/vault/sync?since_revision=$sinceRevision&limit=$limit",
            bodyJson = null,
            auth = true
        )
    }

    suspend fun pushSync(changes: List<SyncPushChange>): SyncPushResponse {
        require(changes.size <= 1000) { "单次同步推送不得超过 1000 条记录" }
        return executeJson(
            method = "POST",
            path = "/api/v1/vault/sync",
            bodyJson = json.encodeToString(SyncPushRequest(changes)),
            auth = true
        )
    }

    suspend fun listDevices(): DeviceListResponse =
        executeJson("GET", "/api/v1/devices", bodyJson = null, auth = true)

    suspend fun revokeDevice(deviceId: String): RevokeDeviceResponse =
        executeJson("DELETE", "/api/v1/devices/$deviceId", bodyJson = null, auth = true)

    private suspend inline fun <reified T> executeJson(
        method: String,
        path: String,
        bodyJson: String?,
        auth: Boolean
    ): T {
        if (!auth) {
            return executeJsonRaw(method, path, bodyJson, bearerToken = null)
        }
        val initial = tokenStore?.currentTokens()
            ?: throw ZeroVaultException("MISSING_TOKEN", "尚未登录或访问令牌缺失")
        val initialToken = initial.accessToken

        return try {
            executeJsonRaw(method, path, bodyJson, bearerToken = initialToken)
        } catch (e: ZeroVaultException) {
            if (e.httpStatus == 401 && e.code in RECOVERABLE_ACCESS_TOKEN_CODES) {
                val refreshed = refreshSingleFlight(failedAccessToken = initialToken)
                try {
                    executeJsonRaw(method, path, bodyJson, bearerToken = refreshed.accessToken)
                } catch (retry: ZeroVaultException) {
                    if (retry.isSessionTerminated) tokenStore.terminate(refreshed, retry)
                    throw retry
                }
            } else {
                if (e.isSessionTerminated) {
                    tokenStore.terminate(initial, e)
                }
                throw e
            }
        }
    }

    private suspend inline fun <reified T> executeJsonRaw(
        method: String,
        path: String,
        bodyJson: String?,
        bearerToken: String?
    ): T = withContext(Dispatchers.IO) {
        val url = "$normalizedBaseUrl$path"
        val reqBuilder = Request.Builder()
            .url(url)
            .header("Accept", "application/json")
            .header("Cache-Control", "no-store")

        if (bearerToken != null) {
            reqBuilder.header("Authorization", "Bearer $bearerToken")
        }

        val mediaType = "application/json; charset=utf-8".toMediaType()
        when (method) {
            "GET" -> reqBuilder.get()
            "DELETE" -> reqBuilder.delete()
            "POST" -> {
                val payload = (bodyJson ?: "{}").toRequestBody(mediaType)
                reqBuilder.post(payload)
            }
            else -> error("不支持的 HTTP 方法: $method")
        }

        val response = try {
            httpClient.newCall(reqBuilder.build()).execute()
        } catch (e: IOException) {
            throw ZeroVaultException("NETWORK_ERROR", "网络连接失败：${e.message ?: "请检查网络或服务端地址"}", cause = e)
        }

        response.use { resp ->
            val rawBody = resp.body?.let { body ->
                val source = body.source()
                if (source.request(MAX_RESPONSE_BYTES + 1)) {
                    throw ZeroVaultException("RESPONSE_TOO_LARGE", "服务端响应超出大小限制")
                }
                source.readUtf8()
            }.orEmpty()
            if (resp.isSuccessful) {
                return@withContext try {
                    json.decodeFromString<T>(rawBody)
                } catch (e: Exception) {
                    throw ZeroVaultException(
                        "SERIALIZATION_ERROR",
                        "解析服务端响应失败",
                        httpStatus = resp.code,
                        cause = e
                    )
                }
            }

            val retryAfter = resp.header("Retry-After")?.toLongOrNull()
            val parsedError = try {
                json.decodeFromString<ApiErrorEnvelope>(rawBody).error
            } catch (_: Exception) {
                null
            }
            throw ZeroVaultException(
                code = parsedError?.code ?: "HTTP_${resp.code}",
                message = parsedError?.message ?: "服务端返回错误（HTTP ${resp.code}）",
                httpStatus = resp.code,
                retryAfterSeconds = retryAfter
            )
        }
    }

    companion object {
        private val RECOVERABLE_ACCESS_TOKEN_CODES = setOf("INVALID_TOKEN", "MISSING_TOKEN")
        private const val MAX_RESPONSE_BYTES = 16L * 1024 * 1024

        fun defaultHttpClient(): OkHttpClient = OkHttpClient.Builder()
            .connectTimeout(15, TimeUnit.SECONDS)
            .readTimeout(30, TimeUnit.SECONDS)
            .writeTimeout(30, TimeUnit.SECONDS)
            .followRedirects(false)
            .followSslRedirects(false)
            .build()
    }
}
