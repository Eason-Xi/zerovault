package cc.aiwfg.zerovault.model

/** ZeroVault 统一应用异常（服务端 API 错误码 + 原生密码学错误 + 本地安全错误） */
class ZeroVaultException(
    val code: String,
    override val message: String,
    val httpStatus: Int? = null,
    val retryAfterSeconds: Long? = null,
    cause: Throwable? = null
) : Exception(message, cause) {
    val isSessionTerminated: Boolean
        get() = httpStatus == 401 && code in SESSION_TERMINATED_CODES

    val localizedMessageZh: String
        get() = ERROR_MESSAGES_ZH[code] ?: message

    companion object {
        private val SESSION_TERMINATED_CODES = setOf(
            "REFRESH_TOKEN_REUSED",
            "SESSION_REVOKED",
            "DEVICE_NOT_FOUND",
            "USER_NOT_FOUND",
            "INVALID_REFRESH_TOKEN"
        )

        val ERROR_MESSAGES_ZH: Map<String, String> = mapOf(
            "INVALID_EMAIL" to "邮箱格式无效，请检查后重试",
            "INVALID_KDF_PARAMS" to "密钥派生参数不符合安全要求",
            "INVALID_KDF_SALT" to "密钥盐值格式无效",
            "INVALID_VERIFIER" to "认证凭证格式无效",
            "INVALID_ENVELOPE" to "密文信封格式或完整性校验失败",
            "ENVELOPE_TOO_LARGE" to "单条记录密文超过 256 KiB 上限",
            "BATCH_TOO_LARGE" to "单次同步条目数超过上限",
            "QUERY_TOKEN_FORBIDDEN" to "安全策略禁止在 WebSocket 查询参数中传递令牌",
            "INVALID_CREDENTIALS" to "邮箱或主密码错误",
            "INVALID_RECOVERY_CREDENTIALS" to "邮箱或恢复码无效，请检查后重试",
            "INVALID_REFRESH_TOKEN" to "登录会话已失效，请重新登录",
            "REFRESH_TOKEN_REUSED" to "检测到刷新令牌重放异常，当前设备会话已被安全吊销，请重新登录",
            "SESSION_REVOKED" to "当前设备会话已被撤销，请重新登录",
            "DEVICE_NOT_FOUND" to "设备会话已失效或已被移除",
            "INVALID_REGISTRATION_CODE" to "注册邀请码缺失或无效",
            "REGISTRATION_DISABLED" to "当前服务端已关闭新用户注册",
            "EMAIL_OR_USER_EXISTS" to "该邮箱已注册，请直接登录",
            "RATE_LIMITED" to "请求过于频繁，请稍后再试",
            "SERVER_BUSY" to "服务端认证繁忙，请稍后重试",
            "CRYPTO_ERROR" to "密码学校验失败，主密码、PIN 或密文可能不正确",
            "PIN_INVALID_FORMAT" to "PIN 码必须为 6 至 12 位数字",
            "PIN_ATTEMPTS_EXCEEDED" to "PIN 连续输错 5 次，本地 PIN 密钥已自动销毁，请使用主密码解锁",
            "BIOMETRIC_INVALIDATED" to "系统生物识别信息已变更，请使用主密码解锁后重新开启生物识别",
            "INSECURE_URL_BLOCKED" to "默认阻止非本机明文 HTTP 连接，请使用 HTTPS 或显式确认风险"
        )
    }
}
