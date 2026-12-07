package cc.aiwfg.zerovault.security

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import cc.aiwfg.zerovault.crypto.CryptoEngine
import cc.aiwfg.zerovault.crypto.NativeCryptoBridge
import cc.aiwfg.zerovault.model.PinWrappedVaultKey
import cc.aiwfg.zerovault.model.ZeroVaultException
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.security.KeyStore
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

@Serializable
data class PersistedPinState(
    val userId: String,
    val deviceId: String,
    val wrapped: PinWrappedVaultKey,
    val failedAttempts: Int = 0
)

/** 持久化 PIN 状态存储接口（生产要求同步落盘，重启 App 绝不清零失败计数） */
interface PinStateStore {
    fun load(): PersistedPinState?
    fun save(state: PersistedPinState)
    fun clear()
}

class SharedPrefsPinStateStore(
    context: Context,
    private val json: Json = NativeCryptoBridge.DefaultJson
) : PinStateStore {
    private val prefs = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    override fun load(): PersistedPinState? {
        val stored = prefs.getString(KEY_STATE, null)?.split('.', limit = 2) ?: return null
        if (stored.size != 2) return null
        return try {
            val cipher = Cipher.getInstance(TRANSFORMATION)
            val key = keyStore.getKey(KEY_ALIAS, null) as? SecretKey ?: return null
            val decoder = Base64.getUrlDecoder()
            cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, decoder.decode(stored[0])))
            val plain = cipher.doFinal(decoder.decode(stored[1]))
            try {
                json.decodeFromString<PersistedPinState>(plain.decodeToString())
            } finally {
                plain.fill(0)
            }
        } catch (_: Exception) {
            null
        }
    }

    override fun save(state: PersistedPinState) {
        val key = keyStore.getKey(KEY_ALIAS, null) as? SecretKey ?: generateKey()
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, key)
        val plain = json.encodeToString(state).encodeToByteArray()
        try {
            val encoder = Base64.getUrlEncoder().withoutPadding()
            val stored = encoder.encodeToString(cipher.iv) + "." + encoder.encodeToString(cipher.doFinal(plain))
            check(prefs.edit().putString(KEY_STATE, stored).commit()) { "PIN 状态写入失败" }
        } finally {
            plain.fill(0)
        }
    }

    override fun clear() {
        keyStore.deleteEntry(KEY_ALIAS)
        check(prefs.edit().clear().commit()) { "PIN 状态清理失败" }
    }

    private val keyStore: KeyStore get() = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    private fun generateKey(): SecretKey {
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        generator.init(KeyGenParameterSpec.Builder(KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256).build())
        return generator.generateKey()
    }

    companion object {
        private const val PREFS_NAME = "zv_pin_unlock_state"
        private const val KEY_STATE = "pin_state_json"
        private const val KEY_ALIAS = "zerovault_pin_envelope_v1"
        private const val TRANSFORMATION = "AES/GCM/NoPadding"
    }
}

sealed interface PinUnlockOutcome {
    data class Success(val vaultKeyB64: String) : PinUnlockOutcome {
        override fun toString() = "Success([REDACTED])"
    }
    data class WrongPin(val remainingAttempts: Int) : PinUnlockOutcome
    data object LockedOutAndWiped : PinUnlockOutcome
    data object NotConfigured : PinUnlockOutcome
}

/**
 * 本地 PIN 码快速解锁管理器（与 macOS 桌面端 0.1.2 交互与安全策略完全对齐）：
 * - PIN 须为 6~12 位纯数字，由 Rust Argon2id + XChaCha20-Poly1305 封装 `VaultKey`（AAD 绑定 `userId` + `deviceId`）
 * - 强制 **5 次连续失败限额**，失败次数持久化落盘（重启 App 不清零）
 * - 达到 5 次失败自动销毁本地 PIN 封装密钥并强制回退**主密码解锁**
 */
class PinUnlockManager(
    private val crypto: CryptoEngine,
    private val store: PinStateStore
) {
    fun isConfigured(userId: String, deviceId: String): Boolean {
        val state = store.load() ?: return false
        return state.userId == userId && state.deviceId == deviceId && state.failedAttempts < MAX_ATTEMPTS
    }

    fun remainingAttempts(userId: String, deviceId: String): Int {
        val state = store.load() ?: return 0
        if (state.userId != userId || state.deviceId != deviceId) return 0
        return (MAX_ATTEMPTS - state.failedAttempts).coerceAtLeast(0)
    }

    @Synchronized
    fun enablePin(
        userId: String,
        deviceId: String,
        vaultKeyB64: String,
        pin: String,
        confirmation: String
    ) {
        validatePinPair(pin, confirmation)
        val wrapped = crypto.wrapVaultKeyWithPin(
            userId = userId,
            deviceId = deviceId,
            vaultKeyB64 = vaultKeyB64,
            pin = pin
        )
        store.save(
            PersistedPinState(
                userId = userId,
                deviceId = deviceId,
                wrapped = wrapped,
                failedAttempts = 0
            )
        )
    }

    @Synchronized
    fun unlockWithPin(userId: String, deviceId: String, pin: String): PinUnlockOutcome {
        val state = store.load() ?: return PinUnlockOutcome.NotConfigured
        if (state.userId != userId || state.deviceId != deviceId) {
            return PinUnlockOutcome.NotConfigured
        }
        if (state.failedAttempts >= MAX_ATTEMPTS) {
            store.clear()
            return PinUnlockOutcome.LockedOutAndWiped
        }
        // 在 KDF 之前同步持久化尝试次数，防止验证中途结束进程来重置次数。
        val reserved = state.copy(failedAttempts = state.failedAttempts + 1)
        store.save(reserved)
        if (!isValidPinSyntax(pin)) return finishFailedAttempt(reserved.failedAttempts)

        val vaultKeyB64 = try {
            crypto.unwrapVaultKeyWithPin(
                userId = userId,
                deviceId = deviceId,
                pin = pin,
                wrapped = state.wrapped
            )
        } catch (_: Exception) {
            return finishFailedAttempt(reserved.failedAttempts)
        }
        store.save(state.copy(failedAttempts = 0))
        return PinUnlockOutcome.Success(vaultKeyB64)
    }

    @Synchronized
    fun disablePin() {
        store.clear()
    }

    private fun finishFailedAttempt(nextFailures: Int): PinUnlockOutcome {
        return if (nextFailures >= MAX_ATTEMPTS) {
            // 超限立即永久销毁 PIN 封装密文与盐值，强制回退主密码
            store.clear()
            PinUnlockOutcome.LockedOutAndWiped
        } else {
            PinUnlockOutcome.WrongPin(remainingAttempts = MAX_ATTEMPTS - nextFailures)
        }
    }

    companion object {
        const val MIN_PIN_LENGTH = 6
        const val MAX_PIN_LENGTH = 12
        const val MAX_ATTEMPTS = 5

        fun isValidPinSyntax(pin: String): Boolean =
            pin.length in MIN_PIN_LENGTH..MAX_PIN_LENGTH && pin.all { it in '0'..'9' }

        fun validatePinPair(pin: String, confirmation: String) {
            if (!isValidPinSyntax(pin)) {
                throw ZeroVaultException("PIN_INVALID_FORMAT", "PIN 码必须为 6 至 12 位数字")
            }
            if (pin != confirmation) {
                throw ZeroVaultException("PIN_MISMATCH", "两次输入的 PIN 码不一致")
            }
        }
    }
}
