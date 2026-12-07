package cc.aiwfg.zerovault.security

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.util.Base64
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import cc.aiwfg.zerovault.model.ZeroVaultException
import java.security.KeyStore
import java.util.Arrays
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

enum class BiometricAvailability {
    READY,
    NOT_ENROLLED,
    UNAVAILABLE
}

/**
 * Android Keystore + [BiometricPrompt] 强生物识别解锁管理器：
 * - 使用硬件级 AES-256-GCM 密钥，`setUserAuthenticationRequired(true)` 且 `setInvalidatedByBiometricEnrollment(true)`
 * - 每次加解密均绑定 [BiometricPrompt.CryptoObject] 强制实时生物认证（超时 0 秒）
 * - 仅封装本地会话 `VaultKey`，绝不保存明文主密码
 * - 系统指纹/面容变更导致 [KeyPermanentlyInvalidatedException] 时自动销毁失效封装并回退主密码
 */
class BiometricKeystoreManager(
    context: Context
) {
    private val appContext = context.applicationContext
    private val prefs = appContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    fun checkAvailability(): BiometricAvailability {
        val manager = BiometricManager.from(appContext)
        return when (manager.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG)) {
            BiometricManager.BIOMETRIC_SUCCESS -> BiometricAvailability.READY
            BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED -> BiometricAvailability.NOT_ENROLLED
            else -> BiometricAvailability.UNAVAILABLE
        }
    }

    fun isConfigured(userId: String, deviceId: String): Boolean {
        val savedScope = prefs.getString(KEY_SCOPE, null) ?: return false
        if (savedScope != buildScope(userId, deviceId)) return false
        if (prefs.getString(KEY_CIPHERTEXT, null).isNullOrBlank()) return false
        if (prefs.getString(KEY_IV, null).isNullOrBlank()) return false
        return getExistingKey() != null
    }

    /** 开启生物识别前生成全新的受生物识别强绑定的 AES-256-GCM Keystore 密钥，返回加密用 CryptoObject */
    fun prepareEnableCryptoObject(): BiometricPrompt.CryptoObject {
        deleteKeystoreKey()
        val key = generateBiometricSecretKey()
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, key)
        return BiometricPrompt.CryptoObject(cipher)
    }

    /** 用户通过 BiometricPrompt 授权后，使用已解锁的 Cipher 封装 VaultKey 并持久化密文与 IV */
    fun completeEnable(
        userId: String,
        deviceId: String,
        vaultKeyB64: String,
        authenticatedCipher: Cipher
    ) {
        val scope = buildScope(userId, deviceId)
        val plaintext = vaultKeyB64.toByteArray(Charsets.UTF_8)
        try {
            authenticatedCipher.updateAAD(scope.toByteArray(Charsets.UTF_8))
            val ciphertext = authenticatedCipher.doFinal(plaintext)
            val iv = authenticatedCipher.iv
            check(prefs.edit()
                .putString(KEY_SCOPE, scope)
                .putString(KEY_IV, Base64.encodeToString(iv, Base64.NO_WRAP))
                .putString(KEY_CIPHERTEXT, Base64.encodeToString(ciphertext, Base64.NO_WRAP))
                .commit()) { "无法保存生物识别封装" }
        } finally {
            Arrays.fill(plaintext, 0.toByte())
        }
    }

    /** 解锁前准备解密用 CryptoObject；若系统指纹变更使密钥失效则自动清理并抛出 BIOMETRIC_INVALIDATED */
    fun prepareUnlockCryptoObject(userId: String, deviceId: String): BiometricPrompt.CryptoObject {
        val expectedScope = buildScope(userId, deviceId)
        val savedScope = prefs.getString(KEY_SCOPE, null)
        val ivB64 = prefs.getString(KEY_IV, null)
        if (savedScope != expectedScope || ivB64.isNullOrBlank()) {
            throw ZeroVaultException("BIOMETRIC_NOT_CONFIGURED", "尚未为当前账户启用生物识别解锁")
        }
        val key = getExistingKey() ?: run {
            clear()
            throw ZeroVaultException("BIOMETRIC_INVALIDATED", "生物识别密钥已失效，请使用主密码解锁并重新开启")
        }
        val iv = Base64.decode(ivB64, Base64.NO_WRAP)
        val cipher = Cipher.getInstance(TRANSFORMATION)
        return try {
            cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(GCM_TAG_BITS, iv))
            BiometricPrompt.CryptoObject(cipher)
        } catch (e: KeyPermanentlyInvalidatedException) {
            clear()
            throw ZeroVaultException(
                "BIOMETRIC_INVALIDATED",
                "系统生物识别信息已变更，请使用主密码解锁后重新开启",
                cause = e
            )
        }
    }

    /** 用户通过 BiometricPrompt 授权后，解封本地 VaultKey */
    fun completeUnlock(
        userId: String,
        deviceId: String,
        authenticatedCipher: Cipher
    ): String {
        val expectedScope = buildScope(userId, deviceId)
        val savedScope = prefs.getString(KEY_SCOPE, null)
        val ctB64 = prefs.getString(KEY_CIPHERTEXT, null)
        if (savedScope != expectedScope || ctB64.isNullOrBlank()) {
            throw ZeroVaultException("BIOMETRIC_NOT_CONFIGURED", "生物识别封装数据缺失")
        }
        val ct = Base64.decode(ctB64, Base64.NO_WRAP)
        authenticatedCipher.updateAAD(expectedScope.toByteArray(Charsets.UTF_8))
        val plain = authenticatedCipher.doFinal(ct)
        return try {
            String(plain, Charsets.UTF_8)
        } finally {
            Arrays.fill(plain, 0.toByte())
        }
    }

    fun clear() {
        deleteKeystoreKey()
        check(prefs.edit().clear().commit()) { "无法清理生物识别封装" }
    }

    private fun buildScope(userId: String, deviceId: String): String =
        "zv:v1|android-biometric|u:$userId|d:$deviceId"

    private fun getExistingKey(): SecretKey? {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        return ks.getKey(KEY_ALIAS, null) as? SecretKey
    }

    private fun deleteKeystoreKey() {
        try {
            val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
            if (ks.containsAlias(KEY_ALIAS)) {
                ks.deleteEntry(KEY_ALIAS)
            }
        } catch (_: Exception) {
            // 忽略删除时底层 Keystore 偶发异常
        }
    }

    private fun generateBiometricSecretKey(): SecretKey {
        val keyGenerator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        val builder = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setUserAuthenticationRequired(true)
            .setInvalidatedByBiometricEnrollment(true)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            builder.setUserAuthenticationParameters(
                0,
                KeyProperties.AUTH_BIOMETRIC_STRONG
            )
        } else {
            @Suppress("DEPRECATION")
            builder.setUserAuthenticationValidityDurationSeconds(-1)
        }
        keyGenerator.init(builder.build())
        return keyGenerator.generateKey()
    }

    companion object {
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val KEY_ALIAS = "zerovault_biometric_vault_key_v1"
        private const val TRANSFORMATION = "AES/GCM/NoPadding"
        private const val GCM_TAG_BITS = 128
        private const val PREFS_NAME = "zv_biometric_unlock_prefs"
        private const val KEY_SCOPE = "scope"
        private const val KEY_IV = "iv"
        private const val KEY_CIPHERTEXT = "ct"
    }
}
