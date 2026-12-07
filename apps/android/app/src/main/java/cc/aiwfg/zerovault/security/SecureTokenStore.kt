package cc.aiwfg.zerovault.security

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import cc.aiwfg.zerovault.crypto.NativeCryptoBridge
import cc.aiwfg.zerovault.model.ZeroVaultException
import cc.aiwfg.zerovault.network.SessionTokens
import cc.aiwfg.zerovault.network.TokenSessionStore
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

@Serializable
private data class StoredTokensPayload(
    val userId: String,
    val deviceId: String,
    val accessToken: String,
    val refreshToken: String,
    val expiresIn: Long,
    val refreshExpiresAt: String
)

/**
 * 基于 AndroidKeyStore AES-256-GCM 加密的会话令牌持久化存储：
 * Refresh Token / Access Token 不以明文形式写入 SharedPreferences。
 */
class SecureTokenStore(
    context: Context,
    private val forceLogoutHandler: (String, String) -> Unit,
    private val json: Json = NativeCryptoBridge.DefaultJson
) : TokenSessionStore {

    private val prefs = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    @Volatile
    private var cached: SessionTokens? = null

    @Synchronized
    override fun currentTokens(): SessionTokens? {
        cached?.let { return it }
        val ivB64 = prefs.getString(KEY_IV, null) ?: return null
        val ctB64 = prefs.getString(KEY_CT, null) ?: return null
        return try {
            val key = getOrCreateKey()
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, Base64.decode(ivB64, Base64.NO_WRAP)))
            val plain = cipher.doFinal(Base64.decode(ctB64, Base64.NO_WRAP))
            val payload = try {
                json.decodeFromString<StoredTokensPayload>(String(plain, Charsets.UTF_8))
            } finally {
                plain.fill(0)
            }
            SessionTokens(
                userId = payload.userId,
                deviceId = payload.deviceId,
                accessToken = payload.accessToken,
                refreshToken = payload.refreshToken,
                expiresIn = payload.expiresIn,
                refreshExpiresAt = payload.refreshExpiresAt
            ).also { cached = it }
        } catch (_: Exception) {
            null
        }
    }

    @Synchronized
    override fun saveTokens(tokens: SessionTokens) {
        val payload = StoredTokensPayload(
            userId = tokens.userId,
            deviceId = tokens.deviceId,
            accessToken = tokens.accessToken,
            refreshToken = tokens.refreshToken,
            expiresIn = tokens.expiresIn,
            refreshExpiresAt = tokens.refreshExpiresAt
        )
        val key = getOrCreateKey()
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, key)
        val plain = json.encodeToString(payload).toByteArray(Charsets.UTF_8)
        val ct = try { cipher.doFinal(plain) } finally { plain.fill(0) }
        check(prefs.edit()
            .putString(KEY_IV, Base64.encodeToString(cipher.iv, Base64.NO_WRAP))
            .putString(KEY_CT, Base64.encodeToString(ct, Base64.NO_WRAP))
            .commit()) { "无法保存会话令牌" }
        cached = tokens
    }

    @Synchronized
    override fun clearTokens() {
        cached = null
        try {
            KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }.deleteEntry(KEY_ALIAS)
        } finally {
            check(prefs.edit().clear().commit()) { "无法清除会话令牌" }
        }
    }

    @Synchronized
    override fun onForceLogout(reasonCode: String, message: String) {
        try {
            clearTokens()
        } finally {
            forceLogoutHandler(reasonCode, message)
        }
    }

    @Synchronized
    override fun replaceTokens(expected: SessionTokens, replacement: SessionTokens): Boolean =
        super<TokenSessionStore>.replaceTokens(expected, replacement)

    @Synchronized
    override fun terminate(expected: SessionTokens, error: ZeroVaultException) {
        if (currentTokens() == expected) onForceLogout(error.code, error.localizedMessageZh)
    }

    private fun getOrCreateKey(): SecretKey {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        (ks.getKey(KEY_ALIAS, null) as? SecretKey)?.let { return it }
        val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        val spec = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .build()
        gen.init(spec)
        return gen.generateKey()
    }

    companion object {
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val KEY_ALIAS = "zerovault_session_token_key_v1"
        private const val TRANSFORMATION = "AES/GCM/NoPadding"
        private const val PREFS_NAME = "zv_encrypted_session_tokens"
        private const val KEY_IV = "iv"
        private const val KEY_CT = "ct"
    }
}
