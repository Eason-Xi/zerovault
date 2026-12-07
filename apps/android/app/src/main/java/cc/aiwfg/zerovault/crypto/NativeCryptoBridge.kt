package cc.aiwfg.zerovault.crypto

import cc.aiwfg.zerovault.model.AuditReport
import cc.aiwfg.zerovault.model.CipherEnvelope
import cc.aiwfg.zerovault.model.DeriveLoginKeysResult
import cc.aiwfg.zerovault.model.DeriveRecoveryKeysResult
import cc.aiwfg.zerovault.model.KdfParams
import cc.aiwfg.zerovault.model.PassphraseOptions
import cc.aiwfg.zerovault.model.PassphraseResult
import cc.aiwfg.zerovault.model.PasswordOptions
import cc.aiwfg.zerovault.model.PasswordRotationPayload
import cc.aiwfg.zerovault.model.PinWrappedVaultKey
import cc.aiwfg.zerovault.model.PrepareRecoveryCompleteResult
import cc.aiwfg.zerovault.model.PrepareRegisterResult
import cc.aiwfg.zerovault.model.PrepareRotateRecoveryResult
import cc.aiwfg.zerovault.model.RecordScope
import cc.aiwfg.zerovault.model.TotpCode
import cc.aiwfg.zerovault.model.TotpConfig
import cc.aiwfg.zerovault.model.UnwrapVaultKeyResult
import cc.aiwfg.zerovault.model.UriMatchMode
import cc.aiwfg.zerovault.model.VaultExportData
import cc.aiwfg.zerovault.model.VaultItem
import cc.aiwfg.zerovault.model.ZeroVaultException
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.boolean
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

/**
 * Rust JNI 原生密码学桥接实现，直接加载 `libzv_android_jni.so`。
 * 严禁在 Kotlin 中实现第二套加密或 KDF 算法。
 */
class NativeCryptoBridge(
    private val json: Json = DefaultJson
) : CryptoEngine {

    init {
        ensureLoaded()
    }

    override fun prepareRegister(
        email: String,
        masterPassword: String,
        kdf: KdfParams?
    ): PrepareRegisterResult {
        @Serializable
        data class Req(
            val email: String,
            @SerialName("master_password") val masterPassword: String,
            val kdf: KdfParams? = null
        )
        val raw = nativePrepareRegister(json.encodeToString(Req(email, masterPassword, kdf)))
        return decodeEnvelope(raw)
    }

    override fun deriveLoginKeys(
        masterPassword: String,
        kdfSalt: String,
        kdf: KdfParams
    ): DeriveLoginKeysResult {
        @Serializable
        data class Req(
            @SerialName("master_password") val masterPassword: String,
            @SerialName("kdf_salt") val kdfSalt: String,
            val kdf: KdfParams
        )
        val raw = nativeDeriveLoginKeys(json.encodeToString(Req(masterPassword, kdfSalt, kdf)))
        return decodeEnvelope(raw)
    }

    override fun unwrapVaultKey(
        userId: String,
        wrapKeyB64: String,
        envelope: CipherEnvelope,
        isRecovery: Boolean
    ): String {
        @Serializable
        data class Req(
            @SerialName("user_id") val userId: String,
            @SerialName("wrap_key_b64") val wrapKeyB64: String,
            val envelope: CipherEnvelope,
            @SerialName("is_recovery") val isRecovery: Boolean
        )
        val raw = nativeUnwrapVaultKey(json.encodeToString(Req(userId, wrapKeyB64, envelope, isRecovery)))
        return decodeEnvelope<UnwrapVaultKeyResult>(raw).vaultKeyB64
    }

    override fun prepareRotatePassword(
        userId: String,
        vaultKeyB64: String,
        oldAuthVerifier: String,
        newMasterPassword: String,
        newKdf: KdfParams?
    ): PasswordRotationPayload {
        @Serializable
        data class Req(
            @SerialName("user_id") val userId: String,
            @SerialName("vault_key_b64") val vaultKeyB64: String,
            @SerialName("old_auth_verifier") val oldAuthVerifier: String,
            @SerialName("new_master_password") val newMasterPassword: String,
            @SerialName("new_kdf") val newKdf: KdfParams? = null
        )
        val raw = nativePrepareRotatePassword(
            json.encodeToString(Req(userId, vaultKeyB64, oldAuthVerifier, newMasterPassword, newKdf))
        )
        return decodeEnvelope(raw)
    }

    override fun deriveRecoveryKeys(recoveryKey: String): DeriveRecoveryKeysResult {
        @Serializable
        data class Req(@SerialName("recovery_key") val recoveryKey: String)
        return decodeEnvelope(nativeDeriveRecoveryKeys(json.encodeToString(Req(recoveryKey))))
    }

    override fun verifyRecoveryKey(recoveryKey: String): Boolean {
        @Serializable
        data class Req(@SerialName("recovery_key") val recoveryKey: String)
        @Serializable
        data class Resp(val valid: Boolean)
        return decodeEnvelope<Resp>(nativeVerifyRecoveryKey(json.encodeToString(Req(recoveryKey)))).valid
    }

    override fun prepareRecoveryComplete(
        userId: String,
        recoveryKey: String,
        recoveryWrappedVaultKey: CipherEnvelope,
        newMasterPassword: String,
        rotateRecoveryKey: Boolean,
        newKdf: KdfParams?
    ): PrepareRecoveryCompleteResult {
        @Serializable
        data class Req(
            @SerialName("user_id") val userId: String,
            @SerialName("recovery_key") val recoveryKey: String,
            @SerialName("recovery_wrapped_vault_key") val recoveryWrappedVaultKey: CipherEnvelope,
            @SerialName("new_master_password") val newMasterPassword: String,
            @SerialName("new_kdf") val newKdf: KdfParams? = null,
            @SerialName("rotate_recovery_key") val rotateRecoveryKey: Boolean = false
        )
        val raw = nativePrepareRecoveryComplete(
            json.encodeToString(
                Req(userId, recoveryKey, recoveryWrappedVaultKey, newMasterPassword, newKdf, rotateRecoveryKey)
            )
        )
        return decodeEnvelope(raw)
    }

    override fun prepareRotateRecovery(
        userId: String,
        vaultKeyB64: String,
        authVerifier: String
    ): PrepareRotateRecoveryResult {
        @Serializable
        data class Req(
            @SerialName("user_id") val userId: String,
            @SerialName("vault_key_b64") val vaultKeyB64: String,
            @SerialName("auth_verifier") val authVerifier: String
        )
        val raw = nativePrepareRotateRecovery(json.encodeToString(Req(userId, vaultKeyB64, authVerifier)))
        return decodeEnvelope(raw)
    }

    override fun encryptRecord(
        vaultKeyB64: String,
        userId: String,
        recordId: String,
        scope: RecordScope,
        data: JsonElement
    ): CipherEnvelope {
        @Serializable
        data class Req(
            @SerialName("vault_key_b64") val vaultKeyB64: String,
            @SerialName("user_id") val userId: String,
            @SerialName("record_id") val recordId: String,
            @SerialName("record_scope") val recordScope: RecordScope,
            val data: JsonElement
        )
        val raw = nativeEncryptRecord(json.encodeToString(Req(vaultKeyB64, userId, recordId, scope, data)))
        return decodeEnvelope(raw)
    }

    override fun decryptRecord(
        vaultKeyB64: String,
        userId: String,
        recordId: String,
        scope: RecordScope,
        envelope: CipherEnvelope
    ): JsonElement {
        @Serializable
        data class Req(
            @SerialName("vault_key_b64") val vaultKeyB64: String,
            @SerialName("user_id") val userId: String,
            @SerialName("record_id") val recordId: String,
            @SerialName("record_scope") val recordScope: RecordScope,
            val envelope: CipherEnvelope
        )
        val raw = nativeDecryptRecord(json.encodeToString(Req(vaultKeyB64, userId, recordId, scope, envelope)))
        return extractDataElement(raw)
    }

    override fun wrapVaultKeyWithPin(
        userId: String,
        deviceId: String,
        vaultKeyB64: String,
        pin: String,
        kdf: KdfParams?
    ): PinWrappedVaultKey {
        @Serializable
        data class Req(
            @SerialName("user_id") val userId: String,
            @SerialName("device_id") val deviceId: String,
            @SerialName("vault_key_b64") val vaultKeyB64: String,
            val pin: String,
            val kdf: KdfParams? = null
        )
        val raw = nativeWrapVaultKeyWithPin(json.encodeToString(Req(userId, deviceId, vaultKeyB64, pin, kdf)))
        return decodeEnvelope(raw)
    }

    override fun unwrapVaultKeyWithPin(
        userId: String,
        deviceId: String,
        pin: String,
        wrapped: PinWrappedVaultKey
    ): String {
        @Serializable
        data class Req(
            @SerialName("user_id") val userId: String,
            @SerialName("device_id") val deviceId: String,
            val pin: String,
            val wrapped: PinWrappedVaultKey
        )
        val raw = nativeUnwrapVaultKeyWithPin(json.encodeToString(Req(userId, deviceId, pin, wrapped)))
        return decodeEnvelope<UnwrapVaultKeyResult>(raw).vaultKeyB64
    }

    override fun totpGenerate(input: String, unixSecs: Long?): TotpCode {
        @Serializable
        data class Req(val input: String, @SerialName("unix_secs") val unixSecs: Long? = null)
        return decodeEnvelope(nativeTotpGenerate(json.encodeToString(Req(input, unixSecs))))
    }

    override fun totpParseUri(uri: String): TotpConfig =
        decodeEnvelope(nativeTotpParseUri(uri))

    override fun totpBuildUri(config: TotpConfig): String {
        @Serializable
        data class Resp(val uri: String)
        return decodeEnvelope<Resp>(nativeTotpBuildUri(json.encodeToString(config))).uri
    }

    override fun generatePassword(options: PasswordOptions): String {
        @Serializable
        data class Resp(val password: String)
        return decodeEnvelope<Resp>(nativeGeneratePassword(json.encodeToString(options))).password
    }

    override fun generatePassphrase(options: PassphraseOptions): PassphraseResult =
        decodeEnvelope(nativeGeneratePassphrase(json.encodeToString(options)))

    override fun auditVault(items: List<VaultItem>, currentYear: Int, currentMonth: Int): AuditReport {
        @Serializable
        data class Req(
            val items: List<VaultItem>,
            @SerialName("current_year") val currentYear: Int,
            @SerialName("current_month") val currentMonth: Int
        )
        return decodeEnvelope(nativeAuditVault(json.encodeToString(Req(items, currentYear, currentMonth))))
    }

    override fun matchUri(storedUri: String, targetUrl: String, matchMode: UriMatchMode): Boolean {
        @Serializable
        data class Req(
            @SerialName("stored_uri") val storedUri: String,
            @SerialName("target_url") val targetUrl: String,
            @SerialName("match_mode") val matchMode: UriMatchMode
        )
        @Serializable
        data class Resp(val matched: Boolean)
        return decodeEnvelope<Resp>(nativeMatchUri(json.encodeToString(Req(storedUri, targetUrl, matchMode)))).matched
    }

    override fun findMatchingItems(items: List<VaultItem>, targetUrl: String): List<VaultItem> {
        @Serializable
        data class Req(
            val items: List<VaultItem>,
            @SerialName("target_url") val targetUrl: String
        )
        val data = extractDataElement(nativeFindMatchingItems(json.encodeToString(Req(items, targetUrl))))
        return json.decodeFromJsonElement(ListSerializer(VaultItem.serializer()), data)
    }

    override fun exportZvbak(data: VaultExportData, backupPassword: String, kdf: KdfParams?): String {
        @Serializable
        data class Req(
            val data: VaultExportData,
            @SerialName("backup_password") val backupPassword: String,
            val kdf: KdfParams? = null
        )
        @Serializable
        data class Resp(@SerialName("zvbak_json") val zvbakJson: String)
        return decodeEnvelope<Resp>(nativeExportZvbak(json.encodeToString(Req(data, backupPassword, kdf)))).zvbakJson
    }

    override fun importZvbak(zvbakJson: String, backupPassword: String): VaultExportData {
        @Serializable
        data class Req(
            @SerialName("zvbak_json") val zvbakJson: String,
            @SerialName("backup_password") val backupPassword: String
        )
        return decodeEnvelope(nativeImportZvbak(json.encodeToString(Req(zvbakJson, backupPassword))))
    }

    override fun exportBitwardenJson(data: VaultExportData): String {
        @Serializable
        data class Resp(@SerialName("bitwarden_json") val bitwardenJson: String)
        return decodeEnvelope<Resp>(nativeExportBitwardenJson(json.encodeToString(data))).bitwardenJson
    }

    override fun importBitwardenJson(jsonStr: String): VaultExportData =
        decodeEnvelope(nativeImportBitwardenJson(jsonStr))

    override fun importCsv(csvStr: String): VaultExportData =
        decodeEnvelope(nativeImportCsv(csvStr))

    private inline fun <reified T> decodeEnvelope(raw: String): T {
        val data = extractDataElement(raw)
        return json.decodeFromJsonElement(kotlinx.serialization.serializer(), data)
    }

    private fun extractDataElement(raw: String): JsonElement {
        val root: JsonObject = try {
            json.parseToJsonElement(raw).jsonObject
        } catch (e: Exception) {
            throw ZeroVaultException("NATIVE_PROTOCOL_ERROR", "无法解析原生密码学模块返回值", cause = e)
        }
        val ok = root["ok"]?.jsonPrimitive?.boolean == true
        if (!ok) {
            val errObj = root["error"]?.jsonObject
            val code = errObj?.get("code")?.jsonPrimitive?.content ?: "NATIVE_ERROR"
            val message = errObj?.get("message")?.jsonPrimitive?.content ?: "原生密码学执行失败"
            throw ZeroVaultException(code, message)
        }
        return root["data"]
            ?: throw ZeroVaultException("NATIVE_PROTOCOL_ERROR", "原生密码学模块缺少 data 字段")
    }

    private external fun nativePrepareRegister(reqJson: String): String
    private external fun nativeDeriveLoginKeys(reqJson: String): String
    private external fun nativeUnwrapVaultKey(reqJson: String): String
    private external fun nativePrepareRotatePassword(reqJson: String): String
    private external fun nativeDeriveRecoveryKeys(reqJson: String): String
    private external fun nativeVerifyRecoveryKey(reqJson: String): String
    private external fun nativePrepareRecoveryComplete(reqJson: String): String
    private external fun nativePrepareRotateRecovery(reqJson: String): String
    private external fun nativeEncryptRecord(reqJson: String): String
    private external fun nativeDecryptRecord(reqJson: String): String
    private external fun nativeWrapVaultKeyWithPin(reqJson: String): String
    private external fun nativeUnwrapVaultKeyWithPin(reqJson: String): String
    private external fun nativeTotpGenerate(reqJson: String): String
    private external fun nativeTotpParseUri(uri: String): String
    private external fun nativeTotpBuildUri(cfgJson: String): String
    private external fun nativeGeneratePassword(optsJson: String): String
    private external fun nativeGeneratePassphrase(optsJson: String): String
    private external fun nativeAuditVault(reqJson: String): String
    private external fun nativeMatchUri(reqJson: String): String
    private external fun nativeFindMatchingItems(reqJson: String): String
    private external fun nativeExportZvbak(reqJson: String): String
    private external fun nativeImportZvbak(reqJson: String): String
    private external fun nativeExportBitwardenJson(dataJson: String): String
    private external fun nativeImportBitwardenJson(jsonStr: String): String
    private external fun nativeImportCsv(csvStr: String): String
    private external fun nativeExportCsv(dataJson: String): String

    override fun exportCsv(data: VaultExportData): String {
        @Serializable
        data class Resp(val csv: String)
        return decodeEnvelope<Resp>(nativeExportCsv(json.encodeToString(data))).csv
    }

    companion object {
        val DefaultJson: Json = Json {
            ignoreUnknownKeys = true
            encodeDefaults = true
            explicitNulls = false
            classDiscriminator = "type"
        }

        @Volatile
        private var loaded = false

        private fun ensureLoaded() {
            if (!loaded) {
                synchronized(this) {
                    if (!loaded) {
                        System.loadLibrary("zv_android_jni")
                        loaded = true
                    }
                }
            }
        }
    }
}
