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
import cc.aiwfg.zerovault.model.UriMatchMode
import cc.aiwfg.zerovault.model.VaultExportData
import cc.aiwfg.zerovault.model.VaultItem
import kotlinx.serialization.json.JsonElement

/**
 * 零知识密码学与核心领域计算引擎接口。
 *
 * 生产环境由 [NativeCryptoBridge] 通过 JNI 直调 `crates/zv-core`（零重复密码学实现），
 * 纯 JVM 单元测试可注入轻量实现或加载桌面端编译的 `zv_android_jni` 动态库进行验证。
 */
interface CryptoEngine {
    fun prepareRegister(
        email: String,
        masterPassword: String,
        kdf: KdfParams? = null
    ): PrepareRegisterResult

    fun deriveLoginKeys(
        masterPassword: String,
        kdfSalt: String,
        kdf: KdfParams
    ): DeriveLoginKeysResult

    fun unwrapVaultKey(
        userId: String,
        wrapKeyB64: String,
        envelope: CipherEnvelope,
        isRecovery: Boolean = false
    ): String

    fun prepareRotatePassword(
        userId: String,
        vaultKeyB64: String,
        oldAuthVerifier: String,
        newMasterPassword: String,
        newKdf: KdfParams? = null
    ): PasswordRotationPayload

    fun deriveRecoveryKeys(recoveryKey: String): DeriveRecoveryKeysResult

    fun verifyRecoveryKey(recoveryKey: String): Boolean

    fun prepareRecoveryComplete(
        userId: String,
        recoveryKey: String,
        recoveryWrappedVaultKey: CipherEnvelope,
        newMasterPassword: String,
        rotateRecoveryKey: Boolean = false,
        newKdf: KdfParams? = null
    ): PrepareRecoveryCompleteResult

    fun prepareRotateRecovery(
        userId: String,
        vaultKeyB64: String,
        authVerifier: String
    ): PrepareRotateRecoveryResult

    fun encryptRecord(
        vaultKeyB64: String,
        userId: String,
        recordId: String,
        scope: RecordScope,
        data: JsonElement
    ): CipherEnvelope

    fun decryptRecord(
        vaultKeyB64: String,
        userId: String,
        recordId: String,
        scope: RecordScope,
        envelope: CipherEnvelope
    ): JsonElement

    fun wrapVaultKeyWithPin(
        userId: String,
        deviceId: String,
        vaultKeyB64: String,
        pin: String,
        kdf: KdfParams? = null
    ): PinWrappedVaultKey

    fun unwrapVaultKeyWithPin(
        userId: String,
        deviceId: String,
        pin: String,
        wrapped: PinWrappedVaultKey
    ): String

    fun totpGenerate(input: String, unixSecs: Long? = null): TotpCode

    fun totpParseUri(uri: String): TotpConfig

    fun totpBuildUri(config: TotpConfig): String

    fun generatePassword(options: PasswordOptions = PasswordOptions()): String

    fun generatePassphrase(options: PassphraseOptions = PassphraseOptions()): PassphraseResult

    fun auditVault(items: List<VaultItem>, currentYear: Int, currentMonth: Int): AuditReport

    fun matchUri(
        storedUri: String,
        targetUrl: String,
        matchMode: UriMatchMode = UriMatchMode.DOMAIN
    ): Boolean

    fun findMatchingItems(items: List<VaultItem>, targetUrl: String): List<VaultItem>

    fun exportZvbak(
        data: VaultExportData,
        backupPassword: String,
        kdf: KdfParams? = null
    ): String

    fun importZvbak(zvbakJson: String, backupPassword: String): VaultExportData

    fun exportBitwardenJson(data: VaultExportData): String

    fun importBitwardenJson(jsonStr: String): VaultExportData

    fun importCsv(csvStr: String): VaultExportData
    fun exportCsv(data: VaultExportData): String
}
