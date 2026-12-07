package cc.aiwfg.zerovault

import cc.aiwfg.zerovault.crypto.NativeCryptoBridge
import cc.aiwfg.zerovault.model.*
import kotlinx.serialization.json.decodeFromJsonElement
import kotlinx.serialization.json.encodeToJsonElement
import org.junit.Assert.*
import org.junit.Test

class NativeCryptoInteropTest {
    @Test
    fun `真实 JNI 完成注册 解封 条目传输与恢复`() {
        val crypto = NativeCryptoBridge()
        val json = NativeCryptoBridge.DefaultJson
        val password = "仅用于本机验证的合成主密码"
        val registration = crypto.prepareRegister("Fixture@Example.Test", password)
        val bundle = registration.bundle
        assertEquals("fixture@example.test", bundle.email)
        assertTrue(crypto.verifyRecoveryKey(registration.recoveryKeyFormatted))
        val keys = crypto.deriveLoginKeys(password, bundle.kdfSalt, bundle.kdf)
        assertEquals(bundle.authVerifier, keys.authVerifier)
        val key = crypto.unwrapVaultKey(bundle.userId, keys.masterWrapKeyB64, bundle.masterWrappedVaultKey)
        assertEquals(registration.vaultKeyB64, key)
        val time = "2026-12-07T00:00:00Z"
        val totpUri = "otpauth://totp/ZeroVault:fixture?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8"
        val item = VaultItem("12345678-1234-4321-8123-123456789abc", "示例条目",
            data = ItemData.Login(username = "本机验证", password = "local-only",
                uris = listOf(LoginUri("https://example.test")), totp = totpUri),
            createdAt = time, updatedAt = time)
        val serialized = json.encodeToJsonElement(item)
        val cipher = crypto.encryptRecord(key, bundle.userId, item.id, RecordScope.ITEM, serialized)
        assertEquals(item, json.decodeFromJsonElement<VaultItem>(
            crypto.decryptRecord(key, bundle.userId, item.id, RecordScope.ITEM, cipher)))
        assertThrows(ZeroVaultException::class.java) {
            crypto.decryptRecord(key, bundle.userId, item.id, RecordScope.FOLDER, cipher)
        }
        assertEquals(listOf(item), crypto.findMatchingItems(listOf(item), "https://example.test"))
        assertEquals(1, crypto.auditVault(listOf(item), 2026, 12).loginCount)
        val backup = crypto.exportZvbak(VaultExportData(time, items = listOf(item)), "独立测试备份密码")
        assertEquals(listOf(item), crypto.importZvbak(backup, "独立测试备份密码").items)
        val csv = crypto.exportCsv(VaultExportData(time, items = listOf(item)))
        assertEquals(item.data, crypto.importCsv(csv).items.single().data)
        assertEquals("94287082", crypto.totpGenerate(crypto.totpBuildUri(crypto.totpParseUri(totpUri)), 59).code)
        val reset = crypto.prepareRecoveryComplete(bundle.userId, registration.recoveryKeyFormatted,
            bundle.recoveryWrappedVaultKey, "仅用于本机验证的新主密码")
        assertEquals(key, reset.vaultKeyB64)
        assertEquals(bundle.recoveryAuthVerifier, reset.payload.recoveryAuthVerifier)
    }
}
