package cc.aiwfg.zerovault.model

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

@Serializable
enum class RecordScope {
    @SerialName("item")
    ITEM,
    @SerialName("folder")
    FOLDER
}

@Serializable
enum class UriMatchMode {
    @SerialName("domain")
    DOMAIN,
    @SerialName("host")
    HOST,
    @SerialName("starts_with")
    STARTS_WITH,
    @SerialName("exact")
    EXACT,
    @SerialName("regex")
    REGEX,
    @SerialName("never")
    NEVER
}

@Serializable
data class LoginUri(
    val uri: String,
    @SerialName("match_mode")
    val matchMode: UriMatchMode? = null
)

@Serializable
data class PasswordHistoryEntry(
    val password: String,
    @SerialName("changed_at")
    val changedAt: String
)

@Serializable
data class EnvEntry(
    val key: String,
    val value: String,
    val description: String? = null
)

@Serializable
enum class CustomFieldType {
    @SerialName("text")
    TEXT,
    @SerialName("hidden")
    HIDDEN,
    @SerialName("boolean")
    BOOLEAN
}

@Serializable
data class CustomField(
    val name: String,
    val value: String,
    @SerialName("field_type")
    val fieldType: CustomFieldType = CustomFieldType.TEXT
)

/** 6 类零知识密码库条目载荷，严格匹配 zv-core serde tag="type" */
@Serializable
sealed class ItemData {
    @Serializable
    @SerialName("login")
    data class Login(
        val username: String? = null,
        val password: String? = null,
        val uris: List<LoginUri> = emptyList(),
        val totp: String? = null,
        @SerialName("password_history")
        val passwordHistory: List<PasswordHistoryEntry> = emptyList()
    ) : ItemData()

    @Serializable
    @SerialName("secure_note")
    data class SecureNote(
        val content: String = ""
    ) : ItemData()

    @Serializable
    @SerialName("card")
    data class Card(
        @SerialName("cardholder_name")
        val cardholderName: String? = null,
        val number: String? = null,
        val brand: String? = null,
        @SerialName("exp_month")
        val expMonth: String? = null,
        @SerialName("exp_year")
        val expYear: String? = null,
        val code: String? = null
    ) : ItemData()

    @Serializable
    @SerialName("identity")
    data class Identity(
        val title: String? = null,
        @SerialName("first_name")
        val firstName: String? = null,
        @SerialName("middle_name")
        val middleName: String? = null,
        @SerialName("last_name")
        val lastName: String? = null,
        val username: String? = null,
        val company: String? = null,
        val email: String? = null,
        val phone: String? = null,
        val address1: String? = null,
        val address2: String? = null,
        val city: String? = null,
        val state: String? = null,
        @SerialName("postal_code")
        val postalCode: String? = null,
        val country: String? = null,
        val ssn: String? = null,
        @SerialName("passport_number")
        val passportNumber: String? = null,
        @SerialName("license_number")
        val licenseNumber: String? = null
    ) : ItemData()

    @Serializable
    @SerialName("ssh_key")
    data class SshKey(
        @SerialName("private_key")
        val privateKey: String = "",
        @SerialName("public_key")
        val publicKey: String = "",
        val fingerprint: String? = null,
        val passphrase: String? = null
    ) : ItemData()

    @Serializable
    @SerialName("api_key")
    data class ApiKey(
        val service: String? = null,
        val env: List<EnvEntry> = emptyList()
    ) : ItemData()
}

@Serializable
data class VaultItem(
    val id: String,
    val name: String,
    @SerialName("folder_id")
    val folderId: String? = null,
    val tags: List<String> = emptyList(),
    val favorite: Boolean = false,
    @SerialName("custom_fields")
    val customFields: List<CustomField> = emptyList(),
    val notes: String? = null,
    val data: ItemData,
    @SerialName("created_at")
    val createdAt: String,
    @SerialName("updated_at")
    val updatedAt: String,
    @SerialName("deleted_at")
    val deletedAt: String? = null
) {
    val kindLabel: String
        get() = when (data) {
            is ItemData.Login -> "登录凭据"
            is ItemData.SecureNote -> "安全笔记"
            is ItemData.Card -> "银行卡"
            is ItemData.Identity -> "身份信息"
            is ItemData.SshKey -> "SSH 密钥"
            is ItemData.ApiKey -> "API 密钥"
        }

    val subtitle: String
        get() = when (data) {
            is ItemData.Login -> data.username?.takeIf { it.isNotBlank() }
                ?: data.uris.firstOrNull()?.uri ?: "无用户名"
            is ItemData.SecureNote -> "加密安全笔记"
            is ItemData.Card -> data.number?.takeLast(4)?.let { "尾号 $it" } ?: "银行卡"
            is ItemData.Identity -> data.email ?: data.phone ?: "个人身份"
            is ItemData.SshKey -> data.fingerprint ?: "SSH 密钥对"
            is ItemData.ApiKey -> data.service ?: "${data.env.size} 个环境变量"
        }
}

@Serializable
data class Folder(
    val id: String,
    val name: String,
    @SerialName("created_at")
    val createdAt: String,
    @SerialName("updated_at")
    val updatedAt: String,
    @SerialName("deleted_at")
    val deletedAt: String? = null
)

@Serializable
data class VaultExportData(
    @SerialName("exported_at")
    val exportedAt: String,
    val folders: List<Folder> = emptyList(),
    val items: List<VaultItem> = emptyList()
)

@Serializable
data class TotpConfig(
    @SerialName("secret_b32")
    val secretB32: String,
    val algorithm: String = "sha1",
    val digits: Int = 6,
    val period: Long = 30,
    val issuer: String? = null,
    @SerialName("account_name")
    val accountName: String? = null
) {
    override fun toString(): String = "TotpConfig(secret=[REDACTED], algorithm=$algorithm, digits=$digits)"
}

@Serializable
data class TotpCode(
    val code: String,
    val period: Long,
    @SerialName("remaining_seconds")
    val remainingSeconds: Long
)

@Serializable
data class PasswordOptions(
    val length: Int = 20,
    val uppercase: Boolean = true,
    val lowercase: Boolean = true,
    val digits: Boolean = true,
    val symbols: Boolean = true,
    @SerialName("exclude_ambiguous")
    val excludeAmbiguous: Boolean = false,
    @SerialName("require_each_selected")
    val requireEachSelected: Boolean = true
)

@Serializable
data class PassphraseOptions(
    val words: Int = 6,
    val separator: String = "-",
    val capitalize: Boolean = false,
    @SerialName("include_number")
    val includeNumber: Boolean = false
)

@Serializable
data class PassphraseResult(
    val passphrase: String,
    @SerialName("entropy_bits")
    val entropyBits: Double
)

@Serializable
data class WeakPasswordFinding(
    @SerialName("item_id")
    val itemId: String,
    @SerialName("item_name")
    val itemName: String,
    @SerialName("entropy_bits")
    val entropyBits: Double,
    val reason: String
)

@Serializable
data class ReusedPasswordGroup(
    val count: Int,
    @SerialName("item_ids")
    val itemIds: List<String>,
    @SerialName("item_names")
    val itemNames: List<String>
)

@Serializable
data class CardExpiryFinding(
    @SerialName("item_id")
    val itemId: String,
    @SerialName("item_name")
    val itemName: String,
    @SerialName("exp_month")
    val expMonth: Int,
    @SerialName("exp_year")
    val expYear: Int
)

@Serializable
data class AuditReport(
    @SerialName("total_active_items")
    val totalActiveItems: Int,
    @SerialName("login_count")
    val loginCount: Int,
    @SerialName("weak_passwords")
    val weakPasswords: List<WeakPasswordFinding>,
    @SerialName("reused_groups")
    val reusedGroups: List<ReusedPasswordGroup>,
    @SerialName("expired_cards")
    val expiredCards: List<CardExpiryFinding>,
    @SerialName("expiring_soon_cards")
    val expiringSoonCards: List<CardExpiryFinding>,
    val score: Int
)
