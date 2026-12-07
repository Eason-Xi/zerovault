package cc.aiwfg.zerovault.model

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

/** Argon2id KDF 成本参数，严格对齐 CRYPTO_SPEC v1 */
@Serializable
data class KdfParams(
    val algorithm: String = "argon2id",
    val version: Int = 19,
    @SerialName("m_cost_kib")
    val mCostKib: Int = 65_536,
    @SerialName("t_cost")
    val tCost: Int = 3,
    @SerialName("p_cost")
    val pCost: Int = 1
)

/** 版本化 XChaCha20-Poly1305 AEAD 密文信封 */
@Serializable
data class CipherEnvelope(
    val v: Int = 1,
    val alg: String = "xchacha20poly1305",
    val nonce: String,
    val ct: String
)

/** 发送至服务端的注册零知识载荷 */
@Serializable
data class RegistrationBundle(
    @SerialName("user_id")
    val userId: String,
    val email: String,
    val kdf: KdfParams,
    @SerialName("kdf_salt")
    val kdfSalt: String,
    @SerialName("auth_verifier")
    val authVerifier: String,
    @SerialName("recovery_auth_verifier")
    val recoveryAuthVerifier: String,
    @SerialName("master_wrapped_vault_key")
    val masterWrappedVaultKey: CipherEnvelope,
    @SerialName("recovery_wrapped_vault_key")
    val recoveryWrappedVaultKey: CipherEnvelope
) {
    override fun toString(): String = "RegistrationBundle(userId=$userId, email=$email, verifier=[REDACTED])"
}

@Serializable
data class PrepareRegisterResult(
    val bundle: RegistrationBundle,
    @SerialName("vault_key_b64")
    val vaultKeyB64: String,
    @SerialName("recovery_key_formatted")
    val recoveryKeyFormatted: String
) {
    override fun toString(): String = "PrepareRegisterResult(userId=${bundle.userId}, secrets=[REDACTED])"
}

@Serializable
data class DeriveLoginKeysResult(
    @SerialName("auth_verifier")
    val authVerifier: String,
    @SerialName("master_wrap_key_b64")
    val masterWrapKeyB64: String
) {
    override fun toString(): String = "DeriveLoginKeysResult([REDACTED])"
}

@Serializable
data class UnwrapVaultKeyResult(
    @SerialName("vault_key_b64")
    val vaultKeyB64: String
) {
    override fun toString(): String = "UnwrapVaultKeyResult([REDACTED])"
}

@Serializable
data class DeriveRecoveryKeysResult(
    @SerialName("recovery_auth_verifier")
    val recoveryAuthVerifier: String,
    @SerialName("recovery_wrap_key_b64")
    val recoveryWrapKeyB64: String
) {
    override fun toString(): String = "DeriveRecoveryKeysResult([REDACTED])"
}

@Serializable
data class PasswordRotationPayload(
    @SerialName("old_auth_verifier")
    val oldAuthVerifier: String,
    @SerialName("new_kdf")
    val newKdf: KdfParams,
    @SerialName("new_kdf_salt")
    val newKdfSalt: String,
    @SerialName("new_auth_verifier")
    val newAuthVerifier: String,
    @SerialName("new_master_wrapped_vault_key")
    val newMasterWrappedVaultKey: CipherEnvelope
) {
    override fun toString(): String = "PasswordRotationPayload([REDACTED])"
}

@Serializable
data class RecoveryResetPayload(
    @SerialName("recovery_auth_verifier")
    val recoveryAuthVerifier: String,
    @SerialName("new_kdf")
    val newKdf: KdfParams,
    @SerialName("new_kdf_salt")
    val newKdfSalt: String,
    @SerialName("new_auth_verifier")
    val newAuthVerifier: String,
    @SerialName("new_master_wrapped_vault_key")
    val newMasterWrappedVaultKey: CipherEnvelope,
    @SerialName("new_recovery_auth_verifier")
    val newRecoveryAuthVerifier: String? = null,
    @SerialName("new_recovery_wrapped_vault_key")
    val newRecoveryWrappedVaultKey: CipherEnvelope? = null
) {
    override fun toString(): String = "RecoveryResetPayload([REDACTED])"
}

@Serializable
data class PrepareRecoveryCompleteResult(
    val payload: RecoveryResetPayload,
    @SerialName("vault_key_b64")
    val vaultKeyB64: String,
    @SerialName("new_recovery_key_formatted")
    val newRecoveryKeyFormatted: String? = null
) {
    override fun toString(): String = "PrepareRecoveryCompleteResult([REDACTED])"
}

@Serializable
data class RecoveryRotationPayload(
    @SerialName("auth_verifier")
    val authVerifier: String,
    @SerialName("new_recovery_auth_verifier")
    val newRecoveryAuthVerifier: String,
    @SerialName("new_recovery_wrapped_vault_key")
    val newRecoveryWrappedVaultKey: CipherEnvelope
) {
    override fun toString(): String = "RecoveryRotationPayload([REDACTED])"
}

@Serializable
data class PrepareRotateRecoveryResult(
    val payload: RecoveryRotationPayload,
    @SerialName("recovery_key_formatted")
    val recoveryKeyFormatted: String
) {
    override fun toString(): String = "PrepareRotateRecoveryResult([REDACTED])"
}

/** 本地 PIN 经强 KDF 封装后的 VaultKey 信封（无明文） */
@Serializable
data class PinWrappedVaultKey(
    val kdf: KdfParams,
    @SerialName("kdf_salt")
    val kdfSalt: String,
    val envelope: CipherEnvelope
) {
    override fun toString(): String = "PinWrappedVaultKey(kdf=$kdf, data=[REDACTED])"
}
