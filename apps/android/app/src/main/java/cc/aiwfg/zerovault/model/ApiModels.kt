package cc.aiwfg.zerovault.model

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

@Serializable
data class HealthResponse(
    val status: String,
    val version: String
)

@Serializable
data class PreloginRequest(
    val email: String
)

@Serializable
data class PreloginResponse(
    val kdf: KdfParams,
    @SerialName("kdf_salt")
    val kdfSalt: String
)

@Serializable
data class RegisterRequest(
    @SerialName("registration_code")
    val registrationCode: String? = null,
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
    val recoveryWrappedVaultKey: CipherEnvelope,
    @SerialName("device_name")
    val deviceName: String,
    val platform: String = "android"
)

@Serializable
data class AuthSessionResponse(
    @SerialName("user_id")
    val userId: String,
    @SerialName("device_id")
    val deviceId: String,
    @SerialName("access_token")
    val accessToken: String,
    @SerialName("expires_in")
    val expiresIn: Long,
    @SerialName("refresh_token")
    val refreshToken: String,
    @SerialName("refresh_expires_at")
    val refreshExpiresAt: String
)

@Serializable
data class LoginRequest(
    val email: String,
    @SerialName("auth_verifier")
    val authVerifier: String,
    @SerialName("device_name")
    val deviceName: String,
    val platform: String = "android"
)

@Serializable
data class LoginResponse(
    @SerialName("user_id")
    val userId: String,
    @SerialName("device_id")
    val deviceId: String,
    @SerialName("access_token")
    val accessToken: String,
    @SerialName("expires_in")
    val expiresIn: Long,
    @SerialName("refresh_token")
    val refreshToken: String,
    @SerialName("refresh_expires_at")
    val refreshExpiresAt: String,
    val kdf: KdfParams,
    @SerialName("kdf_salt")
    val kdfSalt: String,
    @SerialName("master_wrapped_vault_key")
    val masterWrappedVaultKey: CipherEnvelope
)

@Serializable
data class RefreshRequest(
    @SerialName("refresh_token")
    val refreshToken: String
)

@Serializable
data class LogoutResponse(
    val revoked: Boolean
)

@Serializable
data class RotatePasswordResponse(
    val rotated: Boolean
)

@Serializable
data class RecoverChallengeRequest(
    val email: String,
    @SerialName("recovery_auth_verifier")
    val recoveryAuthVerifier: String
)

@Serializable
data class RecoverChallengeResponse(
    @SerialName("user_id")
    val userId: String,
    @SerialName("recovery_wrapped_vault_key")
    val recoveryWrappedVaultKey: CipherEnvelope
)

@Serializable
data class RecoverCompleteRequest(
    val email: String,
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
)

@Serializable
data class RecoverCompleteResponse(
    val recovered: Boolean
)

@Serializable
data class EncryptedRecord(
    val id: String,
    @SerialName("record_scope")
    val recordScope: RecordScope,
    val revision: Long,
    val deleted: Boolean,
    @SerialName("updated_at")
    val updatedAt: String,
    val envelope: CipherEnvelope
)

@Serializable
data class SyncPullResponse(
    @SerialName("latest_revision")
    val latestRevision: Long,
    @SerialName("has_more")
    val hasMore: Boolean,
    val records: List<EncryptedRecord>
)

@Serializable
data class SyncPushChange(
    val id: String,
    @SerialName("record_scope")
    val recordScope: RecordScope,
    @SerialName("expected_revision")
    val expectedRevision: Long,
    val deleted: Boolean,
    val envelope: CipherEnvelope
)

@Serializable
data class SyncPushRequest(
    val changes: List<SyncPushChange>
)

@Serializable
data class SyncAccepted(
    val id: String,
    @SerialName("record_scope")
    val recordScope: RecordScope,
    val revision: Long,
    @SerialName("updated_at")
    val updatedAt: String
)

@Serializable
data class SyncConflict(
    val id: String,
    @SerialName("record_scope")
    val recordScope: RecordScope,
    @SerialName("expected_revision")
    val expectedRevision: Long,
    @SerialName("server_record")
    val serverRecord: EncryptedRecord
)

@Serializable
data class SyncPushResponse(
    @SerialName("new_revision")
    val newRevision: Long,
    val accepted: List<SyncAccepted>,
    val conflicts: List<SyncConflict>
)

@Serializable
data class DeviceInfo(
    val id: String,
    @SerialName("device_name")
    val deviceName: String,
    val platform: String,
    val revoked: Boolean,
    @SerialName("created_at")
    val createdAt: String,
    @SerialName("last_seen_at")
    val lastSeenAt: String,
    @SerialName("is_current")
    val isCurrent: Boolean
)

@Serializable
data class DeviceListResponse(
    val devices: List<DeviceInfo>
)

@Serializable
data class RevokeDeviceResponse(
    val revoked: Boolean,
    @SerialName("device_id")
    val deviceId: String
)

@Serializable
data class ApiErrorEnvelope(
    val error: ApiErrorBody
)

@Serializable
data class ApiErrorBody(
    val code: String,
    val message: String
)
