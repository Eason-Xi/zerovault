package cc.aiwfg.zerovault

import android.app.Application
import android.app.KeyguardManager
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.Build
import android.os.SystemClock
import androidx.lifecycle.ProcessLifecycleOwner
import androidx.core.content.ContextCompat
import cc.aiwfg.zerovault.autofill.AutofillSaveStore
import cc.aiwfg.zerovault.crypto.NativeCryptoBridge
import cc.aiwfg.zerovault.model.LoginRequest
import cc.aiwfg.zerovault.model.RecoverChallengeRequest
import cc.aiwfg.zerovault.model.RecoverCompleteRequest
import cc.aiwfg.zerovault.model.RegisterRequest
import cc.aiwfg.zerovault.model.ZeroVaultException
import cc.aiwfg.zerovault.network.SessionTokens
import cc.aiwfg.zerovault.network.VaultWebSocketClient
import cc.aiwfg.zerovault.network.VaultWsEvent
import cc.aiwfg.zerovault.network.ZeroVaultApiClient
import cc.aiwfg.zerovault.security.AutoLockManager
import cc.aiwfg.zerovault.security.BiometricKeystoreManager
import cc.aiwfg.zerovault.security.ClipboardSecurityManager
import cc.aiwfg.zerovault.security.PinUnlockManager
import cc.aiwfg.zerovault.security.SecureTokenStore
import cc.aiwfg.zerovault.security.SessionKeyHolder
import cc.aiwfg.zerovault.security.SharedPrefsPinStateStore
import cc.aiwfg.zerovault.storage.AccountMeta
import cc.aiwfg.zerovault.storage.SyncEngine
import cc.aiwfg.zerovault.storage.VaultDatabaseHelper
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

class ZeroVaultApplication : Application() {
    val cryptoEngine by lazy { NativeCryptoBridge() }
    val storage by lazy { VaultDatabaseHelper(this) }
    val syncEngine by lazy { SyncEngine(storage, cryptoEngine) }
    val sessionKeyHolder = SessionKeyHolder()
    val biometricManager by lazy { BiometricKeystoreManager(this) }
    val pinUnlockManager by lazy { PinUnlockManager(cryptoEngine, SharedPrefsPinStateStore(this)) }
    val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    internal val autofillSaves = AutofillSaveStore(scope)
    val autoLockManager = AutoLockManager(sessionKeyHolder::lock, SystemClock::elapsedRealtime, scope)
    val clipboard by lazy { ClipboardSecurityManager(this, scope) }
    val preferences by lazy { getSharedPreferences("zv_settings", MODE_PRIVATE) }
    val revision = MutableStateFlow(0L)
    val signedOutMessage = MutableStateFlow<String?>(null)
    val registrationRecoveryCode = MutableStateFlow<String?>(null)
    private val operations = Mutex()
    private val tokens by lazy {
        SecureTokenStore(this, { _, _ -> revokeLocally("设备会话已失效，请重新登录") })
    }
    private var api: ZeroVaultApiClient? = null
    private var socket: VaultWebSocketClient? = null

    override fun onCreate() {
        super.onCreate()
        autoLockManager.timeoutMinutes = preferences.getInt("lock_minutes", 5)
        clipboard.clearDelaySeconds = preferences.getInt("clipboard_seconds", 30)
        ProcessLifecycleOwner.get().lifecycle.addObserver(autoLockManager)
        ContextCompat.registerReceiver(this, object : BroadcastReceiver() {
            override fun onReceive(context: Context, intent: Intent) {
                if (intent.action == Intent.ACTION_SCREEN_OFF) sessionKeyHolder.lock()
            }
        }, IntentFilter(Intent.ACTION_SCREEN_OFF), ContextCompat.RECEIVER_NOT_EXPORTED)
    }

    suspend fun <T> serialized(action: suspend () -> T): T =
        withContext(Dispatchers.IO) { operations.withLock { action() } }

    fun changed() {
        revision.update { it + 1 }
    }

    fun startSessionSync() {
        scope.launch {
            backgroundSync()
        }
    }

    private suspend fun backgroundSync() {
        try {
            sync()
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (_: Exception) {
            // 断网时保留待提交密文，由下一次连接、前台操作或手动同步恢复。
        }
    }

    suspend fun sync() = serialized {
        val result = syncEngine.sync(connect())
        changed()
        result
    }

    private fun connect(): ZeroVaultApiClient {
        api?.let { return it }
        val meta = requireNotNull(storage.loadAccountMeta()) { "请先登录" }
        val current = tokens.currentTokens()
        check(current?.userId == meta.userId && current.deviceId == meta.deviceId) { "请重新登录以同步" }
        val client = ZeroVaultApiClient(meta.serverUrl, meta.allowInsecureHttp, tokens)
        api = client
        socket = VaultWebSocketClient(
            client.normalizedBaseUrl,
            scope,
            { tokens.currentTokens()?.accessToken },
            { rejected -> client.refreshSingleFlight(rejected).accessToken },
            { event ->
                when (event) {
                    VaultWsEvent.Authenticated -> scope.launch { backgroundSync() }
                    is VaultWsEvent.VaultUpdated -> if (event.sourceDeviceId != meta.deviceId &&
                        event.revision > (storage.loadAccountMeta()?.lastSyncedRevision ?: 0L)
                    ) scope.launch { backgroundSync() } else Unit
                    is VaultWsEvent.SessionRevoked -> {
                        tokens.currentTokens()?.takeIf { it.userId == meta.userId && it.deviceId == meta.deviceId }?.let {
                            tokens.terminate(it, ZeroVaultException(
                                "SESSION_REVOKED", "设备会话已撤销", httpStatus = 401
                            ))
                        }
                    }
                    is VaultWsEvent.Disconnected -> Unit
                }
            },
            allowInsecureHttp = meta.allowInsecureHttp
        ).also { it.connect() }
        return client
    }

    private fun revokeLocally(message: String) {
        sessionKeyHolder.lock()
        scope.launch {
            serialized {
                if (tokens.currentTokens() != null) return@serialized
                stopConnection()
                storage.loadAccountMeta()?.let {
                    // 保留尚未同步的密文。撤销后必须通过服务器重新登录。
                    storage.saveAccountMeta(it.copy(reauthenticationRequired = true))
                }
                signedOutMessage.value = message
                changed()
                runCatching { pinUnlockManager.disablePin() }
                runCatching { biometricManager.clear() }
            }
        }
    }

    private fun stopConnection() {
        socket?.disconnect()
        socket = null
        api = null
    }

    private fun install(meta: AccountMeta, newTokens: SessionTokens, key: String, epoch: Long) {
        val previous = storage.loadAccountMeta()
        if (previous != null && (previous.userId != meta.userId || previous.serverUrl != meta.serverUrl)) {
            check(storage.loadPendingChanges().isEmpty() && storage.loadConflicts().isEmpty()) {
                "原账户仍有待同步更改或冲突，请先重新登录原账户并处理"
            }
            storage.clearAll()
        }
        stopConnection()
        pinUnlockManager.disablePin()
        biometricManager.clear()
        val lastRevision = storage.loadAccountMeta()?.lastSyncedRevision ?: 0L
        tokens.saveTokens(newTokens)
        storage.saveAccountMeta(meta.copy(lastSyncedRevision = lastRevision))
        sessionKeyHolder.unlock(meta.userId, key, epoch)
        signedOutMessage.value = null
        changed()
        startSessionSync()
    }

    suspend fun authenticate(
        server: String,
        allowHttp: Boolean,
        email: String,
        password: String,
        register: Boolean,
        invite: String
    ): String? = serialized {
        val epoch = sessionKeyHolder.currentEpoch()
        val client = ZeroVaultApiClient(server, allowHttp)
        val canonicalEmail = email.trim().lowercase()
        val previous = storage.loadAccountMeta()
        if (previous != null && (register || previous.email != canonicalEmail ||
                previous.serverUrl != client.normalizedBaseUrl)
        ) {
            check(storage.loadPendingChanges().isEmpty() && storage.loadConflicts().isEmpty()) {
                "原账户仍有待同步更改或冲突，请先重新登录原账户并处理"
            }
        }
        val deviceName = Build.MODEL.takeIf { it.isNotBlank() } ?: "Android"
        if (register) {
            val prepared = cryptoEngine.prepareRegister(canonicalEmail, password)
            val bundle = prepared.bundle
            val response = client.register(
                RegisterRequest(invite.trim().ifEmpty { null }, bundle.userId, bundle.email,
                    bundle.kdf, bundle.kdfSalt, bundle.authVerifier, bundle.recoveryAuthVerifier,
                    bundle.masterWrappedVaultKey, bundle.recoveryWrappedVaultKey, deviceName)
            )
            check(response.userId == bundle.userId) { "注册响应的账户标识不一致" }
            registrationRecoveryCode.value = prepared.recoveryKeyFormatted
            install(
                AccountMeta(response.userId, bundle.email, client.normalizedBaseUrl, allowHttp,
                    response.deviceId, bundle.kdf, bundle.kdfSalt, bundle.masterWrappedVaultKey),
                SessionTokens(response.userId, response.deviceId, response.accessToken,
                    response.refreshToken, response.expiresIn, response.refreshExpiresAt),
                prepared.vaultKeyB64, epoch
            )
            prepared.recoveryKeyFormatted
        } else {
            val prelogin = client.prelogin(canonicalEmail)
            val loginKeys = cryptoEngine.deriveLoginKeys(password, prelogin.kdfSalt, prelogin.kdf)
            val response = client.login(LoginRequest(canonicalEmail, loginKeys.authVerifier, deviceName))
            val key = cryptoEngine.unwrapVaultKey(response.userId, loginKeys.masterWrapKeyB64,
                response.masterWrappedVaultKey)
            install(
                AccountMeta(response.userId, canonicalEmail, client.normalizedBaseUrl, allowHttp,
                    response.deviceId, response.kdf, response.kdfSalt, response.masterWrappedVaultKey),
                SessionTokens(response.userId, response.deviceId, response.accessToken,
                    response.refreshToken, response.expiresIn, response.refreshExpiresAt),
                key, epoch
            )
            null
        }
    }

    suspend fun recover(server: String, allowHttp: Boolean, email: String, code: String, password: String) =
        serialized {
            val client = ZeroVaultApiClient(server, allowHttp)
            val material = cryptoEngine.deriveRecoveryKeys(code)
            val challenge = client.recoverChallenge(RecoverChallengeRequest(email, material.recoveryAuthVerifier))
            val payload = cryptoEngine.prepareRecoveryComplete(
                challenge.userId, code, challenge.recoveryWrappedVaultKey, password
            ).payload
            check(client.recoverComplete(RecoverCompleteRequest(email, payload.recoveryAuthVerifier,
                payload.newKdf, payload.newKdfSalt, payload.newAuthVerifier, payload.newMasterWrappedVaultKey))
                .recovered) { "服务端未确认恢复" }
            if (storage.loadAccountMeta()?.let {
                    it.userId == challenge.userId && it.serverUrl == client.normalizedBaseUrl
                } == true) tokens.onForceLogout("SESSION_REVOKED", "恢复后请重新登录")
        }

    fun unlockWithMaster(meta: AccountMeta, password: String): String {
        val keys = cryptoEngine.deriveLoginKeys(password, meta.kdfSalt, meta.kdf)
        return cryptoEngine.unwrapVaultKey(meta.userId, keys.masterWrapKeyB64, meta.masterWrappedVaultKey)
    }

    fun finishUnlock(meta: AccountMeta, key: String, epoch: Long): Boolean =
        storage.loadAccountMeta()?.let {
            it.userId == meta.userId && it.deviceId == meta.deviceId && !deviceLocked() && localUnlockAllowed(it) &&
                sessionKeyHolder.unlock(it.userId, key, epoch)
        } ?: false

    fun localUnlockAllowed(meta: AccountMeta): Boolean =
        !meta.reauthenticationRequired && tokens.currentTokens()?.let {
            it.userId == meta.userId && it.deviceId == meta.deviceId
        } == true

    fun deviceLocked(): Boolean = getSystemService(KeyguardManager::class.java)?.isKeyguardLocked != false

    fun <T : Any> unlocked(action: (String, String) -> T): T =
        checkNotNull(sessionKeyHolder.withVaultKey(action)) { "密码库已锁定" }

    suspend fun rotatePassword(oldPassword: String, newPassword: String) = serialized {
        val meta = requireNotNull(storage.loadAccountMeta())
        val keys = cryptoEngine.deriveLoginKeys(oldPassword, meta.kdfSalt, meta.kdf)
        val key = cryptoEngine.unwrapVaultKey(meta.userId, keys.masterWrapKeyB64, meta.masterWrappedVaultKey)
        val payload = cryptoEngine.prepareRotatePassword(meta.userId, key, keys.authVerifier, newPassword)
        check(connect().rotatePassword(payload).rotated) { "服务端未确认改密" }
        storage.saveAccountMeta(meta.copy(kdf = payload.newKdf, kdfSalt = payload.newKdfSalt,
            masterWrappedVaultKey = payload.newMasterWrappedVaultKey))
        pinUnlockManager.disablePin()
        biometricManager.clear()
    }

    suspend fun listDevices() = serialized { connect().listDevices().devices }

    suspend fun revokeDevice(id: String) = serialized {
        check(connect().revokeDevice(id).revoked) { "服务端未确认撤销设备" }
        if (id == storage.loadAccountMeta()?.deviceId) {
            tokens.onForceLogout("SESSION_REVOKED", "当前设备已撤销")
        }
    }

    suspend fun logout() = serialized {
        check(storage.loadPendingChanges().isEmpty() && storage.loadConflicts().isEmpty()) {
            "请先同步待提交变更并解决冲突"
        }
        if (tokens.currentTokens() != null) connect().logout()
        stopConnection()
        sessionKeyHolder.lock()
        pinUnlockManager.disablePin()
        biometricManager.clear()
        storage.clearAll()
        changed()
    }
}
