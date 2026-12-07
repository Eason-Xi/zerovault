package cc.aiwfg.zerovault.security

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.util.Arrays
import java.util.concurrent.atomic.AtomicLong

/**
 * 内存级解锁态会话密钥托管器：
 * - `VaultKey` 仅以可变 [ByteArray] 驻留内存，绝不落盘明文
 * - 锁定时立即执行 `Arrays.fill(0)` 覆盖清零并递增单调 [epoch] 防止异步解锁竞态
 */
class SessionKeyHolder {
    private val lockObj = Any()
    private var vaultKeyUtf8: ByteArray? = null
    private var activeUserId: String? = null
    private val epochCounter = AtomicLong(0L)

    private val _isUnlocked = MutableStateFlow(false)
    val isUnlocked: StateFlow<Boolean> = _isUnlocked.asStateFlow()

    fun currentEpoch(): Long = epochCounter.get()

    fun unlock(userId: String, vaultKeyB64: String, expectedEpoch: Long? = null): Boolean {
        synchronized(lockObj) {
            if (expectedEpoch != null && epochCounter.get() != expectedEpoch) {
                return false
            }
            wipeKeyLocked()
            vaultKeyUtf8 = vaultKeyB64.toByteArray(Charsets.UTF_8)
            activeUserId = userId
            _isUnlocked.value = true
            return true
        }
    }

    /** 在回调内临时借用已解锁的 VaultKey，避免在外部长期持有副本 */
    fun <T> withVaultKey(block: (userId: String, vaultKeyB64: String) -> T): T? {
        val copy: ByteArray
        val uid: String
        synchronized(lockObj) {
            val current = vaultKeyUtf8 ?: return null
            uid = activeUserId ?: return null
            copy = current.copyOf()
        }
        return try {
            block(uid, String(copy, Charsets.UTF_8))
        } finally {
            Arrays.fill(copy, 0.toByte())
        }
    }

    fun lock() {
        synchronized(lockObj) {
            epochCounter.incrementAndGet()
            wipeKeyLocked()
            activeUserId = null
            _isUnlocked.value = false
        }
    }

    private fun wipeKeyLocked() {
        vaultKeyUtf8?.let { Arrays.fill(it, 0.toByte()) }
        vaultKeyUtf8 = null
    }
}
