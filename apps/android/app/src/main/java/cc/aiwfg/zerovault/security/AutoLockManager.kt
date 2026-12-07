package cc.aiwfg.zerovault.security

import androidx.lifecycle.DefaultLifecycleObserver
import androidx.lifecycle.LifecycleOwner
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import java.util.concurrent.atomic.AtomicLong

/**
 * 后台超时自动锁定管理器：
 * 记录应用切入后台时的单调时钟，返回前台或自动填充被触发时若超出阈值则立即锁定并清零内存密钥。
 */
class AutoLockManager(
    private val onAutoLock: () -> Unit,
    private val clockMs: () -> Long,
    private val scope: CoroutineScope
) : DefaultLifecycleObserver {

    @Volatile
    var timeoutMinutes: Int = DEFAULT_TIMEOUT_MINUTES

    private val backgroundedAtMs = AtomicLong(0L)
    private var timer: Job? = null

    override fun onStop(owner: LifecycleOwner) {
        onEnterBackground()
    }

    override fun onStart(owner: LifecycleOwner) {
        checkTimeoutAndLockIfNeeded()
        backgroundedAtMs.set(0L)
        timer?.cancel()
    }

    fun onEnterBackground() {
        val now = clockMs()
        backgroundedAtMs.set(now)
        timer?.cancel()
        if (timeoutMinutes == 0) {
            onAutoLock()
        } else if (timeoutMinutes > 0) {
            timer = scope.launch {
                delay(timeoutMinutes * 60_000L)
                checkTimeoutAndLockIfNeeded()
            }
        }
    }

    /** 检查后台停留时间是否已超过自动锁定阈值；超限则返回 true 并立即锁定 */
    fun checkTimeoutAndLockIfNeeded(): Boolean {
        val bgAt = backgroundedAtMs.get()
        if (bgAt <= 0L) return false
        val limitMinutes = timeoutMinutes
        if (limitMinutes < 0) return false // 永不自动锁定（仅用户手动选择）
        val elapsedMs = clockMs() - bgAt
        val thresholdMs = limitMinutes * 60_000L
        return if (elapsedMs >= thresholdMs && backgroundedAtMs.compareAndSet(bgAt, 0L)) {
            onAutoLock()
            true
        } else {
            false
        }
    }

    companion object {
        const val DEFAULT_TIMEOUT_MINUTES = 5
        val PRESET_OPTIONS_MINUTES = listOf(0, 1, 5, 15, 30)
    }
}
