package cc.aiwfg.zerovault.security

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.os.Build
import android.os.PersistableBundle
import android.os.SystemClock
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import java.security.MessageDigest

/**
 * 安全剪贴板管理器：
 * - Android 13+（API 33+）为敏感复制内容附加 `ClipDescription.EXTRA_IS_SENSITIVE = true`，隐藏系统浮动明文预览；
 * - 定时（默认 30 秒）按 SHA-256 摘要比对剪贴板内容，仅当仍为同一敏感文本时执行清空，不误删用户新复制的内容。
 */
class ClipboardSecurityManager(
    context: Context,
    private val scope: CoroutineScope
) {
    private val clipboard = context.applicationContext.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager

    @Volatile
    var clearDelaySeconds: Int = DEFAULT_CLEAR_DELAY_SECONDS

    @Volatile
    private var clearJob: Job? = null
    private var pending: Pair<String, Long>? = null

    fun copySensitive(label: String, text: String) {
        val clip = ClipData.newPlainText(label, text)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            clip.description.extras = PersistableBundle().apply {
                putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
            }
        }
        clipboard.setPrimaryClip(clip)

        val expectedHash = sha256Hex(text)
        val delaySecs = clearDelaySeconds
        clearJob?.cancel()
        pending = null
        if (delaySecs > 0) {
            pending = expectedHash to (SystemClock.elapsedRealtime() + delaySecs * 1_000L)
            clearJob = scope.launch {
                delay(delaySecs * 1_000L)
                clearExpiredCopy()
            }
        }
    }

    fun copyPlain(label: String, text: String) {
        val clip = ClipData.newPlainText(label, text)
        clipboard.setPrimaryClip(clip)
    }

    fun clearExpiredCopy() {
        val (expectedSha256, deadline) = pending ?: return
        if (SystemClock.elapsedRealtime() < deadline) return
        // 后台读取受限时保留摘要，由窗口重新取得焦点时再核对。
        val currentClip = runCatching { clipboard.primaryClip }.getOrNull() ?: return
        pending = null
        if (currentClip.itemCount == 0) return
        val currentText = currentClip.getItemAt(0)?.text?.toString() ?: return
        if (sha256Hex(currentText) == expectedSha256) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                clipboard.clearPrimaryClip()
            } else {
                clipboard.setPrimaryClip(ClipData.newPlainText("", ""))
            }
        }
    }

    companion object {
        const val DEFAULT_CLEAR_DELAY_SECONDS = 30
        val PRESET_CLEAR_SECONDS = listOf(15, 30, 60, 120)

        fun sha256Hex(value: String): String {
            val digest = MessageDigest.getInstance("SHA-256").digest(value.toByteArray(Charsets.UTF_8))
            return digest.joinToString("") { "%02x".format(it) }
        }
    }
}
