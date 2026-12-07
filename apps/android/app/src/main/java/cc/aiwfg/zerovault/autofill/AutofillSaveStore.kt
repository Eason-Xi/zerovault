package cc.aiwfg.zerovault.autofill

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import java.util.UUID

internal class PendingAutofillSave(
    val target: String,
    val label: String,
    val username: String,
    val password: String,
    val device: String
) {
    override fun toString() = "PendingAutofillSave([REDACTED])"
}

/** 进程内短时交接，Intent 及系统历史中只有一次性标识。 */
internal class AutofillSaveStore(private val scope: CoroutineScope) {
    private var latest: Pair<String, PendingAutofillSave>? = null

    @Synchronized
    fun put(pending: PendingAutofillSave): String {
        val id = UUID.randomUUID().toString()
        latest = id to pending
        scope.launch {
            delay(120_000L)
            take(id)
        }
        return id
    }

    @Synchronized
    fun take(id: String): PendingAutofillSave? {
        val entry = latest?.takeIf { it.first == id } ?: return null
        latest = null
        return entry.second
    }
}
