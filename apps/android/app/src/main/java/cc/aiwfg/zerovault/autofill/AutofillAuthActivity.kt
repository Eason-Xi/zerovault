package cc.aiwfg.zerovault.autofill

import android.app.Activity
import android.app.assist.AssistStructure
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.os.SystemClock
import android.view.autofill.AutofillId
import android.view.autofill.AutofillManager
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.fragment.app.FragmentActivity
import cc.aiwfg.zerovault.ZeroVaultApplication
import cc.aiwfg.zerovault.model.ItemData
import cc.aiwfg.zerovault.model.LoginUri
import cc.aiwfg.zerovault.model.UriMatchMode
import cc.aiwfg.zerovault.model.VaultItem
import cc.aiwfg.zerovault.security.PinUnlockOutcome
import cc.aiwfg.zerovault.security.WindowSecurityHelper
import cc.aiwfg.zerovault.ui.Page
import cc.aiwfg.zerovault.ui.SecretField
import cc.aiwfg.zerovault.ui.biometricPrompt
import cc.aiwfg.zerovault.ui.theme.ZeroVaultTheme
import cc.aiwfg.zerovault.ui.uiError
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.launch
import java.time.Instant
import java.util.UUID

class AutofillAuthActivity : FragmentActivity() {
    private val app by lazy { application as ZeroVaultApplication }

    @Suppress("DEPRECATION")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        WindowSecurityHelper.applySecureScreen(this)
        val save = if (intent.getStringExtra(EXTRA_MODE) == MODE_SAVE) {
            intent.data?.schemeSpecificPart?.let(app.autofillSaves::take)
        } else null
        val isSave = intent.getStringExtra(EXTRA_MODE) == MODE_SAVE
        val meta = app.storage.loadAccountMeta()
        val target = save?.target ?: intent.getStringExtra(EXTRA_TARGET_URL)
        val display = save?.label ?: intent.getStringExtra(EXTRA_DISPLAY_TARGET)
        val form = if (isSave) null else validateFill(target)
        if (meta == null || !app.localUnlockAllowed(meta) || target == null ||
            (isSave && save?.device != meta.deviceId) ||
            (!isSave && (form == null || intent.getStringExtra(EXTRA_DEVICE) != meta.deviceId))
        ) {
            finish()
            return
        }

        setContent {
            ZeroVaultTheme {
                val scope = rememberCoroutineScope()
                val unlocked by app.sessionKeyHolder.isUnlocked.collectAsState()
                var matches by remember { mutableStateOf<List<VaultItem>?>(null) }
                var keyInput by remember { mutableStateOf("") }
                var pin by remember { mutableStateOf(false) }
                var remaining by remember { mutableIntStateOf(app.pinUnlockManager.remainingAttempts(meta.userId, meta.deviceId)) }
                var busy by remember { mutableStateOf(false) }
                var error by remember { mutableStateOf<String?>(null) }

                fun run(action: suspend () -> Unit) {
                    if (busy) return
                    busy = true
                    error = null
                    scope.launch {
                        try {
                            action()
                        } catch (cancelled: CancellationException) {
                            throw cancelled
                        } catch (failure: Exception) {
                            error = uiError(failure)
                        } finally {
                            busy = false
                        }
                    }
                }

                LaunchedEffect(unlocked) {
                    matches = null
                    if (unlocked) {
                        try {
                            matches = app.serialized {
                                app.unlocked { user, key ->
                                    check(user == meta.userId) { "账户已切换，请重新发起自动填充" }
                                    val items = app.syncEngine.decryptLocalVault(key, user).items
                                    val allMatches = app.cryptoEngine.findMatchingItems(items, target)
                                    if (save == null) allMatches else allMatches.filter {
                                        val login = it.data as? ItemData.Login
                                        login != null && login.username.orEmpty() == save.username && login.uris.any { uri ->
                                            app.cryptoEngine.matchUri(uri.uri, target, UriMatchMode.EXACT)
                                        }
                                    }
                                }
                            }
                            if (save == null) matches?.singleOrNull()?.let { completeFill(it, form, target) }
                        } catch (cancelled: CancellationException) {
                            throw cancelled
                        } catch (failure: Exception) {
                            error = uiError(failure)
                        }
                    }
                }

                fun saveItem(previous: VaultItem?) {
                    val pending = save ?: return
                    run {
                        app.serialized {
                            check(app.storage.loadAccountMeta()?.deviceId == pending.device) { "账户已切换" }
                            app.unlocked { user, key ->
                                val now = Instant.now().toString()
                                val login = (previous?.data as? ItemData.Login)
                                    ?: ItemData.Login(username = pending.username.ifEmpty { null },
                                        uris = listOf(LoginUri(pending.target, UriMatchMode.EXACT)))
                                val item = previous ?: VaultItem(UUID.randomUUID().toString(), pending.label,
                                    data = login, createdAt = now, updatedAt = now)
                                app.syncEngine.saveItemLocally(key, user,
                                    item.copy(data = login.copy(password = pending.password), updatedAt = now))
                            }
                        }
                        app.changed()
                        app.startSessionSync()
                        finish()
                    }
                }

                Surface {
                    Page {
                        Text(if (save == null) "ZeroVault 自动填充" else "保存登录凭据",
                            style = MaterialTheme.typography.titleLarge)
                        Text(display.orEmpty())
                        error?.let { Text(it, color = MaterialTheme.colorScheme.error) }

                        if (unlocked) {
                            val options = matches
                            when {
                                options == null -> LinearProgressIndicator(Modifier.fillMaxWidth())
                                save != null -> {
                                    Button(enabled = !busy, onClick = { saveItem(null) }) { Text("保存为新条目") }
                                    options.forEach { item ->
                                        OutlinedButton(enabled = !busy, onClick = { saveItem(item) }) {
                                            Text("更新 ${item.name}")
                                        }
                                    }
                                }
                                options.isEmpty() -> Text("未找到匹配此目标的登录条目")
                                else -> options.take(40).forEach { item ->
                                    OutlinedButton(onClick = { completeFill(item, form, target) }) {
                                        Text("${item.name} · ${item.subtitle}")
                                    }
                                }
                            }
                        } else {
                            SecretField(keyInput, { keyInput = it }, if (pin) "PIN · 剩余 $remaining 次" else "主密码", pin)
                            Button(enabled = !busy && keyInput.isNotEmpty(), onClick = {
                                val epoch = app.sessionKeyHolder.currentEpoch()
                                val secret = keyInput
                                keyInput = ""
                                run {
                                    val key = if (pin) {
                                        when (val result = app.serialized {
                                            app.pinUnlockManager.unlockWithPin(meta.userId, meta.deviceId, secret)
                                        }) {
                                            is PinUnlockOutcome.Success -> result.vaultKeyB64
                                            is PinUnlockOutcome.WrongPin -> {
                                                remaining = result.remainingAttempts
                                                error = "PIN 错误，还可尝试 $remaining 次"
                                                null
                                            }
                                            else -> {
                                                remaining = 0
                                                pin = false
                                                error = "PIN 封装已停用，请使用主密码"
                                                null
                                            }
                                        }
                                    } else app.serialized { app.unlockWithMaster(meta, secret) }
                                    if (key != null) check(app.finishUnlock(meta, key, epoch)) { "解锁请求已过期" }
                                }
                            }) { Text("解锁") }
                            if (remaining > 0) TextButton(enabled = !busy, onClick = {
                                pin = !pin
                                keyInput = ""
                            }) { Text(if (pin) "使用主密码" else "使用 PIN") }

                            if (app.biometricManager.isConfigured(meta.userId, meta.deviceId)) {
                                TextButton(enabled = !busy, onClick = {
                                    val epoch = app.sessionKeyHolder.currentEpoch()
                                    try {
                                        biometricPrompt(this@AutofillAuthActivity,
                                            app.biometricManager.prepareUnlockCryptoObject(meta.userId, meta.deviceId),
                                            "使用生物识别解锁", { error = it }) { cipher ->
                                            run {
                                                val key = app.biometricManager.completeUnlock(meta.userId, meta.deviceId, cipher)
                                                check(app.finishUnlock(meta, key, epoch)) { "解锁请求已过期" }
                                            }
                                        }
                                    } catch (failure: Exception) {
                                        error = uiError(failure)
                                    }
                                }) { Text("使用指纹或面容") }
                            }
                        }
                        TextButton(onClick = { finish() }) { Text("取消") }
                    }
                }
            }
        }
    }

    @Suppress("DEPRECATION")
    private fun validateFill(target: String?): ParsedFormResult<AutofillId>? {
        if (SystemClock.elapsedRealtime() > intent.getLongExtra(EXTRA_EXPIRY, 0)) return null
        val assist = intent.getParcelableExtra<AssistStructure>(AutofillManager.EXTRA_ASSIST_STRUCTURE) ?: return null
        val form = runCatching { StructureParser.parseAssistStructure(assist) }.getOrNull() ?: return null
        if (form.activityPackageName != intent.getStringExtra(EXTRA_SOURCE_PACKAGE) ||
            form.usernameField?.id != intent.getParcelableExtra<AutofillId>(EXTRA_USERNAME_ID) ||
            form.passwordField?.id != intent.getParcelableExtra<AutofillId>(EXTRA_PASSWORD_ID)
        ) return null
        val actual = when (val decision = AutofillSecurityPolicy.evaluate(form)) {
            is AutofillTargetDecision.WebTarget -> decision.targetUrl.takeIf {
                BrowserPackages.isTrustedWebProvider(this, form.activityPackageName)
            }
            is AutofillTargetDecision.AndroidAppTarget -> decision.targetUrl
            is AutofillTargetDecision.Blocked -> null
        }
        return form.takeIf { actual != null && actual == target }
    }

    private fun completeFill(item: VaultItem, form: ParsedFormResult<AutofillId>?, target: String) {
        if (form != null && !app.deviceLocked() && app.sessionKeyHolder.isUnlocked.value &&
            validateFill(target) != null && app.storage.loadAccountMeta()?.deviceId == intent.getStringExtra(EXTRA_DEVICE)
        ) {
            val login = item.data as? ItemData.Login
            val dataset = login?.let {
                ZeroVaultAutofillService.buildCredentialDataset(this, item, it, form.usernameField?.id, form.passwordField?.id)
            }
            if (dataset != null) {
                val result = Intent().putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, dataset)
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                    result.putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT_EPHEMERAL_DATASET, true)
                }
                setResult(Activity.RESULT_OK, result)
            }
        }
        finish()
    }

    companion object {
        const val EXTRA_MODE = "zv_mode"
        const val EXTRA_TARGET_URL = "zv_target_url"
        const val EXTRA_DISPLAY_TARGET = "zv_display_target"
        const val EXTRA_USERNAME_ID = "zv_username_id"
        const val EXTRA_PASSWORD_ID = "zv_password_id"
        const val EXTRA_SOURCE_PACKAGE = "zv_source_package"
        const val EXTRA_DEVICE = "zv_device"
        const val EXTRA_EXPIRY = "zv_expiry"
        const val MODE_FILL = "fill"
        const val MODE_SAVE = "save"
    }
}
