package cc.aiwfg.zerovault.ui

import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import cc.aiwfg.zerovault.ZeroVaultApplication
import cc.aiwfg.zerovault.model.ZeroVaultException
import cc.aiwfg.zerovault.network.ServerUrlValidator
import cc.aiwfg.zerovault.security.PinUnlockOutcome
import cc.aiwfg.zerovault.storage.AccountMeta
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.launch
import javax.crypto.Cipher

internal fun uiError(error: Throwable): String = when (error) {
    is ZeroVaultException -> error.localizedMessageZh
    is IllegalStateException, is IllegalArgumentException -> error.message ?: "当前操作失败"
    else -> "操作失败，请检查连接或重新解锁"
}

@Composable
internal fun SecretField(value: String, change: (String) -> Unit, label: String, pin: Boolean = false) {
    OutlinedTextField(
        value, change, label = { Text(label) }, modifier = Modifier.fillMaxWidth(),
        singleLine = true, visualTransformation = PasswordVisualTransformation(),
        keyboardOptions = KeyboardOptions(keyboardType = if (pin) KeyboardType.NumberPassword else KeyboardType.Password)
    )
}

@Composable
internal fun Input(value: String, change: (String) -> Unit, label: String, singleLine: Boolean = true) {
    OutlinedTextField(value, change, label = { Text(label) }, modifier = Modifier.fillMaxWidth(), singleLine = singleLine)
}

@Composable
internal fun Page(content: @Composable ColumnScope.() -> Unit) {
    Column(
        Modifier.fillMaxSize().safeDrawingPadding().imePadding().verticalScroll(rememberScrollState()).padding(20.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp), content = content
    )
}

internal fun biometricPrompt(
    activity: FragmentActivity,
    cryptoObject: BiometricPrompt.CryptoObject,
    title: String,
    onError: (String) -> Unit,
    onResult: (Cipher) -> Unit
) {
    val prompt = BiometricPrompt(activity, ContextCompat.getMainExecutor(activity),
        object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                val cipher = result.cryptoObject?.cipher
                if (cipher == null) onError("系统未返回已认证的密钥")
                else onResult(cipher)
            }

            override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                onError(errString.toString())
            }
        })
    prompt.authenticate(
        BiometricPrompt.PromptInfo.Builder().setTitle(title)
            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
            .setNegativeButtonText("取消").build(),
        cryptoObject
    )
}

@Composable
fun ZeroVaultScreen(activity: FragmentActivity, app: ZeroVaultApplication) {
    val unlocked by app.sessionKeyHolder.isUnlocked.collectAsState()
    val revision by app.revision.collectAsState()
    val signedOutMessage by app.signedOutMessage.collectAsState()
    val meta = remember(revision) { app.storage.loadAccountMeta() }
    val recoveryCode by app.registrationRecoveryCode.collectAsState()
    var reauthenticate by remember { mutableStateOf(false) }

    Surface(Modifier.fillMaxSize()) {
        val code = recoveryCode
        when {
            code != null -> Page {
                Text("保存恢复码", style = MaterialTheme.typography.headlineMedium)
                Text("恢复码只展示一次。请把它保存在安全位置。丢失主密码时，可以用它恢复密码库。")
                SelectionText(code)
                OutlinedButton(onClick = { app.clipboard.copySensitive("恢复码", code) }) { Text("复制恢复码") }
                Button(onClick = { app.registrationRecoveryCode.value = null }) { Text("我已保存") }
            }
            meta == null || !app.localUnlockAllowed(meta) || reauthenticate -> AuthPage(
                app, meta, signedOutMessage,
                onSuccess = {
                    reauthenticate = false
                },
                onCancel = if (meta != null && app.localUnlockAllowed(meta)) ({ reauthenticate = false }) else null
            )
            !unlocked -> UnlockPage(activity, app, meta) { reauthenticate = true }
            else -> VaultHome(activity, app, meta, revision)
        }
    }
}

@Composable
private fun SelectionText(value: String) {
    androidx.compose.foundation.text.selection.SelectionContainer { Text(value, style = MaterialTheme.typography.titleMedium) }
}

@Composable
private fun AuthPage(
    app: ZeroVaultApplication,
    meta: AccountMeta?,
    notice: String?,
    onSuccess: (String?) -> Unit,
    onCancel: (() -> Unit)?
) {
    val scope = rememberCoroutineScope()
    var server by remember { mutableStateOf(meta?.serverUrl ?: ServerUrlValidator.DEFAULT_SERVER_URL) }
    var email by remember { mutableStateOf(meta?.email.orEmpty()) }
    var password by remember { mutableStateOf("") }
    var confirm by remember { mutableStateOf("") }
    var code by remember { mutableStateOf("") }
    var mode by remember { mutableStateOf("登录") }
    var allowHttp by remember { mutableStateOf(false) }
    var busy by remember { mutableStateOf(false) }
    var message by remember { mutableStateOf(notice) }
    Page {
        Text("ZeroVault", style = MaterialTheme.typography.displaySmall)
        Text(mode, style = MaterialTheme.typography.titleLarge)
        Input(server, { server = it; allowHttp = false }, "服务端地址")
        if (server.trimStart().startsWith("http://", ignoreCase = true)) {
            Row {
                Checkbox(allowHttp, { allowHttp = it })
                Text("确认使用非加密 HTTP。服务器地址及认证数据可能被拦截。")
            }
        }
        Input(email, { email = it }, "电子邮箱")
        SecretField(password, { password = it }, if (mode == "恢复账户") "新主密码" else "主密码")
        if (mode != "登录") {
            SecretField(confirm, { confirm = it }, "确认主密码")
        }
        if (mode == "注册") SecretField(code, { code = it }, "邀请码（可选）")
        if (mode == "恢复账户") SecretField(code, { code = it }, "恢复码")
        message?.let { Text(it, color = MaterialTheme.colorScheme.error) }
        Button(enabled = !busy && password.isNotEmpty() && email.isNotBlank(), onClick = {
            if (mode != "登录" && password != confirm) {
                message = "两次输入的主密码不一致"
            } else {
                busy = true
                message = null
                scope.launch {
                    try {
                        if (mode == "恢复账户") {
                            app.recover(server, allowHttp, email, code, password)
                            mode = "登录"
                            message = "主密码已重置，请重新登录"
                        } else {
                            onSuccess(app.authenticate(server, allowHttp, email, password, mode == "注册", code))
                        }
                        password = ""
                        confirm = ""
                        code = ""
                    } catch (cancelled: CancellationException) {
                        throw cancelled
                    } catch (error: Exception) {
                        message = uiError(error)
                    } finally {
                        busy = false
                    }
                }
            }
        }) { Text(if (busy) "处理中…" else mode) }
        Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
            listOf("登录", "注册", "恢复账户").filter { it != mode }.forEach { next ->
                TextButton(enabled = !busy, onClick = {
                    mode = next
                    password = ""
                    confirm = ""
                    code = ""
                    message = null
                }) { Text(next) }
            }
        }
        if (onCancel != null) TextButton(onClick = onCancel, enabled = !busy) { Text("返回锁屏") }
    }
}

@Composable
private fun UnlockPage(activity: FragmentActivity, app: ZeroVaultApplication, meta: AccountMeta, onLogin: () -> Unit) {
    val scope = rememberCoroutineScope()
    var code by remember { mutableStateOf("") }
    var pinSelected by remember { mutableStateOf(false) }
    var remaining by remember { mutableIntStateOf(app.pinUnlockManager.remainingAttempts(meta.userId, meta.deviceId)) }
    var message by remember { mutableStateOf<String?>(null) }
    var busy by remember { mutableStateOf(false) }

    fun unlock(key: String, epoch: Long) {
        check(app.finishUnlock(meta, key, epoch)) { "当前解锁请求已失效，请重试" }
        code = ""
        app.startSessionSync()
    }

    Page {
        Text("密码库已锁定", style = MaterialTheme.typography.headlineMedium)
        Text(meta.email)
        SecretField(code, { code = it }, if (pinSelected) "PIN · 剩余 $remaining 次" else "主密码", pinSelected)
        Button(enabled = !busy && code.isNotEmpty(), onClick = {
            val epoch = app.sessionKeyHolder.currentEpoch()
            busy = true
            scope.launch {
                try {
                    if (pinSelected) {
                        when (val result = app.serialized { app.pinUnlockManager.unlockWithPin(meta.userId, meta.deviceId, code) }) {
                            is PinUnlockOutcome.Success -> unlock(result.vaultKeyB64, epoch)
                            is PinUnlockOutcome.WrongPin -> {
                                remaining = result.remainingAttempts
                                message = "PIN 错误，还可尝试 $remaining 次"
                            }
                            else -> {
                                remaining = 0
                                pinSelected = false
                                message = "PIN 封装已停用，请使用主密码"
                            }
                        }
                    } else {
                        val key = app.serialized { app.unlockWithMaster(meta, code) }
                        unlock(key, epoch)
                    }
                } catch (cancelled: CancellationException) {
                    throw cancelled
                } catch (error: Exception) {
                    message = uiError(error)
                } finally {
                    code = ""
                    busy = false
                }
            }
        }) { Text(if (busy) "正在解锁…" else "解锁") }
        if (remaining > 0) TextButton(enabled = !busy, onClick = {
            code = ""
            pinSelected = !pinSelected
            message = null
        }) { Text(if (pinSelected) "使用主密码" else "使用 PIN") }
        if (app.biometricManager.isConfigured(meta.userId, meta.deviceId)) {
            OutlinedButton(enabled = !busy, onClick = {
                val epoch = app.sessionKeyHolder.currentEpoch()
                try {
                    biometricPrompt(activity, app.biometricManager.prepareUnlockCryptoObject(meta.userId, meta.deviceId),
                        "使用生物识别解锁", { message = it }) { cipher ->
                        try {
                            unlock(app.biometricManager.completeUnlock(meta.userId, meta.deviceId, cipher), epoch)
                        } catch (error: Exception) {
                            message = uiError(error)
                        }
                    }
                } catch (error: Exception) {
                    message = uiError(error)
                }
            }) { Text("使用指纹或面容") }
        }
        message?.let { Text(it, color = MaterialTheme.colorScheme.error) }
        TextButton(enabled = !busy, onClick = onLogin) { Text("重新登录或恢复账户") }
    }
}
