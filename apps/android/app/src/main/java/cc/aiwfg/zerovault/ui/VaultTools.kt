package cc.aiwfg.zerovault.ui

import android.content.Intent
import android.net.Uri
import android.provider.Settings
import android.view.autofill.AutofillManager
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.fragment.app.FragmentActivity
import cc.aiwfg.zerovault.ZeroVaultApplication
import cc.aiwfg.zerovault.crypto.NativeCryptoBridge
import cc.aiwfg.zerovault.model.*
import cc.aiwfg.zerovault.storage.AccountMeta
import cc.aiwfg.zerovault.storage.DecryptedVaultSnapshot
import cc.aiwfg.zerovault.storage.StoredConflict
import kotlinx.serialization.json.decodeFromJsonElement
import java.io.ByteArrayOutputStream
import java.time.Instant
import java.time.YearMonth
import java.time.ZoneId
import java.util.UUID

@Composable
internal fun GeneratorPage(app: ZeroVaultApplication, action: VaultAction) {
    var phrase by remember { mutableStateOf(false) }
    var length by remember(phrase) { mutableStateOf(if (phrase) "6" else "20") }
    var output by remember { mutableStateOf("") }
    var entropy by remember { mutableStateOf<Double?>(null) }
    Row {
        FilterChip(!phrase, { phrase = false; output = "" }, label = { Text("密码") })
        Spacer(Modifier.width(8.dp))
        FilterChip(phrase, { phrase = true; output = "" }, label = { Text("助记词") })
    }
    Input(length, { length = it.filter(Char::isDigit).take(3) }, if (phrase) "词数" else "长度")
    Button(onClick = {
        action.run {
            val count = requireNotNull(length.toIntOrNull()) { "请输入有效长度" }
            if (phrase) {
                val result = app.serialized { app.cryptoEngine.generatePassphrase(PassphraseOptions(words = count)) }
                output = result.passphrase
                entropy = result.entropyBits
            } else {
                output = app.serialized { app.cryptoEngine.generatePassword(PasswordOptions(length = count)) }
                entropy = null
            }
            null
        }
    }) { Text("生成") }
    if (output.isNotEmpty()) {
        Text(output, style = MaterialTheme.typography.titleMedium)
        entropy?.let { Text("估算熵值 ${"%.1f".format(it)} 位") }
        OutlinedButton(onClick = { app.clipboard.copySensitive("生成结果", output) }) { Text("复制") }
    }
}

@Composable
internal fun AuditPage(app: ZeroVaultApplication, snapshot: DecryptedVaultSnapshot, action: VaultAction) {
    var result by remember { mutableStateOf<AuditReport?>(null) }
    Button(onClick = {
        action.run {
            val date = YearMonth.now(ZoneId.of("Asia/Shanghai"))
            result = app.serialized { app.cryptoEngine.auditVault(snapshot.items, date.year, date.monthValue) }
            null
        }
    }) { Text("运行本地审计") }
    result?.let { report ->
        Text("安全评分 ${report.score} / 100", style = MaterialTheme.typography.titleLarge)
        Text("${report.totalActiveItems} 个有效条目 · ${report.loginCount} 个登录条目")
        report.weakPasswords.forEach { Text("弱密码 · ${it.itemName}") }
        report.reusedGroups.forEach { Text("密码复用 · ${it.itemNames.joinToString("、")}") }
        report.expiredCards.forEach { Text("银行卡已过期 · ${it.itemName}") }
        report.expiringSoonCards.forEach { Text("银行卡即将过期 · ${it.itemName}") }
    }
}

@Composable
internal fun ConflictPage(app: ZeroVaultApplication, revision: Long, action: VaultAction) {
    var conflicts by remember(revision) { mutableStateOf(emptyList<StoredConflict>()) }
    LaunchedEffect(revision) { conflicts = app.serialized { app.storage.loadConflicts() } }
    if (conflicts.isEmpty()) Text("暂无待解决的同步冲突")
    conflicts.forEach { conflict ->
        var labels by remember(conflict) { mutableStateOf<Pair<String, String>?>(null) }
        LaunchedEffect(conflict) {
            labels = app.serialized {
                fun describe(envelope: CipherEnvelope): String = runCatching {
                    app.unlocked { user, key ->
                        val data = app.cryptoEngine.decryptRecord(key, user, conflict.id, conflict.recordScope, envelope)
                        val json = NativeCryptoBridge.DefaultJson
                        if (conflict.recordScope == RecordScope.FOLDER) {
                            json.decodeFromJsonElement<Folder>(data).also { check(it.id == conflict.id) }.name
                        } else {
                            val item = json.decodeFromJsonElement<VaultItem>(data).also { check(it.id == conflict.id) }
                            val login = item.data as? ItemData.Login
                            if (login?.password != null) "${item.name} · ${login.username.orEmpty()} · 密码 ••••••" else item.name
                        }
                    }
                }.getOrDefault("完整性检查失败")
                describe(conflict.localEnvelope) to describe(conflict.serverRecord.envelope)
            }
        }
        OutlinedCard(Modifier.fillMaxWidth()) {
            Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("本机版本 · ${labels?.first.orEmpty()}${if (conflict.localDeleted) "（已删除）" else ""}")
                Text("服务器版本 · ${labels?.second.orEmpty()}")
                Row {
                    listOf("采用本机版本" to true, "采用服务器版本" to false).forEach { (label, local) ->
                        TextButton(onClick = {
                            action.run {
                                app.serialized { app.syncEngine.resolveConflict(conflict, local) }
                                app.changed()
                                if (local) app.startSessionSync()
                                "冲突已处理"
                            }
                        }) { Text(label) }
                    }
                }
            }
        }
    }
}

@Composable
internal fun SettingsPage(
    activity: FragmentActivity, app: ZeroVaultApplication, meta: AccountMeta,
    snapshot: DecryptedVaultSnapshot, action: VaultAction
) {
    var pin by remember { mutableStateOf("") }
    var pinConfirm by remember { mutableStateOf("") }
    var showPin by remember { mutableStateOf(false) }
    var pinEnabled by remember { mutableStateOf(app.pinUnlockManager.isConfigured(meta.userId, meta.deviceId)) }
    var biometricEnabled by remember { mutableStateOf(app.biometricManager.isConfigured(meta.userId, meta.deviceId)) }
    var biometricError by remember { mutableStateOf<String?>(null) }
    var lockMinutes by remember { mutableIntStateOf(app.autoLockManager.timeoutMinutes) }
    var clipboardSeconds by remember { mutableIntStateOf(app.clipboard.clearDelaySeconds) }
    var devices by remember { mutableStateOf(emptyList<DeviceInfo>()) }
    var revoke by remember { mutableStateOf<DeviceInfo?>(null) }
    var changePassword by remember { mutableStateOf(false) }
    var oldPassword by remember { mutableStateOf("") }
    var newPassword by remember { mutableStateOf("") }
    var newConfirm by remember { mutableStateOf("") }
    val autofill = activity.getSystemService(AutofillManager::class.java)
    var autofillStatus by remember { mutableStateOf(autofill?.hasEnabledAutofillServices() == true) }
    val enableAutofill = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) {
        autofillStatus = autofill?.hasEnabledAutofillServices() == true
    }

    Text("本机安全", style = MaterialTheme.typography.titleLarge)
    Text("服务端 ${meta.serverUrl}")
    Text(if (autofillStatus) "系统自动填充已启用" else "系统自动填充未启用")
    OutlinedButton(onClick = {
        enableAutofill.launch(Intent(Settings.ACTION_REQUEST_SET_AUTOFILL_SERVICE,
            Uri.parse("package:${activity.packageName}")))
    }) { Text("选择系统自动填充服务") }
    OutlinedButton(onClick = {
        if (biometricEnabled) {
            action.run {
                app.serialized { app.biometricManager.clear() }
                biometricEnabled = false
                "生物识别解锁已关闭"
            }
        } else {
            val epoch = app.sessionKeyHolder.currentEpoch()
            try {
                val crypt = app.biometricManager.prepareEnableCryptoObject()
                biometricPrompt(activity, crypt, "启用生物识别解锁", { biometricError = it }) { cipher ->
                    action.run {
                        app.serialized {
                            check(epoch == app.sessionKeyHolder.currentEpoch()) { "请重新解锁后再设置" }
                            app.unlocked { user, key -> app.biometricManager.completeEnable(user, meta.deviceId, key, cipher) }
                        }
                        biometricEnabled = true
                        biometricError = null
                        "生物识别解锁已开启"
                    }
                }
            } catch (error: Exception) {
                biometricError = uiError(error)
            }
        }
    }) { Text(if (biometricEnabled) "关闭生物识别解锁" else "启用指纹或面容解锁") }
    biometricError?.let { Text(it, color = MaterialTheme.colorScheme.error) }
    OutlinedButton(onClick = {
        if (pinEnabled) action.run {
            app.serialized { app.pinUnlockManager.disablePin() }
            pinEnabled = false
            "PIN 解锁已关闭"
        } else showPin = !showPin
    }) { Text(if (pinEnabled) "关闭 PIN 解锁" else "设置 PIN 解锁") }
    if (showPin) {
        SecretField(pin, { pin = it }, "新 PIN（6 至 12 位数字）", true)
        SecretField(pinConfirm, { pinConfirm = it }, "确认 PIN", true)
        Button(onClick = {
            action.run {
                app.serialized { app.unlocked { user, key ->
                    app.pinUnlockManager.enablePin(user, meta.deviceId, key, pin, pinConfirm)
                } }
                pin = ""
                pinConfirm = ""
                showPin = false
                pinEnabled = true
                "PIN 解锁已开启"
            }
        }) { Text("保存 PIN") }
    }

    Presets("后台自动锁定", listOf(0, 1, 5, 15, 30), lockMinutes,
        { if (it == 0) "立即" else "$it 分钟" }) {
        lockMinutes = it
        app.autoLockManager.timeoutMinutes = it
        app.preferences.edit().putInt("lock_minutes", it).apply()
    }
    Presets("敏感剪贴板清理", listOf(15, 30, 60, 120), clipboardSeconds, { "$it 秒" }) {
        clipboardSeconds = it
        app.clipboard.clearDelaySeconds = it
        app.preferences.edit().putInt("clipboard_seconds", it).apply()
    }

    HorizontalDivider()
    Text("账号与设备", style = MaterialTheme.typography.titleLarge)
    TextButton(onClick = { changePassword = !changePassword }) { Text("修改主密码") }
    if (changePassword) {
        SecretField(oldPassword, { oldPassword = it }, "当前主密码")
        SecretField(newPassword, { newPassword = it }, "新主密码")
        SecretField(newConfirm, { newConfirm = it }, "确认新主密码")
        Button(enabled = newPassword.isNotEmpty() && newPassword == newConfirm, onClick = {
            action.run {
                app.rotatePassword(oldPassword, newPassword)
                oldPassword = ""
                newPassword = ""
                newConfirm = ""
                changePassword = false
                pinEnabled = false
                biometricEnabled = false
                "主密码已修改，其他设备已退出"
            }
        }) { Text("保存新主密码") }
    }
    TextButton(onClick = { action.run { devices = app.listDevices(); null } }) { Text("查看已登录设备") }
    devices.filterNot { it.revoked }.forEach { device ->
        Row {
            Text(if (device.isCurrent) "${device.deviceName}（本机）" else device.deviceName, Modifier.weight(1f))
            if (!device.isCurrent) TextButton(onClick = { revoke = device }) { Text("撤销") }
        }
    }
    revoke?.let { device ->
        AlertDialog(onDismissRequest = { revoke = null }, title = { Text("撤销设备") },
            text = { Text("${device.deviceName} 将退出登录。") },
            confirmButton = { TextButton(onClick = {
                revoke = null
                action.run { app.revokeDevice(device.id); devices = app.listDevices(); "设备已撤销" }
            }) { Text("撤销") } },
            dismissButton = { TextButton(onClick = { revoke = null }) { Text("取消") } })
    }
    HorizontalDivider()
    TransferSettings(activity, app, snapshot, action)
    HorizontalDivider()
    OutlinedButton(onClick = { action.run { app.logout(); null } }) { Text("退出登录") }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun Presets(label: String, options: List<Int>, selected: Int, format: (Int) -> String, onSelect: (Int) -> Unit) {
    Text(label)
    FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
        options.forEach { FilterChip(selected == it, { onSelect(it) }, label = { Text(format(it)) }) }
    }
}

private enum class TransferFormat(val filename: String) {
    BACKUP("ZeroVault.zvbak"), BITWARDEN("ZeroVault-Bitwarden.json"), CSV("ZeroVault.csv")
}

@Composable
private fun TransferSettings(
    activity: FragmentActivity, app: ZeroVaultApplication, snapshot: DecryptedVaultSnapshot, action: VaultAction
) {
    var format by remember { mutableStateOf(TransferFormat.BACKUP) }
    var password by remember { mutableStateOf("") }
    var confirmPlaintext by remember { mutableStateOf(false) }
    val export = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/octet-stream")) { uri ->
        if (uri != null) {
            val selected = format
            val secret = password
            password = ""
            action.run {
                app.serialized {
                    val epoch = app.sessionKeyHolder.currentEpoch()
                    check(app.sessionKeyHolder.isUnlocked.value) { "请重新解锁后导出" }
                    val data = VaultExportData(Instant.now().toString(), snapshot.folders, snapshot.items)
                    val contents = when (selected) {
                        TransferFormat.BACKUP -> app.cryptoEngine.exportZvbak(data, secret)
                        TransferFormat.BITWARDEN -> app.cryptoEngine.exportBitwardenJson(data)
                        TransferFormat.CSV -> app.cryptoEngine.exportCsv(data)
                    }
                    check(app.sessionKeyHolder.currentEpoch() == epoch) { "密码库已锁定，导出已取消" }
                    checkNotNull(activity.contentResolver.openOutputStream(uri, "wt")) { "无法写入所选文件" }
                        .bufferedWriter().use { it.write(contents) }
                }
                "导出完成"
            }
        } else password = ""
    }
    val import = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) {
            val selected = format
            val secret = password
            password = ""
            action.run {
                val count = app.serialized {
                    val bytes = checkNotNull(activity.contentResolver.openInputStream(uri)) { "无法读取文件" }.use { input ->
                        val out = ByteArrayOutputStream()
                        val buf = ByteArray(8192)
                        try {
                            while (true) {
                                val n = input.read(buf)
                                if (n < 0) break
                                require(out.size() + n <= 32 * 1024 * 1024) { "文件超过 32 MiB" }
                                out.write(buf, 0, n)
                            }
                            out.toByteArray()
                        } finally {
                            buf.fill(0)
                        }
                    }
                    val source = try { bytes.decodeToString(throwOnInvalidSequence = true) } finally { bytes.fill(0) }
                    val data = when (selected) {
                        TransferFormat.BACKUP -> app.cryptoEngine.importZvbak(source, secret)
                        TransferFormat.BITWARDEN -> app.cryptoEngine.importBitwardenJson(source)
                        TransferFormat.CSV -> app.cryptoEngine.importCsv(source)
                    }
                    val ids = data.folders.associate { it.id to UUID.randomUUID().toString() }
                    app.unlocked { user, key ->
                        app.storage.atomic {
                            data.folders.forEach { app.syncEngine.saveFolderLocally(key, user, it.copy(id = ids.getValue(it.id))) }
                            data.items.forEach {
                                app.syncEngine.saveItemLocally(key, user,
                                    it.copy(id = UUID.randomUUID().toString(), folderId = ids[it.folderId]))
                            }
                        }
                    }
                    data.items.size
                }
                app.changed()
                app.startSessionSync()
                "已加密导入 $count 条记录"
            }
        } else password = ""
    }
    Text("备份与迁移", style = MaterialTheme.typography.titleLarge)
    Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
        listOf(TransferFormat.BACKUP to ".zvbak", TransferFormat.BITWARDEN to "Bitwarden", TransferFormat.CSV to "CSV")
            .forEach { (option, label) ->
                FilterChip(format == option, { format = option; password = "" }, label = { Text(label) })
            }
    }
    if (format == TransferFormat.BACKUP) SecretField(password, { password = it }, "独立备份密码")
    Row {
        val ready = format != TransferFormat.BACKUP || password.isNotEmpty()
        TextButton(enabled = ready, onClick = { import.launch(arrayOf("*/*")) }) { Text("导入文件") }
        TextButton(enabled = ready, onClick = {
            if (format == TransferFormat.BACKUP) export.launch(format.filename) else confirmPlaintext = true
        }) { Text("导出文件") }
    }
    if (confirmPlaintext) AlertDialog(
        onDismissRequest = { confirmPlaintext = false },
        title = { Text(if (format == TransferFormat.CSV) "导出明文 CSV" else "导出明文 Bitwarden JSON") },
        text = {
            Text(if (format == TransferFormat.CSV) "CSV 用于迁移登录凭据与安全笔记，请保存到受保护的位置。"
                else "此文件含明文密码和密钥。请保存到受保护的位置。")
        },
        confirmButton = { TextButton(onClick = {
            confirmPlaintext = false
            export.launch(format.filename)
        }) { Text("确认导出") } },
        dismissButton = { TextButton(onClick = { confirmPlaintext = false }) { Text("取消") } }
    )
}
