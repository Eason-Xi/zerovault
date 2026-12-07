package cc.aiwfg.zerovault.ui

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
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.serialization.json.*
import java.time.Instant
import java.util.UUID

internal fun interface VaultAction {
    fun run(block: suspend () -> String?)
}

@Composable
internal fun VaultHome(activity: FragmentActivity, app: ZeroVaultApplication, meta: AccountMeta, revision: Long) {
    val scope = rememberCoroutineScope()
    var page by remember { mutableStateOf("密码库") }
    var edited by remember { mutableStateOf<VaultItem?>(null) }
    var editedRevision by remember { mutableStateOf<Long?>(null) }
    var snapshot by remember { mutableStateOf(DecryptedVaultSnapshot(emptyList(), emptyList(), 0)) }
    var error by remember { mutableStateOf<String?>(null) }
    var busy by remember { mutableStateOf(false) }
    val action = VaultAction { operation ->
        if (!busy) {
            busy = true
            error = null
            scope.launch {
                try {
                    error = operation()
                } catch (cancelled: CancellationException) {
                    throw cancelled
                } catch (failure: Exception) {
                    error = uiError(failure)
                } finally {
                    busy = false
                }
            }
        }
    }

    LaunchedEffect(revision) {
        try {
            snapshot = app.serialized { app.unlocked { user, key -> app.syncEngine.decryptLocalVault(key, user) } }
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (failure: Exception) {
            error = uiError(failure)
        }
    }

    Page {
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
            Text(page, style = MaterialTheme.typography.headlineMedium)
            TextButton(onClick = app.sessionKeyHolder::lock) { Text("锁定") }
        }
        if (page == "密码库") {
            Text(meta.email, color = MaterialTheme.colorScheme.onSurfaceVariant)
            Row {
                TextButton(onClick = { page = "生成器" }) { Text("生成器") }
                TextButton(onClick = { page = "安全审计" }) { Text("审计") }
                TextButton(onClick = { page = "设置" }) { Text("设置") }
                TextButton(onClick = { page = "同步冲突" }) { Text("冲突") }
            }
        } else {
            TextButton(onClick = { page = "密码库"; edited = null; error = null }) { Text("返回密码库") }
        }
        error?.let { Text(it, color = MaterialTheme.colorScheme.primary) }
        if (busy) LinearProgressIndicator(Modifier.fillMaxWidth())
        when (page) {
            "密码库" -> VaultList(snapshot, edit = {
                edited = it
                editedRevision = it?.let { item -> snapshot.revisions[item.id] }
                page = "条目"
            }, onFolder = {
                page = "文件夹"
            }, sync = {
                action.run {
                    val result = app.sync()
                    "已拉取 ${result.pulledCount} 条，提交 ${result.pushedCount} 条，冲突 ${result.conflictCount} 条"
                }
            })
            "条目" -> ItemEditor(app, edited, snapshot.folders.filter { it.deletedAt == null }) { item ->
                action.run {
                    app.serialized {
                        app.unlocked { user, key -> app.syncEngine.saveItemLocally(key, user, item, editedRevision) }
                    }
                    app.changed()
                    app.startSessionSync()
                    edited = null
                    page = "密码库"
                    "条目已加密保存"
                }
            }
            "文件夹" -> FolderEditor(app, snapshot.folders, action)
            "生成器" -> GeneratorPage(app, action)
            "安全审计" -> AuditPage(app, snapshot, action)
            "同步冲突" -> ConflictPage(app, revision, action)
            "设置" -> SettingsPage(activity, app, meta, snapshot, action)
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun VaultList(snapshot: DecryptedVaultSnapshot, edit: (VaultItem?) -> Unit, onFolder: () -> Unit, sync: () -> Unit) {
    var search by remember { mutableStateOf("") }
    var filter by remember { mutableStateOf("全部") }
    var folder by remember { mutableStateOf<String?>(null) }
    var count by remember(search, filter, folder) { mutableIntStateOf(100) }
    Input(search, { search = it }, "搜索名称、标签或账号")
    Row {
        Button(onClick = { edit(null) }) { Text("新增条目") }
        TextButton(onClick = onFolder) { Text("文件夹") }
        TextButton(onClick = sync) { Text("同步") }
    }
    FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
        (listOf("全部", "收藏", "回收站") + ItemKind.entries.map { it.label }).forEach { value ->
            FilterChip(filter == value, { filter = value }, label = { Text(value) })
        }
        snapshot.folders.filter { it.deletedAt == null }.forEach { option ->
            FilterChip(folder == option.id, { folder = if (folder == option.id) null else option.id },
                label = { Text(option.name) })
        }
    }
    if (snapshot.integrityErrors > 0) Text("${snapshot.integrityErrors} 条记录未通过完整性检查")
    val visible = snapshot.items.filter { item ->
        (folder == null || folder == item.folderId) &&
            (if (filter == "回收站") item.deletedAt != null else item.deletedAt == null) &&
            (filter in listOf("全部", "回收站") || (filter == "收藏" && item.favorite) || filter == item.kindLabel) &&
            (search.isBlank() || listOf(item.name, item.subtitle).plus(item.tags).any { it.contains(search, ignoreCase = true) })
    }
    if (visible.isEmpty()) Text("暂无符合条件的条目")
    visible.take(count).forEach { item ->
        key(item.id) {
            OutlinedCard(onClick = { edit(item) }, modifier = Modifier.fillMaxWidth()) {
                Column(Modifier.padding(14.dp)) {
                    Text(item.name, style = MaterialTheme.typography.titleMedium)
                    Text("${item.kindLabel} · ${item.subtitle}", color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
        }
    }
    if (visible.size > count) TextButton(onClick = { count += 100 }) { Text("显示更多") }
}

private data class ItemField(val key: String, val label: String, val secret: Boolean = false, val long: Boolean = false)

private enum class ItemKind(val id: String, val label: String, val fields: List<ItemField>) {
    LOGIN("login", "登录凭据", listOf(ItemField("username", "用户名"), ItemField("password", "密码", true),
        ItemField("uris", "网站或 androidapp:// 包名（一行一个）", long = true), ItemField("totp", "TOTP 密钥或 URI", true))),
    NOTE("secure_note", "安全笔记", listOf(ItemField("content", "内容", true, true))),
    CARD("card", "银行卡", listOf(ItemField("cardholder_name", "持卡人"), ItemField("number", "卡号", true),
        ItemField("brand", "卡组织"), ItemField("exp_month", "到期月份"), ItemField("exp_year", "到期年份"),
        ItemField("code", "安全码", true))),
    IDENTITY("identity", "身份信息", listOf(ItemField("title", "称谓"), ItemField("first_name", "名"),
        ItemField("middle_name", "中间名"), ItemField("last_name", "姓"), ItemField("username", "用户名"),
        ItemField("company", "公司"), ItemField("email", "邮箱"), ItemField("phone", "电话"),
        ItemField("address1", "地址"), ItemField("address2", "详细地址"), ItemField("city", "城市"),
        ItemField("state", "省／州"), ItemField("postal_code", "邮编"), ItemField("country", "国家／地区"),
        ItemField("ssn", "社会保障号码", true), ItemField("passport_number", "护照号", true),
        ItemField("license_number", "证照号码", true))),
    SSH("ssh_key", "SSH 密钥", listOf(ItemField("private_key", "私钥", true, true),
        ItemField("public_key", "公钥", long = true), ItemField("fingerprint", "指纹"), ItemField("passphrase", "口令", true))),
    API("api_key", "API 密钥", listOf(ItemField("service", "服务"), ItemField("env", "环境变量（每行键=值）", true, true)))
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun ItemEditor(app: ZeroVaultApplication, original: VaultItem?, folders: List<Folder>, save: (VaultItem) -> Unit) {
    val json = NativeCryptoBridge.DefaultJson
    val originalData = remember(original?.id) {
        original?.data?.let { json.encodeToJsonElement<ItemData>(it).jsonObject }.orEmpty()
    }
    var kind by remember(original?.id) {
        mutableStateOf(ItemKind.entries.firstOrNull { it.id == (originalData["type"] as? JsonPrimitive)?.content } ?: ItemKind.LOGIN)
    }
    var name by remember(original?.id) { mutableStateOf(original?.name.orEmpty()) }
    var notes by remember(original?.id) { mutableStateOf(original?.notes.orEmpty()) }
    var tags by remember(original?.id) { mutableStateOf(original?.tags.orEmpty().joinToString(", ")) }
    var favorite by remember(original?.id) { mutableStateOf(original?.favorite ?: false) }
    var folder by remember(original?.id) { mutableStateOf(original?.folderId) }
    val inputs = remember(original?.id, kind) {
        mutableStateMapOf<String, String>().apply {
            kind.fields.forEach { field ->
                this[field.key] = when (field.key) {
                    "uris" -> (original?.data as? ItemData.Login)?.uris.orEmpty().joinToString("\n") { it.uri }
                    "env" -> (original?.data as? ItemData.ApiKey)?.env.orEmpty().joinToString("\n") { "${it.key}=${it.value}" }
                    else -> (originalData[field.key] as? JsonPrimitive)?.contentOrNull.orEmpty()
                }
            }
        }
    }
    var reveal by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }
    var confirmDelete by remember { mutableStateOf(false) }
    if (original == null) {
        FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            ItemKind.entries.forEach { option ->
                FilterChip(kind == option, { kind = option }, label = { Text(option.label) })
            }
        }
    } else Text(original.kindLabel)
    Input(name, { name = it }, "条目名称")
    FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
        FilterChip(folder == null, { folder = null }, label = { Text("无文件夹") })
        folders.forEach { option ->
            FilterChip(folder == option.id, { folder = option.id }, label = { Text(option.name) })
        }
    }
    Row {
        Checkbox(favorite, { favorite = it })
        Text("收藏", Modifier.padding(top = 12.dp))
        TextButton(onClick = { reveal = !reveal }) { Text(if (reveal) "隐藏敏感字段" else "显示敏感字段") }
    }
    kind.fields.forEach { field ->
        val value = inputs[field.key].orEmpty()
        if (field.secret && !reveal) {
            OutlinedTextField(value, { inputs[field.key] = it }, label = { Text(field.label) },
                modifier = Modifier.fillMaxWidth(), visualTransformation = androidx.compose.ui.text.input.PasswordVisualTransformation(),
                singleLine = !field.long)
        } else Input(value, { inputs[field.key] = it }, field.label, !field.long)
        if (field.secret && field.key != "totp" && value.isNotEmpty()) {
            TextButton(onClick = { app.clipboard.copySensitive(field.label, value) }) { Text("复制${field.label}") }
        }
    }
    inputs["totp"]?.takeIf { it.isNotBlank() }?.let { TotpDisplay(app, it) }
    if (reveal) Input(notes, { notes = it }, "备注", false)
    Input(tags, { tags = it }, "标签（逗号分隔）")
    error?.let { Text(it, color = MaterialTheme.colorScheme.error) }
    Button(enabled = name.isNotBlank(), onClick = {
        try {
            val payload = buildJsonObject {
                originalData.forEach { (key, value) -> if (key != "type" && kind.fields.none { it.key == key }) put(key, value) }
                put("type", kind.id)
                for (field in kind.fields) {
                    val value = inputs[field.key].orEmpty()
                    when (field.key) {
                        "uris" -> {
                            val former = (original?.data as? ItemData.Login)?.uris.orEmpty()
                            put(field.key, json.encodeToJsonElement(value.lineSequence().map(String::trim)
                                .filter(String::isNotEmpty).map { uri -> former.firstOrNull { it.uri == uri } ?: LoginUri(uri) }.toList()))
                        }
                        "env" -> put(field.key, json.encodeToJsonElement(value.lineSequence().filter(String::isNotBlank).map {
                            val equal = it.indexOf('=')
                            require(equal > 0) { "环境变量应使用 键=值 的格式" }
                            EnvEntry(it.substring(0, equal).trim(), it.substring(equal + 1))
                        }.toList()))
                        "private_key", "public_key", "content" -> put(field.key, value)
                        else -> if (value.isNotEmpty()) put(field.key, value)
                    }
                }
            }
            val now = Instant.now().toString()
            val data = json.decodeFromJsonElement<ItemData>(payload)
            val base = original ?: VaultItem(UUID.randomUUID().toString(), name.trim(), data = data, createdAt = now, updatedAt = now)
            save(base.copy(name = name.trim(), notes = notes.ifBlank { null }, data = data, favorite = favorite, folderId = folder,
                tags = tags.split(',').map(String::trim).filter(String::isNotEmpty).distinct(), updatedAt = now))
        } catch (failure: Exception) {
            error = uiError(failure)
        }
    }) { Text("保存条目") }
    if (original != null) TextButton(onClick = {
        if (original.deletedAt == null) confirmDelete = true
        else save(original.copy(deletedAt = null, updatedAt = Instant.now().toString()))
    }) { Text(if (original.deletedAt == null) "移入回收站" else "恢复条目") }
    if (confirmDelete && original != null) AlertDialog(
        onDismissRequest = { confirmDelete = false }, title = { Text("移入回收站") },
        text = { Text("可在回收站恢复这条记录。") },
        confirmButton = { TextButton(onClick = {
            val now = Instant.now().toString()
            confirmDelete = false
            save(original.copy(deletedAt = now, updatedAt = now))
        }) { Text("移入") } },
        dismissButton = { TextButton(onClick = { confirmDelete = false }) { Text("取消") } }
    )
}

@Composable
private fun TotpDisplay(app: ZeroVaultApplication, input: String) {
    var code by remember(input) { mutableStateOf<TotpCode?>(null) }
    LaunchedEffect(input) {
        while (true) {
            code = runCatching { app.cryptoEngine.totpGenerate(input) }.getOrNull()
            if (code == null) break
            delay(250)
        }
    }
    code?.let { current ->
        Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            CircularProgressIndicator(progress = { current.remainingSeconds.toFloat() / current.period },
                modifier = Modifier.size(32.dp))
            Text("${current.code} · ${current.remainingSeconds} 秒")
            TextButton(onClick = { app.clipboard.copySensitive("动态验证码", current.code) }) { Text("复制验证码") }
        }
    }
}

@Composable
private fun FolderEditor(app: ZeroVaultApplication, folders: List<Folder>, action: VaultAction) {
    var name by remember { mutableStateOf("") }
    var editing by remember { mutableStateOf<Folder?>(null) }
    Input(name, { name = it }, if (editing == null) "新文件夹名称" else "修改文件夹名称")
    Button(enabled = name.isNotBlank(), onClick = {
        action.run {
            val now = Instant.now().toString()
            val folder = editing?.copy(name = name.trim(), updatedAt = now)
                ?: Folder(UUID.randomUUID().toString(), name.trim(), now, now)
            app.serialized { app.unlocked { user, key -> app.syncEngine.saveFolderLocally(key, user, folder) } }
            app.changed()
            app.startSessionSync()
            editing = null
            name = ""
            "文件夹已加密保存"
        }
    }) { Text("保存文件夹") }
    folders.filter { it.deletedAt == null }.forEach {
        TextButton(onClick = { editing = it; name = it.name }) { Text(it.name) }
    }
}
