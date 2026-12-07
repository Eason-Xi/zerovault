package cc.aiwfg.zerovault.autofill

import android.annotation.SuppressLint
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.IntentSender
import android.os.Build
import android.os.CancellationSignal
import android.os.SystemClock
import android.net.Uri
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import android.service.autofill.AutofillService
import android.service.autofill.Dataset
import android.service.autofill.FillCallback
import android.service.autofill.FillRequest
import android.service.autofill.FillResponse
import android.service.autofill.InlinePresentation
import android.service.autofill.SaveCallback
import android.service.autofill.SaveInfo
import android.service.autofill.SaveRequest
import android.view.autofill.AutofillId
import android.view.autofill.AutofillValue
import android.widget.RemoteViews
import android.widget.inline.InlinePresentationSpec
import androidx.annotation.RequiresApi
import androidx.autofill.inline.v1.InlineSuggestionUi
import cc.aiwfg.zerovault.R
import cc.aiwfg.zerovault.ZeroVaultApplication
import cc.aiwfg.zerovault.model.ItemData
import cc.aiwfg.zerovault.model.VaultItem
import java.util.UUID

/**
 * ZeroVault Android 系统级零知识自动填充服务（支持 Android 8.0+ / API 26+ 及 API 30+ 键盘 Inline 建议）：
 * - 严格经由 [StructureParser] 与 [AutofillSecurityPolicy] 执行防钓鱼与 HTTPS 防降级守门；
 * - 锁屏状态下绝不向系统返回任何明文凭据，仅返回需认证的「解锁 ZeroVault 以填充」提示；
 * - 解锁状态下也仅向 `AutofillManager` 返回与当前 `webDomain` / `androidapp://<package>` 精确匹配的条目；
 * - 支持 `onSaveRequest` 新凭据加密保存与更新引导。
 */
class ZeroVaultAutofillService : AutofillService() {

    override fun onFillRequest(
        request: FillRequest,
        cancellationSignal: CancellationSignal,
        callback: FillCallback
    ) {
        if (cancellationSignal.isCanceled) return
        val app = application as? ZeroVaultApplication ?: run {
            callback.onSuccess(null)
            return
        }

        val job = app.scope.launch {
            try {
                val response = withContext(Dispatchers.IO) { createResponse(app, request) }
                if (!cancellationSignal.isCanceled) callback.onSuccess(response)
            } catch (cancelled: kotlinx.coroutines.CancellationException) {
                throw cancelled
            } catch (_: Exception) {
                if (!cancellationSignal.isCanceled) callback.onSuccess(null)
            }
        }
        cancellationSignal.setOnCancelListener { job.cancel() }
    }

    @Suppress("DEPRECATION")
    private fun createResponse(app: ZeroVaultApplication, request: FillRequest): FillResponse? {
        // 若后台停留已超自动锁定阈值，先强制锁定清零内存密钥
        app.autoLockManager.checkTimeoutAndLockIfNeeded()
        if (app.deviceLocked()) {
            app.sessionKeyHolder.lock()
            return null
        }

        val structure = request.fillContexts.lastOrNull()?.structure ?: return null
        val parsed = StructureParser.parseAssistStructure(structure)
        val decision = AutofillSecurityPolicy.evaluate(parsed)
        if (decision is AutofillTargetDecision.Blocked ||
            (decision is AutofillTargetDecision.WebTarget &&
                !BrowserPackages.isTrustedWebProvider(this, parsed.activityPackageName))
        ) return null

        val targetUrl = when (decision) {
            is AutofillTargetDecision.WebTarget -> decision.targetUrl
            is AutofillTargetDecision.AndroidAppTarget -> decision.targetUrl
            is AutofillTargetDecision.Blocked -> return null
        }
        val displayTarget = when (decision) {
            is AutofillTargetDecision.WebTarget -> decision.domain
            is AutofillTargetDecision.AndroidAppTarget -> decision.packageName
            is AutofillTargetDecision.Blocked -> return null
        }

        val inlineSpecs = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            request.inlineSuggestionsRequest?.inlinePresentationSpecs.orEmpty()
        } else {
            emptyList()
        }

        val fillableIds = listOfNotNull(parsed.usernameField?.id, parsed.passwordField?.id).toTypedArray()
        if (fillableIds.isEmpty()) return null

        // 未登录或已锁屏：仅返回认证解锁提示，绝不泄露任何密码库内容
        val meta = app.storage.loadAccountMeta() ?: return null
        if (!app.localUnlockAllowed(meta)) return null

        val epoch = app.sessionKeyHolder.currentEpoch()
        val matches: List<VaultItem>? = app.sessionKeyHolder.withVaultKey { userId, vaultKeyB64 ->
            if (userId != meta.userId) return@withVaultKey emptyList()
            val snapshot = app.syncEngine.decryptLocalVault(vaultKeyB64, userId)
            AutofillSecurityPolicy.findSafeMatches(app.cryptoEngine, snapshot.items, decision)
        }

        if (matches == null || epoch != app.sessionKeyHolder.currentEpoch()) {
            val authSender = createAuthIntentSender(
                context = this,
                mode = AutofillAuthActivity.MODE_FILL,
                targetUrl = targetUrl,
                displayTarget = displayTarget,
                usernameId = parsed.usernameField?.id,
                passwordId = parsed.passwordField?.id,
                sourcePackage = parsed.activityPackageName.orEmpty(),
                accountDevice = meta.deviceId
            )
            val presentation = buildDropdownPresentation(
                title = getString(R.string.autofill_unlock_title),
                subtitle = "$displayTarget · ${getString(R.string.autofill_unlock_subtitle)}"
            )
            val placeholder = Dataset.Builder(presentation).setAuthentication(authSender)
            val inline = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                inlineSpecs.firstOrNull()?.let {
                    buildInlinePresentation(it, "解锁 ZeroVault", displayTarget, createAttributionPendingIntent(this))
                }
            } else null
            for (id in fillableIds) {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R && inline != null) {
                    placeholder.setValue(id, null, presentation, inline)
                } else placeholder.setValue(id, null)
            }
            val response = FillResponse.Builder().addDataset(placeholder.build())
            attachSaveInfoIfSupported(response, parsed)
            return response.build()
        }

        val responseBuilder = FillResponse.Builder()
        var addedCount = 0
        matches.take(12).forEachIndexed { index, item ->
            val login = item.data as? ItemData.Login ?: return@forEachIndexed
            val spec = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R && index < inlineSpecs.size) {
                inlineSpecs[index]
            } else {
                null
            }
            val dataset = buildCredentialDataset(
                context = this,
                item = item,
                login = login,
                usernameId = parsed.usernameField?.id,
                passwordId = parsed.passwordField?.id,
                inlineSpec = spec
            )
            if (dataset != null) {
                responseBuilder.addDataset(dataset)
                addedCount += 1
            }
        }

        attachSaveInfoIfSupported(responseBuilder, parsed)
        if (epoch != app.sessionKeyHolder.currentEpoch() || app.deviceLocked()) return null
        return if (addedCount == 0 && parsed.passwordField == null) null else responseBuilder.build()
    }

    override fun onSaveRequest(request: SaveRequest, callback: SaveCallback) {
        val app = application as? ZeroVaultApplication ?: run {
            callback.onFailure("ZeroVault 服务未初始化")
            return
        }
        val structure = request.fillContexts.lastOrNull()?.structure ?: run {
            callback.onFailure("缺少待保存的表单上下文")
            return
        }
        val parsed = runCatching { StructureParser.parseAssistStructure(structure, readValues = true) }.getOrNull()
        val decision = parsed?.let(AutofillSecurityPolicy::evaluate)
        val meta = app.storage.loadAccountMeta()
        val password = parsed?.passwordField?.currentValue
        if (meta == null || !app.localUnlockAllowed(meta) || password.isNullOrEmpty() || password.length > 16_384) {
            callback.onFailure("当前表单无法安全保存")
            return
        }
        val (target, label) = when (decision) {
            is AutofillTargetDecision.WebTarget -> {
                if (!BrowserPackages.isTrustedWebProvider(this, parsed.activityPackageName)) {
                    callback.onFailure("无法验证浏览器来源")
                    return
                }
                decision.targetUrl to decision.domain
            }
            is AutofillTargetDecision.AndroidAppTarget -> decision.targetUrl to decision.packageName
            else -> {
                callback.onFailure("当前表单无法安全保存")
                return
            }
        }
        val pending = PendingAutofillSave(target, label, parsed.usernameField?.currentValue.orEmpty().take(4096),
            password, meta.deviceId)
        val id = app.autofillSaves.put(pending)
        val saveIntent = Intent(this, AutofillAuthActivity::class.java).apply {
            data = Uri.fromParts("zerovault-save", id, null)
            putExtra(AutofillAuthActivity.EXTRA_MODE, AutofillAuthActivity.MODE_SAVE)
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            val sender = PendingIntent.getActivity(this, 0, saveIntent,
                PendingIntent.FLAG_ONE_SHOT or PendingIntent.FLAG_IMMUTABLE)
            callback.onSuccess(sender.intentSender)
        } else {
            startActivity(saveIntent)
            callback.onSuccess()
        }
    }

    private fun attachSaveInfoIfSupported(
        builder: FillResponse.Builder,
        parsed: ParsedFormResult<AutofillId>
    ) {
        val pwId = parsed.passwordField?.id ?: return
        val requiredIds = arrayOf(pwId)
        val saveBuilder = SaveInfo.Builder(
            SaveInfo.SAVE_DATA_TYPE_USERNAME or SaveInfo.SAVE_DATA_TYPE_PASSWORD,
            requiredIds
        )
        parsed.usernameField?.id?.let { saveBuilder.setOptionalIds(arrayOf(it)) }
        builder.setSaveInfo(saveBuilder.build())
    }

    private fun buildDropdownPresentation(title: String, subtitle: String): RemoteViews =
        RemoteViews(packageName, R.layout.item_autofill_suggestion).apply {
            setTextViewText(R.id.autofill_title, title)
            setTextViewText(R.id.autofill_subtitle, subtitle)
        }

    companion object {
        @SuppressLint("RestrictedApi")
        @RequiresApi(Build.VERSION_CODES.R)
        fun buildInlinePresentation(
            spec: InlinePresentationSpec,
            title: String,
            subtitle: String?,
            attribution: PendingIntent
        ): InlinePresentation? {
            return try {
                val sliceBuilder = InlineSuggestionUi.newContentBuilder(attribution)
                    .setTitle(title)
                if (!subtitle.isNullOrBlank()) {
                    sliceBuilder.setSubtitle(subtitle)
                }
                InlinePresentation(sliceBuilder.build().slice, spec, false)
            } catch (_: Exception) {
                null
            }
        }

        fun createAttributionPendingIntent(context: Context): PendingIntent {
            val intent = Intent(context, cc.aiwfg.zerovault.MainActivity::class.java)
            val flags = PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
            return PendingIntent.getActivity(context, 1001, intent, flags)
        }

        fun createAuthIntentSender(
            context: Context,
            mode: String,
            targetUrl: String,
            displayTarget: String,
            usernameId: AutofillId?,
            passwordId: AutofillId?,
            sourcePackage: String,
            accountDevice: String
        ): IntentSender {
            val intent = Intent(context, AutofillAuthActivity::class.java).apply {
                data = Uri.fromParts("zerovault-fill", UUID.randomUUID().toString(), null)
                putExtra(AutofillAuthActivity.EXTRA_MODE, mode)
                putExtra(AutofillAuthActivity.EXTRA_SOURCE_PACKAGE, sourcePackage)
                putExtra(AutofillAuthActivity.EXTRA_DEVICE, accountDevice)
                putExtra(AutofillAuthActivity.EXTRA_EXPIRY, SystemClock.elapsedRealtime() + 120_000L)
                putExtra(AutofillAuthActivity.EXTRA_TARGET_URL, targetUrl)
                putExtra(AutofillAuthActivity.EXTRA_DISPLAY_TARGET, displayTarget)
                usernameId?.let { putExtra(AutofillAuthActivity.EXTRA_USERNAME_ID, it) }
                passwordId?.let { putExtra(AutofillAuthActivity.EXTRA_PASSWORD_ID, it) }
            }
            val flags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                PendingIntent.FLAG_ONE_SHOT or PendingIntent.FLAG_MUTABLE
            } else {
                PendingIntent.FLAG_ONE_SHOT
            }
            return PendingIntent.getActivity(context, 0, intent, flags).intentSender
        }

        @Suppress("DEPRECATION")
        fun buildCredentialDataset(
            context: Context,
            item: VaultItem,
            login: ItemData.Login,
            usernameId: AutofillId?,
            passwordId: AutofillId?,
            inlineSpec: InlinePresentationSpec? = null
        ): Dataset? {
            val presentation = RemoteViews(context.packageName, R.layout.item_autofill_suggestion).apply {
                setTextViewText(R.id.autofill_title, item.name)
                setTextViewText(R.id.autofill_subtitle, login.username ?: "点击自动填充")
            }
            val inlinePres = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R && inlineSpec != null) {
                buildInlinePresentation(
                    spec = inlineSpec,
                    title = item.name,
                    subtitle = login.username,
                    attribution = createAttributionPendingIntent(context)
                )
            } else {
                null
            }

            val builder = Dataset.Builder(presentation)
            var hasField = false
            if (usernameId != null && !login.username.isNullOrEmpty()) {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R && inlinePres != null) {
                    builder.setValue(usernameId, AutofillValue.forText(login.username), presentation, inlinePres)
                } else {
                    builder.setValue(usernameId, AutofillValue.forText(login.username))
                }
                hasField = true
            }
            if (passwordId != null && !login.password.isNullOrEmpty()) {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R && inlinePres != null) {
                    builder.setValue(passwordId, AutofillValue.forText(login.password), presentation, inlinePres)
                } else {
                    builder.setValue(passwordId, AutofillValue.forText(login.password))
                }
                hasField = true
            }
            return if (hasField) builder.build() else null
        }
    }
}
