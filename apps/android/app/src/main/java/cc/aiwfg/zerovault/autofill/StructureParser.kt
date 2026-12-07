package cc.aiwfg.zerovault.autofill

import android.app.assist.AssistStructure
import android.os.Build
import android.text.InputType
import android.view.View
import android.view.autofill.AutofillId
import java.util.Locale

/**
 * 与 Android Framework 解耦的轻量视图节点快照，使 [StructureParser] 可在纯 JVM JUnit 中做 100% 确定性测试。
 */
data class ParsedViewNode<ID>(
    val id: ID? = null,
    val idEntry: String? = null,
    val idPackage: String? = null,
    val hint: String? = null,
    val autofillHints: List<String> = emptyList(),
    val inputType: Int = 0,
    val htmlTag: String? = null,
    val htmlAttributes: Map<String, String> = emptyMap(),
    val webDomain: String? = null,
    val webScheme: String? = null,
    val textValue: String? = null,
    val isFocused: Boolean = false,
    val isVisible: Boolean = true,
    val children: List<ParsedViewNode<ID>> = emptyList()
)

enum class FieldRole {
    USERNAME,
    PASSWORD,
    OTP
}

data class DetectedField<ID>(
    val id: ID,
    val role: FieldRole,
    val currentValue: String?,
    val isFocused: Boolean
)

data class ParsedFormResult<ID>(
    val activityPackageName: String?,
    val webDomain: String?,
    val webScheme: String?,
    val distinctWebDomains: Set<String>,
    val usernameField: DetectedField<ID>?,
    val passwordField: DetectedField<ID>?,
    val otpField: DetectedField<ID>?,
    val ambiguousOrigin: Boolean = false
) {
    val hasFillableCredentials: Boolean
        get() = usernameField != null || passwordField != null

    val hasSaveableCredentials: Boolean
        get() = passwordField != null && !passwordField.currentValue.isNullOrEmpty()
}

/**
 * `AssistStructure` 安全解析引擎：
 * - 精准识别用户名/邮箱、密码及 OTP 输入框（支持 `autofillHints`、HTML `autocomplete`/`type`、`inputType` 与中英文启发式）
 * - 提取浏览器或 WebView 暴露的 `webDomain` + `webScheme`，并检测多域名混杂防钓鱼
 */
object StructureParser {

    private val USERNAME_KEYWORDS = listOf(
        "username", "user_name", "user-name", "userid", "login", "account", "email", "e-mail",
        "phone", "mobile", "账号", "帐号", "用户名", "邮箱", "手机号"
    )
    private val PASSWORD_KEYWORDS = listOf(
        "password", "passwd", "pass_word", "passcode", "pwd", "密码", "口令"
    )
    private val OTP_KEYWORDS = listOf(
        "otp", "totp", "2fa", "mfa", "one-time-code", "verification", "captcha", "验证码", "动态码"
    )
    private val IGNORED_KEYWORDS = listOf("search", "query", "filter", "搜索", "查找")

    fun <ID> parseTree(
        activityPackageName: String?,
        roots: List<ParsedViewNode<ID>>
    ): ParsedFormResult<ID> {
        val domains = linkedSetOf<String>()
        var chosenDomain: String? = null
        var chosenScheme: String? = null
        val usernameCandidates = mutableListOf<DetectedField<ID>>()
        val passwordCandidates = mutableListOf<DetectedField<ID>>()
        val otpCandidates = mutableListOf<DetectedField<ID>>()
        val credentialOrigins = linkedSetOf<Pair<String?, String?>>()

        fun traverse(node: ParsedViewNode<ID>, inheritedDomain: String?, inheritedScheme: String?) {
            val nodeDomain = node.webDomain?.trim()?.takeIf { it.isNotEmpty() }?.lowercase(Locale.ROOT)
            val nodeScheme = node.webScheme?.trim()?.takeIf { it.isNotEmpty() }?.lowercase(Locale.ROOT)
            val effectiveDomain = nodeDomain ?: inheritedDomain
            val effectiveScheme = nodeScheme ?: inheritedScheme.takeIf { nodeDomain == null || nodeDomain == inheritedDomain }

            if (nodeDomain != null) {
                domains += nodeDomain
                if (chosenDomain == null || (chosenScheme == null && nodeScheme != null)) {
                    chosenDomain = nodeDomain
                    chosenScheme = nodeScheme
                }
            }

            if (node.isVisible && node.id != null) {
                val role = classifyField(node)
                if (role != null) {
                    if (role != FieldRole.OTP) credentialOrigins += effectiveDomain to effectiveScheme
                    val field = DetectedField<ID>(
                        id = node.id,
                        role = role,
                        currentValue = node.textValue,
                        isFocused = node.isFocused
                    )
                    when (role) {
                        FieldRole.USERNAME -> usernameCandidates += field
                        FieldRole.PASSWORD -> passwordCandidates += field
                        FieldRole.OTP -> otpCandidates += field
                    }
                    // 若该表单控件自己落在某个明确网页域内，优先采用该控件所在域与协议
                    if (role != FieldRole.OTP && effectiveDomain != null) {
                        chosenDomain = effectiveDomain
                        chosenScheme = effectiveScheme
                    }
                }
            }

            for (child in node.children) {
                traverse(child, effectiveDomain, effectiveScheme)
            }
        }

        for (root in roots) {
            traverse(root, null, null)
        }

        return ParsedFormResult(
            activityPackageName = activityPackageName?.trim()?.takeIf { it.isNotEmpty() },
            webDomain = chosenDomain,
            webScheme = chosenScheme,
            distinctWebDomains = domains,
            usernameField = usernameCandidates.firstOrNull { it.isFocused } ?: usernameCandidates.firstOrNull(),
            passwordField = passwordCandidates.firstOrNull { it.isFocused } ?: passwordCandidates.firstOrNull(),
            otpField = otpCandidates.firstOrNull { it.isFocused } ?: otpCandidates.firstOrNull(),
            ambiguousOrigin = credentialOrigins.size > 1 ||
                (domains.isNotEmpty() && credentialOrigins.any { it.first == null })
        )
    }

    /** 将 Android 系统 [AssistStructure] 转换为 [ParsedViewNode] 并执行解析 */
    fun parseAssistStructure(structure: AssistStructure, readValues: Boolean = false): ParsedFormResult<AutofillId> {
        val pkg = structure.activityComponent?.packageName
        val roots = mutableListOf<ParsedViewNode<AutofillId>>()
        var remaining = 50_000
        val consumeNode = { require(remaining-- > 0) { "自动填充视图节点过多" } }
        for (i in 0 until structure.windowNodeCount) {
            val rootView = structure.getWindowNodeAt(i).rootViewNode
            if (rootView != null) {
                roots += convertNode(rootView, readValues, 0, consumeNode)
            }
        }
        return parseTree(pkg, roots)
    }

    private fun convertNode(
        node: AssistStructure.ViewNode, readValues: Boolean, depth: Int, consumeNode: () -> Unit
    ): ParsedViewNode<AutofillId> {
        consumeNode()
        require(depth < 100 && node.childCount <= 10_000) { "自动填充视图结构过大" }
        val attrs = linkedMapOf<String, String>()
        node.htmlInfo?.attributes?.forEach { pair ->
            val key = pair.first?.lowercase(Locale.ROOT)
            val value = pair.second
            if (key != null && value != null) {
                attrs[key] = value
            }
        }
        val scheme = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            node.webScheme
        } else {
            null
        }
        val children = List(node.childCount) { idx -> convertNode(node.getChildAt(idx), readValues, depth + 1, consumeNode) }
        val textVal = if (readValues) node.autofillValue?.takeIf { it.isText }?.textValue?.toString() else null

        return ParsedViewNode(
            id = node.autofillId,
            idEntry = node.idEntry,
            idPackage = node.idPackage,
            hint = node.hint,
            autofillHints = node.autofillHints?.toList().orEmpty(),
            inputType = node.inputType,
            htmlTag = node.htmlInfo?.tag,
            htmlAttributes = attrs,
            webDomain = node.webDomain,
            webScheme = scheme,
            textValue = textVal,
            isFocused = node.isFocused,
            isVisible = node.visibility == View.VISIBLE,
            children = children
        )
    }

    private fun classifyField(node: ParsedViewNode<*>): FieldRole? {
        val hintsLower = node.autofillHints.map { it.lowercase(Locale.ROOT) }
        val htmlAuto = node.htmlAttributes["autocomplete"]?.lowercase(Locale.ROOT).orEmpty()
        val htmlType = node.htmlAttributes["type"]?.lowercase(Locale.ROOT).orEmpty()
        val metaText = listOfNotNull(
            node.idEntry,
            node.hint,
            node.htmlAttributes["name"],
            node.htmlAttributes["id"],
            node.htmlAttributes["placeholder"]
        ).joinToString(" ").lowercase(Locale.ROOT)

        // 1. 显式排除搜索框与非输入 HTML 标签
        if (node.htmlTag != null && !node.htmlTag.equals("input", ignoreCase = true)) {
            return null
        }
        if (htmlType in setOf("hidden", "submit", "button", "checkbox", "radio", "search")) {
            return null
        }
        if (IGNORED_KEYWORDS.any { metaText.contains(it) } && !isPasswordInputType(node.inputType)) {
            return null
        }

        // 2. 优先识别 OTP/验证码，绝不把主密码误填入验证码框
        if (hintsLower.any { it.contains("otp") || it.contains("sms") || it == "2faappotpcode" } ||
            htmlAuto == "one-time-code" ||
            OTP_KEYWORDS.any { metaText.contains(it) }
        ) {
            return FieldRole.OTP
        }

        // 3. 密码字段识别
        if (hintsLower.any { it == "password" || it == "newpassword" || it.contains("password") } ||
            htmlType == "password" ||
            htmlAuto == "current-password" ||
            htmlAuto == "new-password" ||
            isPasswordInputType(node.inputType) ||
            PASSWORD_KEYWORDS.any { metaText.contains(it) }
        ) {
            return FieldRole.PASSWORD
        }

        // 4. 用户名 / 邮箱字段识别
        val isEditableText = isTextInputType(node.inputType) ||
            node.htmlTag.equals("input", ignoreCase = true) ||
            hintsLower.isNotEmpty()
        if (!isEditableText) return null

        if (hintsLower.any {
                it == "username" || it == "emailaddress" || it == "phone" || it == "phonenumber"
            } ||
            htmlType == "email" ||
            htmlAuto == "username" ||
            htmlAuto == "email" ||
            isEmailInputType(node.inputType) ||
            USERNAME_KEYWORDS.any { metaText.contains(it) }
        ) {
            return FieldRole.USERNAME
        }

        return null
    }

    private fun isPasswordInputType(inputType: Int): Boolean {
        val cls = inputType and InputType.TYPE_MASK_CLASS
        val variation = inputType and InputType.TYPE_MASK_VARIATION
        return (cls == InputType.TYPE_CLASS_TEXT &&
            (variation == InputType.TYPE_TEXT_VARIATION_PASSWORD ||
                variation == InputType.TYPE_TEXT_VARIATION_WEB_PASSWORD ||
                variation == InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD)) ||
            (cls == InputType.TYPE_CLASS_NUMBER && variation == InputType.TYPE_NUMBER_VARIATION_PASSWORD)
    }

    private fun isEmailInputType(inputType: Int): Boolean {
        val cls = inputType and InputType.TYPE_MASK_CLASS
        val variation = inputType and InputType.TYPE_MASK_VARIATION
        return cls == InputType.TYPE_CLASS_TEXT &&
            (variation == InputType.TYPE_TEXT_VARIATION_EMAIL_ADDRESS ||
                variation == InputType.TYPE_TEXT_VARIATION_WEB_EMAIL_ADDRESS)
    }

    private fun isTextInputType(inputType: Int): Boolean {
        val cls = inputType and InputType.TYPE_MASK_CLASS
        return cls == InputType.TYPE_CLASS_TEXT || cls == InputType.TYPE_CLASS_PHONE
    }
}
