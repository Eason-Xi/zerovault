package cc.aiwfg.zerovault.autofill

import cc.aiwfg.zerovault.crypto.CryptoEngine
import cc.aiwfg.zerovault.model.VaultItem
import java.util.Locale

enum class AutofillBlockReason {
    NO_FILLABLE_FIELDS,
    BLOCKED_SYSTEM_OR_SELF_PACKAGE,
    BROWSER_WITHOUT_WEB_DOMAIN,
    MISSING_OR_UNSAFE_WEB_SCHEME,
    AMBIGUOUS_MULTI_DOMAIN,
    UNVERIFIED_WEB_PROVIDER,
    INVALID_PACKAGE_NAME
}

sealed interface AutofillTargetDecision {
    data class WebTarget(
        val scheme: String,
        val domain: String,
        val targetUrl: String
    ) : AutofillTargetDecision

    data class AndroidAppTarget(
        val packageName: String,
        val targetUrl: String
    ) : AutofillTargetDecision

    data class Blocked(
        val reason: AutofillBlockReason,
        val detail: String
    ) : AutofillTargetDecision
}

/**
 * 自动填充防钓鱼安全守门策略：
 * 1. **网页上下文严格校验 `webScheme`**：仅接受明确 `"https"` 或 `"http"`；空/未知/危险 scheme 一律拒绝；
 *    配合 Rust 层 `find_matching_items`，**HTTPS 凭据绝不会降级自动填充到 HTTP 页面**；
 * 2. **浏览器防包名误匹配**：Chrome/Edge/Brave/Firefox 等浏览器未提供有效 `webDomain` 时直接拒绝，绝不退化匹配浏览器包名；
 * 3. **多域混杂防御**：单个视图树若检测到多个互相冲突的 `webDomain`（防伪造 WebView 叠加钓鱼），拒绝自动填充；
 * 4. **原生 App 精确包名校验**：仅匹配合法 `androidapp://<packageName>`，并屏蔽系统应用与 ZeroVault 自身。
 */
object AutofillSecurityPolicy {

    private val PACKAGE_NAME_REGEX = Regex("^[a-zA-Z][a-zA-Z0-9_]*(\\.[a-zA-Z][a-zA-Z0-9_]*)+$")
    private val VALID_WEB_DOMAIN_REGEX = Regex("^[a-z0-9.-]+(:[0-9]{1,5})?$")

    fun evaluate(parsed: ParsedFormResult<*>): AutofillTargetDecision {
        if (!parsed.hasFillableCredentials) {
            return AutofillTargetDecision.Blocked(
                AutofillBlockReason.NO_FILLABLE_FIELDS,
                "未检测到可自动填充的用户名或密码输入框"
            )
        }

        val pkg = parsed.activityPackageName?.trim()
        if (BrowserPackages.isBlockedSystemOrSelf(pkg)) {
            return AutofillTargetDecision.Blocked(
                AutofillBlockReason.BLOCKED_SYSTEM_OR_SELF_PACKAGE,
                "拒绝向系统受保护界面或 ZeroVault 自身自动填充"
            )
        }

        // 1. 若存在网页域名，按网页上下文执行严格防钓鱼与防降级校验
        val rawDomain = parsed.webDomain?.trim()?.lowercase(Locale.ROOT)?.takeIf { it.isNotEmpty() }
        if (rawDomain != null) {
            if (parsed.distinctWebDomains.size > 1 || parsed.ambiguousOrigin) {
                return AutofillTargetDecision.Blocked(
                    AutofillBlockReason.AMBIGUOUS_MULTI_DOMAIN,
                    "检测到多个冲突的网页域名（${parsed.distinctWebDomains.joinToString()}），已拒绝填充以防钓鱼"
                )
            }
            if (!BrowserPackages.isBrowser(pkg)) {
                return AutofillTargetDecision.Blocked(AutofillBlockReason.UNVERIFIED_WEB_PROVIDER,
                    "当前应用无法证明网页来源")
            }
            if (!VALID_WEB_DOMAIN_REGEX.matches(rawDomain) || rawDomain.contains("..")) {
                return AutofillTargetDecision.Blocked(
                    AutofillBlockReason.MISSING_OR_UNSAFE_WEB_SCHEME,
                    "网页域名格式非法：$rawDomain"
                )
            }
            val scheme = parsed.webScheme?.trim()?.lowercase(Locale.ROOT)
            if (scheme != "https" && scheme != "http") {
                return AutofillTargetDecision.Blocked(
                    AutofillBlockReason.MISSING_OR_UNSAFE_WEB_SCHEME,
                    "网页缺少安全明确的协议头（webScheme=${scheme ?: "null"}），禁止降级或盲猜填充"
                )
            }
            return AutofillTargetDecision.WebTarget(
                scheme = scheme,
                domain = rawDomain,
                targetUrl = "$scheme://$rawDomain"
            )
        }

        // 2. 若是已知浏览器但未暴露 webDomain，绝不把浏览器包名当作应用凭据匹配！
        if (BrowserPackages.isBrowser(pkg)) {
            return AutofillTargetDecision.Blocked(
                AutofillBlockReason.BROWSER_WITHOUT_WEB_DOMAIN,
                "浏览器（$pkg）未提供有效网页域名，已阻止回退至浏览器包名匹配"
            )
        }

        // 3. 原生 App 上下文：严格校验合法 Android 包名并构造 androidapp://<packageName>
        if (pkg == null || pkg.length > 255 || !PACKAGE_NAME_REGEX.matches(pkg)) {
            return AutofillTargetDecision.Blocked(
                AutofillBlockReason.INVALID_PACKAGE_NAME,
                "应用包名非法：$pkg"
            )
        }
        return AutofillTargetDecision.AndroidAppTarget(
            packageName = pkg,
            targetUrl = "androidapp://$pkg"
        )
    }

    /** 仅返回与当前已通过安全审查的目标匹配的 Login 条目（绝不泄露其他站点凭据） */
    fun findSafeMatches(
        crypto: CryptoEngine,
        allItems: List<VaultItem>,
        decision: AutofillTargetDecision
    ): List<VaultItem> {
        val targetUrl = when (decision) {
            is AutofillTargetDecision.WebTarget -> decision.targetUrl
            is AutofillTargetDecision.AndroidAppTarget -> decision.targetUrl
            is AutofillTargetDecision.Blocked -> return emptyList()
        }
        return crypto.findMatchingItems(allItems, targetUrl)
    }
}
