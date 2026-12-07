package cc.aiwfg.zerovault

import android.text.InputType
import cc.aiwfg.zerovault.autofill.*
import cc.aiwfg.zerovault.crypto.NativeCryptoBridge
import cc.aiwfg.zerovault.model.UriMatchMode
import org.junit.Assert.*
import org.junit.Test

class AutofillPolicyTest {
    private val fields = listOf(
        ParsedViewNode(id = "user", htmlTag = "input", htmlAttributes = mapOf("autocomplete" to "username")),
        ParsedViewNode(id = "pass", inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD, isFocused = true),
        ParsedViewNode(id = "otp", autofillHints = listOf("smsOTPCode")),
        ParsedViewNode(id = "hidden", autofillHints = listOf("password"), isVisible = false)
    )

    @Test
    fun `从受支持浏览器提取网页来源与字段`() {
        listOf("com.android.chrome", "com.microsoft.emmx", "com.brave.browser", "org.mozilla.firefox").forEach { browser ->
            val root = ParsedViewNode(webDomain = "Login.Example.COM", webScheme = "https", children = fields)
            val form = StructureParser.parseTree(browser, listOf(root))
            assertEquals("user", form.usernameField?.id)
            assertEquals("pass", form.passwordField?.id)
            assertEquals("otp", form.otpField?.id)
            assertEquals(AutofillTargetDecision.WebTarget("https", "login.example.com", "https://login.example.com"),
                AutofillSecurityPolicy.evaluate(form))
        }
    }

    @Test
    fun `浏览器没有域名时拒绝包名退化`() {
        val decision = AutofillSecurityPolicy.evaluate(StructureParser.parseTree("org.mozilla.firefox", fields))
        assertEquals(AutofillBlockReason.BROWSER_WITHOUT_WEB_DOMAIN, (decision as AutofillTargetDecision.Blocked).reason)
    }

    @Test
    fun `拒绝未知协议与混合 HTTPS HTTP 表单`() {
        for (scheme in listOf(null, "file", "javascript")) {
            val root = ParsedViewNode(webDomain = "example.com", webScheme = scheme, children = fields)
            val decision = AutofillSecurityPolicy.evaluate(StructureParser.parseTree("com.android.chrome", listOf(root)))
            assertEquals(AutofillBlockReason.MISSING_OR_UNSAFE_WEB_SCHEME, (decision as AutofillTargetDecision.Blocked).reason)
        }
        val root = ParsedViewNode(webDomain = "example.com", webScheme = "https", children =
            listOf(fields[0], fields[1].copy(webScheme = "http")))
        assertTrue(AutofillSecurityPolicy.evaluate(StructureParser.parseTree("com.android.chrome", listOf(root)))
            is AutofillTargetDecision.Blocked)
        assertFalse(NativeCryptoBridge().matchUri("https://example.com", "http://example.com", UriMatchMode.DOMAIN))
    }

    @Test
    fun `原生目标要求包名精确且拒绝系统界面与伪网页来源`() {
        val native = AutofillSecurityPolicy.evaluate(StructureParser.parseTree("cc.example.app", fields))
        assertEquals(AutofillTargetDecision.AndroidAppTarget("cc.example.app", "androidapp://cc.example.app"), native)
        for (invalid in listOf("com.android.systemui", "cc.aiwfg.zerovault.debug", "invalid/package")) {
            assertTrue(AutofillSecurityPolicy.evaluate(StructureParser.parseTree(invalid, fields)) is AutofillTargetDecision.Blocked)
        }
        val claimed = ParsedViewNode(webDomain = "example.com", webScheme = "https", children = fields)
        assertTrue(AutofillSecurityPolicy.evaluate(StructureParser.parseTree("cc.example.app", listOf(claimed)))
            is AutofillTargetDecision.Blocked)
        val crypto = NativeCryptoBridge()
        assertTrue(crypto.matchUri("androidapp://cc.example.app", "androidapp://cc.example.app", UriMatchMode.DOMAIN))
        assertFalse(crypto.matchUri("androidapp://cc.example.app", "androidapp://cc.example.app.fake", UriMatchMode.DOMAIN))
    }
}
