package cc.aiwfg.zerovault.autofill

import android.content.Context
import android.content.pm.ApplicationInfo
import android.os.Build
import java.util.Locale

/**
 * 主流 Android 浏览器包名与系统屏蔽包名注册表。
 * 用于防止自动填充服务误将浏览器包名（如 `com.android.chrome`）当成目标应用凭据填充。
 */
object BrowserPackages {
    val KNOWN_BROWSERS: Set<String> = setOf(
        "com.android.chrome",
        "com.chrome.beta",
        "com.chrome.dev",
        "com.chrome.canary",
        "com.microsoft.emmx",
        "com.microsoft.emmx.beta",
        "com.microsoft.emmx.canary",
        "com.brave.browser",
        "com.brave.browser_beta",
        "com.brave.browser_nightly",
        "org.mozilla.firefox",
        "org.mozilla.firefox_beta",
        "org.mozilla.fenix",
        "org.mozilla.focus",
        "org.mozilla.klar",
        "com.opera.browser",
        "com.opera.mini.native",
        "com.opera.gx",
        "com.sec.android.app.sbrowser",
        "com.sec.android.app.sbrowser.beta",
        "com.vivaldi.browser",
        "com.duckduckgo.mobile.android",
        "com.kiwibrowser.browser",
        "mark.via.gp",
        "mark.via",
        "com.yandex.browser",
        "com.UCMobile.intl",
        "com.quark.browser",
        "com.tencent.mtt"
    )

    val BLOCKED_SYSTEM_PACKAGES: Set<String> = setOf(
        "android",
        "com.android.systemui",
        "com.android.settings",
        "com.android.launcher3",
        "com.google.android.apps.nexuslauncher",
        "cc.aiwfg.zerovault",
        "cc.aiwfg.zerovault.debug"
    )

    fun isBrowser(packageName: String?): Boolean {
        val normalized = packageName?.trim()?.lowercase(Locale.ROOT) ?: return false
        return KNOWN_BROWSERS.any { it.equals(normalized, ignoreCase = true) }
    }

    fun isBlockedSystemOrSelf(packageName: String?): Boolean {
        val normalized = packageName?.trim()?.lowercase(Locale.ROOT) ?: return true
        return normalized in BLOCKED_SYSTEM_PACKAGES
    }

    @Suppress("DEPRECATION")
    fun isTrustedWebProvider(context: Context, packageName: String?): Boolean {
        if (packageName == null || !isBrowser(packageName)) return false
        val manager = context.packageManager
        return runCatching {
            val info = manager.getApplicationInfo(packageName, 0)
            if (info.flags and (ApplicationInfo.FLAG_SYSTEM or ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0) {
                true
            } else {
                val installer = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                    manager.getInstallSourceInfo(packageName).initiatingPackageName
                } else {
                    manager.getInstallerPackageName(packageName)
                }
                installer == "com.android.vending" &&
                    manager.getApplicationInfo(installer, 0).flags and ApplicationInfo.FLAG_SYSTEM != 0
            }
        }.getOrDefault(false)
    }
}
