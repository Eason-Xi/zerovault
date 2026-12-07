package cc.aiwfg.zerovault.security

import android.app.Activity
import android.view.View
import android.view.WindowManager

/**
 * 窗口防泄密工具：为所有主界面与自动填充解锁弹窗强制启用 `FLAG_SECURE`，
 * 阻止系统截屏、录屏及最近任务切换器生成明文缩略图。
 */
object WindowSecurityHelper {
    fun applySecureScreen(activity: Activity) {
        activity.window.decorView.importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS
        activity.window.setFlags(
            WindowManager.LayoutParams.FLAG_SECURE,
            WindowManager.LayoutParams.FLAG_SECURE
        )
    }
}
