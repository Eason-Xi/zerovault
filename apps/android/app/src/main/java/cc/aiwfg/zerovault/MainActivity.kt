package cc.aiwfg.zerovault

import android.os.Bundle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.fragment.app.FragmentActivity
import cc.aiwfg.zerovault.security.WindowSecurityHelper
import cc.aiwfg.zerovault.ui.ZeroVaultScreen
import cc.aiwfg.zerovault.ui.theme.ZeroVaultTheme

class MainActivity : FragmentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        WindowSecurityHelper.applySecureScreen(this)
        enableEdgeToEdge()
        val app = application as ZeroVaultApplication
        setContent { ZeroVaultTheme { ZeroVaultScreen(this, app) } }
    }

    override fun onStart() {
        super.onStart()
        (application as ZeroVaultApplication).startSessionSync()
    }

    override fun onWindowFocusChanged(hasFocus: Boolean) {
        super.onWindowFocusChanged(hasFocus)
        if (hasFocus) (application as ZeroVaultApplication).clipboard.clearExpiredCopy()
    }
}
