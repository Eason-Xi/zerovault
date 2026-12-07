package cc.aiwfg.zerovault.ui.theme

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

private val Light = lightColorScheme(
    primary = Color(0xFF14665C),
    onPrimary = Color.White,
    primaryContainer = Color(0xFFA4F2E2),
    surface = Color(0xFFFAFCF9),
    surfaceVariant = Color(0xFFE1EAE4)
)

private val Dark = darkColorScheme(
    primary = Color(0xFF88D6C7),
    onPrimary = Color(0xFF003731),
    primaryContainer = Color(0xFF005048),
    surface = Color(0xFF101714),
    surfaceVariant = Color(0xFF25332E)
)

@Composable
fun ZeroVaultTheme(content: @Composable () -> Unit) {
    MaterialTheme(colorScheme = if (isSystemInDarkTheme()) Dark else Light, content = content)
}
