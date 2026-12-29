package dev.superv.app.ui.theme

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.shadow
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp

/**
 * Exact visual token match with SuperV iOS GlassChrome.swift (adaptive Light & Dark palettes).
 */
@Immutable
data class SuperVPalette(
    val page: Color,
    val row: Color,
    val fill: Color,
    val label: Color,
    val secondary: Color,
    val separator: Color,
    val tint: Color,
    val success: Color,
    val download: Color,
    val warning: Color,
    val danger: Color,
    val onAccent: Color,
    val panelStroke: Color,
    val tintWash: Color,
    val tintEdge: Color,
    val successWash: Color,
    val successEdge: Color,
    val readyTop: Color,
    val readyBottom: Color,
    val activeTop: Color,
    val activeBottom: Color
)

private val LightSuperVPalette = SuperVPalette(
    page = Color(0xFFF1F4F5),
    row = Color(0xFFFFFFFF),
    fill = Color(0xFFE8EDEF),
    label = Color(0xFF0E171E),
    secondary = Color(0xFF5D6B75),
    separator = Color(0x260B1A24),
    tint = Color(0xFF1F62C8),
    success = Color(0xFF12785A),
    download = Color(0xFF15767F),
    warning = Color(0xFFA85B00),
    danger = Color(0xFFD3232A),
    onAccent = Color.White,
    panelStroke = Color(0x170B1A24),
    tintWash = Color(0x1A1F62C8),
    tintEdge = Color(0x571F62C8),
    successWash = Color(0x1A12785A),
    successEdge = Color(0x4D12785A),
    readyTop = Color(0xFF3D86F2),
    readyBottom = Color(0xFF1A54BE),
    activeTop = Color(0xFF1FA97C),
    activeBottom = Color(0xFF0C6B4C)
)

private val DarkSuperVPalette = SuperVPalette(
    page = Color(0xFF090D10),
    row = Color(0xFF1A2227),
    fill = Color(0xFF273238),
    label = Color(0xFFF2F6F8),
    secondary = Color(0xFF96A6B0),
    separator = Color(0x26FFFFFF),
    tint = Color(0xFF8FBCFF),
    success = Color(0xFF54E0AC),
    download = Color(0xFF6FD8E4),
    warning = Color(0xFFFFB03A),
    danger = Color(0xFFFF6F61),
    onAccent = Color.White,
    panelStroke = Color(0x1AFFFFFF),
    tintWash = Color(0x338FBCFF),
    tintEdge = Color(0x808FBCFF),
    successWash = Color(0x2E54E0AC),
    successEdge = Color(0x7554E0AC),
    readyTop = Color(0xFF4E92FA),
    readyBottom = Color(0xFF2159C8),
    activeTop = Color(0xFF17B183),
    activeBottom = Color(0xFF0A7355)
)

val LocalSuperVPalette = staticCompositionLocalOf { LightSuperVPalette }

object SuperVColors {
    val current: SuperVPalette
        @Composable get() = LocalSuperVPalette.current
}

@Composable
fun SuperVTheme(
    darkTheme: Boolean = isSystemInDarkTheme(),
    content: @Composable () -> Unit
) {
    val palette = if (darkTheme) DarkSuperVPalette else LightSuperVPalette
    val colorScheme = if (darkTheme) {
        darkColorScheme(
            primary = palette.tint,
            background = palette.page,
            surface = palette.row,
            surfaceVariant = palette.fill,
            onPrimary = Color.White,
            onBackground = palette.label,
            onSurface = palette.label,
            onSurfaceVariant = palette.secondary,
            error = palette.danger
        )
    } else {
        lightColorScheme(
            primary = palette.tint,
            background = palette.page,
            surface = palette.row,
            surfaceVariant = palette.fill,
            onPrimary = Color.White,
            onBackground = palette.label,
            onSurface = palette.label,
            onSurfaceVariant = palette.secondary,
            error = palette.danger
        )
    }

    CompositionLocalProvider(LocalSuperVPalette provides palette) {
        MaterialTheme(
            colorScheme = colorScheme,
            content = content
        )
    }
}

/**
 * Elevated rounded surface mirroring iOS `supervPanel(cornerRadius: 24)`.
 */
@Composable
fun SuperVPanel(
    modifier: Modifier = Modifier,
    cornerRadius: Dp = 24.dp,
    padding: Dp = 16.dp,
    content: @Composable ColumnScope.() -> Unit
) {
    val p = SuperVColors.current
    val shape = RoundedCornerShape(cornerRadius)
    Surface(
        modifier = modifier.shadow(elevation = 4.dp, shape = shape, clip = false),
        shape = shape,
        color = p.row,
        border = BorderStroke(1.dp, p.panelStroke)
    ) {
        Column(modifier = Modifier.padding(padding), content = content)
    }
}
