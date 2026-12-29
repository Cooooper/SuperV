package dev.superv.app.ui.theme

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp

/**
 * Refined Apple-inspired adaptive Light & Dark palette:
 * serene layered surfaces, crisp hairline strokes, zero dirty heavy drop shadows.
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
    val warningWash: Color,
    val dangerWash: Color,
    val readyTop: Color,
    val readyBottom: Color,
    val activeTop: Color,
    val activeBottom: Color
)

private val LightSuperVPalette = SuperVPalette(
    page = Color(0xFFF2F4F7),
    row = Color(0xFFFFFFFF),
    fill = Color(0xFFE9EEF2),
    label = Color(0xFF0E171E),
    secondary = Color(0xFF63707A),
    separator = Color(0x160B1A24),
    tint = Color(0xFF1F62C8),
    success = Color(0xFF12785A),
    download = Color(0xFF15767F),
    warning = Color(0xFFB36200),
    danger = Color(0xFFD3232A),
    onAccent = Color.White,
    panelStroke = Color(0x120B1A24),
    tintWash = Color(0x141F62C8),
    tintEdge = Color(0x4D1F62C8),
    successWash = Color(0x1612785A),
    successEdge = Color(0x4512785A),
    warningWash = Color(0x18B36200),
    dangerWash = Color(0x16D3232A),
    readyTop = Color(0xFF3A82F6),
    readyBottom = Color(0xFF1B56C4),
    activeTop = Color(0xFF1EA87B),
    activeBottom = Color(0xFF0E6E4E)
)

private val DarkSuperVPalette = SuperVPalette(
    page = Color(0xFF080B0E),
    row = Color(0xFF151C21),
    fill = Color(0xFF222C33),
    label = Color(0xFFF2F6F8),
    secondary = Color(0xFF8E9FA9),
    separator = Color(0x1EFFFFFF),
    tint = Color(0xFF8FBCFF),
    success = Color(0xFF54E0AC),
    download = Color(0xFF6FD8E4),
    warning = Color(0xFFFFB03A),
    danger = Color(0xFFFF6F61),
    onAccent = Color.White,
    panelStroke = Color(0x16FFFFFF),
    tintWash = Color(0x2B8FBCFF),
    tintEdge = Color(0x708FBCFF),
    successWash = Color(0x2854E0AC),
    successEdge = Color(0x6654E0AC),
    warningWash = Color(0x28FFB03A),
    dangerWash = Color(0x28FF6F61),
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
 * Clean Apple-style layered card: pure surface + crisp 0.75dp hairline border,
 * zero heavy muddy shadows.
 */
@Composable
fun SuperVPanel(
    modifier: Modifier = Modifier,
    cornerRadius: Dp = 22.dp,
    padding: Dp = 18.dp,
    content: @Composable ColumnScope.() -> Unit
) {
    val p = SuperVColors.current
    val shape = RoundedCornerShape(cornerRadius)
    Surface(
        modifier = modifier,
        shape = shape,
        color = p.row,
        border = BorderStroke(0.75.dp, p.panelStroke)
    ) {
        Column(modifier = Modifier.padding(padding), content = content)
    }
}

/**
 * Soft tonal pill action (replaces heavy bordered OutlinedButtons for visual serenity).
 */
@Composable
fun TonalPill(
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    containerColor: Color = SuperVColors.current.fill,
    horizontalPadding: Dp = 12.dp,
    verticalPadding: Dp = 7.dp,
    content: @Composable RowScope.() -> Unit
) {
    Surface(
        modifier = modifier
            .clip(CircleShape)
            .clickable(enabled = enabled, onClick = onClick),
        shape = CircleShape,
        color = if (enabled) containerColor else containerColor.copy(alpha = 0.5f)
    ) {
        Row(
            modifier = Modifier.padding(horizontal = horizontalPadding, vertical = verticalPadding),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.Center,
            content = content
        )
    }
}
