package com.theslugger.yamabiko.ui.theme

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import com.theslugger.yamabiko.model.ShinkansenLine

@Composable
fun YamabikoTheme(
    line: ShinkansenLine,
    darkTheme: Boolean,
    content: @Composable () -> Unit
) {
    val accent = Color(if (darkTheme) line.darkHex else line.lightHex)

    val colors = if (darkTheme) {
        darkColorScheme(
            primary = accent,
            onPrimary = Color(0xFF06130A),
            primaryContainer = accent.copy(alpha = 0.20f),
            onPrimaryContainer = accent,
            secondary = Color(0xFF64D2FF),
            background = Color(0xFF0B0D10),
            surface = Color(0xFF14171C),
            surfaceVariant = Color(0xFF1E222A),
            onBackground = Color(0xFFF3F5F7),
            onSurface = Color(0xFFF3F5F7),
            onSurfaceVariant = Color(0xFF9AA3B0),
            outline = Color(0xFF2B313C),
            error = Color(0xFFFF453A),
            errorContainer = Color(0x33FF453A)
        )
    } else {
        lightColorScheme(
            primary = accent,
            onPrimary = Color.White,
            primaryContainer = accent.copy(alpha = 0.14f),
            onPrimaryContainer = accent,
            secondary = Color(0xFF0A84FF),
            background = Color(0xFFF2F3F7),
            surface = Color.White,
            surfaceVariant = Color(0xFFECEFF4),
            onBackground = Color(0xFF111418),
            onSurface = Color(0xFF111418),
            onSurfaceVariant = Color(0xFF616B78),
            outline = Color(0xFFDCE1E9),
            error = Color(0xFFD92D20),
            errorContainer = Color(0x1FD92D20)
        )
    }

    MaterialTheme(
        colorScheme = colors,
        content = content
    )
}
