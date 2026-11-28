package com.patronhubdevs.phspm.ui.theme

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import com.patronhubdevs.phspm.storage.ThemeMode

private val LightColors = lightColorScheme(
    primary = Color(0xFF1D4ED8),
    onPrimary = Color.White,
    primaryContainer = Color(0xFFD7E3FF),
    onPrimaryContainer = Color(0xFF001A43),
    secondary = Color(0xFF1565C0),
    onSecondary = Color.White,
    secondaryContainer = Color(0xFFDCE9FB),
    onSecondaryContainer = Color(0xFF0A2A52),
    tertiary = Color(0xFF00695C),
    background = Color(0xFFF4F7FB),
    onBackground = Color(0xFF111A28),
    surface = Color(0xFFFFFFFF),
    onSurface = Color(0xFF111A28),
    surfaceVariant = Color(0xFFE3EAF5),
    onSurfaceVariant = Color(0xFF43506A),
    error = Color(0xFFB3261E),
)

private val DarkColors = darkColorScheme(
    primary = Color(0xFF3B6EF0),
    onPrimary = Color.White,
    primaryContainer = Color(0xFF1B2F66),
    onPrimaryContainer = Color(0xFFD7E3FF),
    secondary = Color(0xFF8FB8F2),
    onSecondary = Color(0xFF07305F),
    secondaryContainer = Color(0xFF173A66),
    onSecondaryContainer = Color(0xFFD5E4FA),
    tertiary = Color(0xFF7FD6C8),
    background = Color(0xFF0A1020),
    onBackground = Color(0xFFE3E9F3),
    surface = Color(0xFF111A30),
    onSurface = Color(0xFFE3E9F3),
    surfaceVariant = Color(0xFF1C2A42),
    onSurfaceVariant = Color(0xFFB7C4DA),
    error = Color(0xFFF2B8B5),
)

@Composable
fun PhspmTheme(mode: ThemeMode, content: @Composable () -> Unit) {
    val dark = when (mode) {
        ThemeMode.SYSTEM -> isSystemInDarkTheme()
        ThemeMode.LIGHT -> false
        ThemeMode.DARK -> true
    }
    MaterialTheme(colorScheme = if (dark) DarkColors else LightColors, content = content)
}
