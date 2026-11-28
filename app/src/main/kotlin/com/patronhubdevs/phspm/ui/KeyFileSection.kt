package com.patronhubdevs.phspm.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Row
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.unit.dp
import com.patronhubdevs.phspm.MainViewModel

/** Shows the selected KeePass-compatible key file with choose / create / clear actions. */
@Composable
fun KeyFileSection(
    picked: MainViewModel.PickedFile?,
    title: String,
    explanation: String,
    onChoose: () -> Unit,
    onCreate: (() -> Unit)? = null,
    onClear: (() -> Unit)? = null,
) {
    SectionCard(title) {
        Text(explanation, style = MaterialTheme.typography.bodySmall)
        Text(
            if (picked == null) "No key file selected" else "Key file: ${picked.name ?: "selected file"}",
            style = MaterialTheme.typography.bodyLarge,
            color = if (picked == null) MaterialTheme.colorScheme.onSurfaceVariant else MaterialTheme.colorScheme.tertiary,
        )
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            if (onCreate != null) OutlinedButton(onClick = onCreate) { Text("Create new") }
            OutlinedButton(onClick = onChoose) { Text(if (picked == null) "Choose existing" else "Choose another") }
            if (picked != null && onClear != null) TextButton(onClick = onClear) { Text("Remove") }
        }
    }
}
