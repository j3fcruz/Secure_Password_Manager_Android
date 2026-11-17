package com.patronhubdevs.phspm.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material3.Button
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.patronhubdevs.phspm.MainViewModel
import com.patronhubdevs.phspm.storage.VaultRecord
import com.patronhubdevs.phspm.ui.Gap
import com.patronhubdevs.phspm.ui.PlainField
import com.patronhubdevs.phspm.ui.Screen
import com.patronhubdevs.phspm.ui.SecretField
import com.patronhubdevs.phspm.ui.SectionCard
import com.patronhubdevs.phspm.ui.StrengthMeter
import com.patronhubdevs.phspm.ui.findFragmentActivity

@Composable
fun WelcomeScreen(onCreate: () -> Unit, onImport: () -> Unit, onAbout: () -> Unit) {
    Screen(title = "PatronHubDevs") {
        Gap(16)
        Icon(Icons.Filled.Lock, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
        Text("Secured Password Manager", style = MaterialTheme.typography.headlineMedium, fontWeight = FontWeight.Bold)
        Text(
            "Your passwords are kept in an encrypted vault file (.phvault) on this device. " +
                "The app works fully offline: it has no internet permission, no account, no analytics.",
            style = MaterialTheme.typography.bodyLarge,
        )
        SectionCard("How your vault is protected") {
            Text("• AES-256-GCM authenticated encryption")
            Text("• Argon2id key derivation from your master password")
            Text("• Tampering and corruption are detected when the vault is opened")
            Text("• There is no password reset. If you forget the master password, the vault cannot be opened.")
        }
        Button(onClick = onCreate, modifier = Modifier.fillMaxWidth()) { Text("Create a new vault") }
        OutlinedButton(onClick = onImport, modifier = Modifier.fillMaxWidth()) { Text("Import an existing .phvault file") }
        TextButton(onClick = onAbout) { Text("About and limitations") }
    }
}

@Composable
fun CreateVaultScreen(onBack: () -> Unit, onNext: (String) -> Unit) {
    var name by remember { mutableStateOf("My vault") }
    Screen(title = "Create vault", onBack = onBack) {
        Text("Give the vault a name. The name is only a label; it is shown on the unlock screen before the vault is opened.")
        PlainField(name, { name = it.take(60) }, "Vault name")
        Button(onClick = { onNext(name.trim()) }, enabled = name.isNotBlank(), modifier = Modifier.fillMaxWidth()) {
            Text("Next: master password")
        }
    }
}

@Composable
fun MasterPasswordSetupScreen(viewModel: MainViewModel, vaultName: String, onBack: () -> Unit, onCreated: () -> Unit) {
    val busy by viewModel.busy.collectAsState()
    var password by remember { mutableStateOf("") }
    var confirm by remember { mutableStateOf("") }
    val mismatch = confirm.isNotEmpty() && confirm != password
    Screen(title = "Master password", onBack = onBack, busy = busy) {
        Text("Vault: $vaultName", style = MaterialTheme.typography.titleMedium)
        Text(
            "The master password is the only key to this vault. It is never stored. " +
                "Choose something long that you can remember, for example several unrelated words.",
        )
        SecretField(password, { password = it }, "Master password")
        StrengthMeter(password)
        SecretField(confirm, { confirm = it }, "Confirm master password", isError = mismatch, supportingText = if (mismatch) "The passwords do not match." else null)
        SectionCard {
            Text(
                "When you continue, the app measures this device and picks Argon2id settings that make each " +
                    "unlock take about one second. Creating the vault can take a few seconds.",
                style = MaterialTheme.typography.bodySmall,
            )
        }
        Button(
            onClick = {
                val chars = password.toCharArray()
                password = ""; confirm = ""
                viewModel.createVault(vaultName, chars, onCreated)
            },
            enabled = !busy && password.length >= 8 && password == confirm,
            modifier = Modifier.fillMaxWidth(),
        ) { Text(if (busy) "Creating vault…" else "Create vault") }
        if (password.isNotEmpty() && password.length < 8) Text("Use at least 8 characters.", color = MaterialTheme.colorScheme.error)
    }
}

private fun addedOn(record: VaultRecord): String =
    java.time.Instant.ofEpochMilli(record.createdAt).atZone(java.time.ZoneId.systemDefault()).toLocalDateTime().withNano(0).toString().replace('T', ' ')

@Composable
fun UnlockScreen(
    viewModel: MainViewModel,
    vaults: List<VaultRecord>,
    onUnlocked: () -> Unit,
    onCreate: () -> Unit,
) {
    val busy by viewModel.busy.collectAsState()
    val context = LocalContext.current
    val preferred by viewModel.preferredVault.collectAsState()
    var selectedId by remember(preferred) { mutableStateOf(preferred?.takeIf { id -> vaults.any { it.localId == id } } ?: vaults.first().localId) }
    val selected = vaults.firstOrNull { it.localId == selectedId } ?: vaults.first()
    var password by remember { mutableStateOf("") }
    var menuOpen by remember { mutableStateOf(false) }

    Screen(title = "Unlock vault", busy = busy) {
        Gap(8)
        Icon(Icons.Filled.Lock, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
        Text(selected.name, style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold)
        if (vaults.size > 1) {
            Text("Added to this device " + addedOn(selected), style = MaterialTheme.typography.bodySmall)
            Column {
                OutlinedButton(onClick = { menuOpen = true }) { Text("Switch vault (${vaults.size})") }
                DropdownMenu(expanded = menuOpen, onDismissRequest = { menuOpen = false }) {
                    vaults.forEach { v ->
                        DropdownMenuItem(text = { Text(v.name + "  ·  added " + addedOn(v)) }, onClick = { selectedId = v.localId; password = ""; menuOpen = false })
                    }
                }
            }
        }
        SecretField(password, { password = it }, "Master password")
        Button(
            onClick = {
                val chars = password.toCharArray()
                password = ""
                viewModel.unlock(selected, chars, onUnlocked)
            },
            enabled = !busy && password.isNotEmpty(),
            modifier = Modifier.fillMaxWidth(),
        ) { Text(if (busy) "Unlocking…" else "Unlock") }
        if (selected.biometricEnabled) {
            OutlinedButton(
                onClick = {
                    val activity = context.findFragmentActivity()
                    if (activity != null) viewModel.unlockWithBiometrics(activity, selected, onUnlocked)
                },
                enabled = !busy,
                modifier = Modifier.fillMaxWidth(),
            ) { Text("Unlock with biometrics") }
        }
        Gap(8)
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            TextButton(onClick = onCreate) { Text("New vault") }
        }
    }
}
