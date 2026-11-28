package com.patronhubdevs.phspm.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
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
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import com.patronhubdevs.phspm.MainViewModel
import com.patronhubdevs.phspm.security.PinPolicy
import com.patronhubdevs.phspm.security.SessionState
import com.patronhubdevs.phspm.storage.VaultRecord
import com.patronhubdevs.phspm.ui.Screen
import com.patronhubdevs.phspm.ui.SectionCard
import com.patronhubdevs.phspm.ui.findFragmentActivity

/** Six-digit numeric field. The value lives only in composition memory. */
@Composable
fun PinField(value: String, onValueChange: (String) -> Unit, label: String, modifier: Modifier = Modifier, isError: Boolean = false, supportingText: String? = null) {
    OutlinedTextField(
        value = value,
        onValueChange = { v -> onValueChange(v.filter { it in '0'..'9' }.take(PinPolicy.LENGTH)) },
        label = { Text(label) },
        singleLine = true,
        isError = isError,
        supportingText = if (supportingText != null) ({ Text(supportingText) }) else null,
        visualTransformation = PasswordVisualTransformation(),
        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.NumberPassword),
        modifier = modifier.fillMaxWidth(),
    )
}

/** Set / replace / remove the PIN for the open vault. Used in first-run setup and in Security settings. */
@Composable
fun PinSetupCard(viewModel: MainViewModel, session: SessionState.Unlocked, onEnabled: () -> Unit = {}) {
    val busy by viewModel.busy.collectAsState()
    val rev by viewModel.quickUnlockRev.collectAsState()
    val enabled = remember(rev, session.record.localId) { viewModel.pinEnabled(session.record) }
    var pin by remember { mutableStateOf("") }
    var confirm by remember { mutableStateOf("") }
    val problem = if (pin.length == PinPolicy.LENGTH) PinPolicy.validate(pin.toCharArray()) else null
    val mismatch = confirm.length == PinPolicy.LENGTH && confirm != pin
    SectionCard("PIN unlock") {
        Text(
            "A ${PinPolicy.LENGTH}-digit PIN for quick unlock on this device. It is checked on this device only: after ${PinPolicy.MAX_FAILURES} wrong " +
                "entries PIN unlock is destroyed and the master password is required. Your master password stays the real key to the vault.",
            style = MaterialTheme.typography.bodySmall,
        )
        if (enabled) Text("PIN unlock is on.", color = MaterialTheme.colorScheme.primary)
        PinField(pin, { pin = it }, if (enabled) "New PIN" else "PIN", isError = problem != null, supportingText = problem)
        PinField(confirm, { confirm = it }, "Confirm PIN", isError = mismatch, supportingText = if (mismatch) "The PINs do not match." else null)
        Button(
            enabled = !busy && pin.length == PinPolicy.LENGTH && problem == null && pin == confirm,
            onClick = {
                val chars = pin.toCharArray()
                pin = ""; confirm = ""
                viewModel.enablePin(chars, onEnabled)
            },
            modifier = Modifier.fillMaxWidth(),
        ) { Text(if (enabled) "Change PIN" else "Set PIN") }
        if (enabled) OutlinedButton(enabled = !busy, onClick = { viewModel.disablePin() }, modifier = Modifier.fillMaxWidth()) { Text("Turn off PIN unlock") }
    }
}

/** Shown right after a vault is created: register quick unlock before first use. */
@Composable
fun QuickUnlockSetupScreen(viewModel: MainViewModel, session: SessionState.Unlocked, onDone: () -> Unit) {
    val busy by viewModel.busy.collectAsState()
    val context = LocalContext.current
    Screen(title = "Quick unlock", onBack = onDone, busy = busy) {
        Text("Set up quick unlock for ${session.record.name}", style = MaterialTheme.typography.titleMedium)
        Text(
            "Unlock with your fingerprint/face or a PIN instead of typing the master password every time. " +
                "You will still be asked for the master password after the device restarts, after 14 days, " +
                "or after too many wrong PINs. Nothing here replaces the master password.",
        )
        SectionCard("Biometrics") {
            BiometricControls(viewModel, session.record)
        }
        PinSetupCard(viewModel, session)
        BackupCodesCard(viewModel, session)
        Button(onClick = onDone, modifier = Modifier.fillMaxWidth()) { Text("Continue") }
        TextButton(onClick = onDone, modifier = Modifier.fillMaxWidth()) { Text("Skip for now") }
    }
}

/** PIN entry for the unlock screens. Renders nothing unless this vault has a PIN and quick unlock is currently allowed. */
@Composable
fun PinUnlockBlock(viewModel: MainViewModel, record: VaultRecord, onUnlocked: () -> Unit) {
    val busy by viewModel.busy.collectAsState()
    val rev by viewModel.quickUnlockRev.collectAsState()
    val hasQuick = remember(rev, record.localId) { viewModel.pinEnabled(record) || record.biometricEnabled }
    val allowed = remember(rev, record.localId) { viewModel.quickUnlockAllowed(record) }
    val pinOn = remember(rev, record.localId) { viewModel.pinEnabled(record) }
    var pin by remember { mutableStateOf("") }
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        if (hasQuick && !allowed) {
            Text(
                "Enter your master password: the device restarted or it has been over 14 days since you last typed it.",
                style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        if (pinOn && allowed) {
            PinField(pin, { pin = it }, "PIN")
            Button(
                enabled = !busy && pin.length == PinPolicy.LENGTH,
                onClick = { val chars = pin.toCharArray(); pin = ""; viewModel.unlockWithPin(record, chars, onUnlocked) },
                modifier = Modifier.fillMaxWidth(),
            ) { Text("Unlock with PIN") }
        }
    }
}

/** Generate / regenerate the ten "forgot master password" backup codes for the open vault. */
@Composable
fun BackupCodesCard(viewModel: MainViewModel, session: SessionState.Unlocked) {
    val busy by viewModel.busy.collectAsState()
    val rev by viewModel.quickUnlockRev.collectAsState()
    val codes by viewModel.freshBackupCodes.collectAsState()
    val remaining = remember(rev, codes, session.record.localId) { viewModel.backupCodesRemaining(session.record) }
    var confirmReplace by remember { mutableStateOf(false) }
    SectionCard("Backup codes") {
        Text(
            "${com.patronhubdevs.phspm.security.RecoveryCodes.COUNT} one-time-view codes that reset your master password if you forget it. " +
                "They work only on this device. Without them (or the master password) a forgotten password cannot be recovered.",
            style = MaterialTheme.typography.bodySmall,
        )
        Text(
            if (remaining > 0) "$remaining backup codes are active for this vault." else "No backup codes yet.",
            color = if (remaining > 0) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.error,
        )
        Button(
            enabled = !busy,
            onClick = { if (remaining > 0) confirmReplace = true else viewModel.generateBackupCodes() },
            modifier = Modifier.fillMaxWidth(),
        ) { Text(if (remaining > 0) "Generate new codes" else "Generate ${com.patronhubdevs.phspm.security.RecoveryCodes.COUNT} backup codes") }
    }
    if (confirmReplace) {
        androidx.compose.material3.AlertDialog(
            onDismissRequest = { confirmReplace = false },
            title = { Text("Replace backup codes?") },
            text = { Text("The current codes stop working immediately. Make sure you can save the new ones.") },
            confirmButton = { TextButton(onClick = { confirmReplace = false; viewModel.generateBackupCodes() }) { Text("Replace") } },
            dismissButton = { TextButton(onClick = { confirmReplace = false }) { Text("Cancel") } },
        )
    }
}

/** One-time (per app run) reminder on the dashboard when the open vault has no backup codes yet. */
@Composable
fun BackupCodesPrompt(viewModel: MainViewModel, session: SessionState.Unlocked) {
    val codes by viewModel.freshBackupCodes.collectAsState()
    var hidden by remember(session.record.localId) { mutableStateOf(false) }
    if (hidden || codes != null || !viewModel.backupPromptNeeded(session.record)) return
    androidx.compose.material3.AlertDialog(
        onDismissRequest = { viewModel.dismissBackupPrompt(session.record); hidden = true },
        title = { Text("Create backup codes?") },
        text = {
            Text(
                "This vault has no backup codes. If you forget the master password, nothing can open it. " +
                    "Create ${com.patronhubdevs.phspm.security.RecoveryCodes.COUNT} backup codes now and keep them somewhere safe.",
            )
        },
        confirmButton = { TextButton(onClick = { viewModel.dismissBackupPrompt(session.record); hidden = true; viewModel.generateBackupCodes() }) { Text("Create codes") } },
        dismissButton = { TextButton(onClick = { viewModel.dismissBackupPrompt(session.record); hidden = true }) { Text("Later") } },
    )
}

/** Opens the system screen where a fingerprint / face can be enrolled. Falls back to general security settings. */
fun openBiometricEnrollment(context: android.content.Context) {
    val intents = buildList {
        if (android.os.Build.VERSION.SDK_INT >= 30) {
            add(android.content.Intent(android.provider.Settings.ACTION_BIOMETRIC_ENROLL).putExtra(
                android.provider.Settings.EXTRA_BIOMETRIC_AUTHENTICATORS_ALLOWED,
                androidx.biometric.BiometricManager.Authenticators.BIOMETRIC_STRONG,
            ))
        }
        add(android.content.Intent(android.provider.Settings.ACTION_SECURITY_SETTINGS))
    }
    for (i in intents) {
        try { context.startActivity(i); return } catch (_: Exception) { /* try the next one */ }
    }
}

/** Biometric on/off with an actionable explanation when it cannot be enabled. Used in Settings and in first-run setup. */
@Composable
fun BiometricControls(viewModel: MainViewModel, record: VaultRecord) {
    val busy by viewModel.busy.collectAsState()
    val rev by viewModel.quickUnlockRev.collectAsState()
    val context = LocalContext.current
    // Re-evaluated on every resume-triggering recomposition and whenever quick-unlock state changes.
    val reason = remember(rev, record.biometricEnabled) { viewModel.biometricUnavailableReason() }
    when {
        record.biometricEnabled -> {
            Text("Biometric unlock is on.", color = MaterialTheme.colorScheme.primary)
            OutlinedButton(enabled = !busy, onClick = { viewModel.disableBiometrics() }, modifier = Modifier.fillMaxWidth()) { Text("Turn off biometric unlock") }
        }
        reason == null -> Button(
            enabled = !busy, modifier = Modifier.fillMaxWidth(),
            onClick = { context.findFragmentActivity()?.let { viewModel.enableBiometrics(it) } },
        ) { Text("Enable biometric unlock") }
        else -> {
            Text(reason, color = MaterialTheme.colorScheme.onSurfaceVariant, style = MaterialTheme.typography.bodySmall)
            if (viewModel.biometricNeedsEnrollment()) {
                OutlinedButton(onClick = { openBiometricEnrollment(context) }, modifier = Modifier.fillMaxWidth()) { Text("Add a fingerprint in system settings") }
                Text("Come back afterwards and tap Refresh.", style = MaterialTheme.typography.bodySmall)
                TextButton(onClick = { viewModel.refreshQuickUnlock() }) { Text("Refresh") }
            }
        }
    }
}
