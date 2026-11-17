package com.patronhubdevs.phspm.ui.screens

import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.provider.DocumentsContract
import android.provider.OpenableColumns
import android.provider.Settings as SystemSettings
import android.view.autofill.AutofillManager
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Checkbox
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Slider
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.navigation.NavHostController
import com.patronhubdevs.phspm.MainViewModel
import com.patronhubdevs.phspm.core.GeneratorOptions
import com.patronhubdevs.phspm.core.PassphraseOptions
import com.patronhubdevs.phspm.core.PasswordGenerator
import com.patronhubdevs.phspm.security.SessionState
import com.patronhubdevs.phspm.storage.ThemeMode
import com.patronhubdevs.phspm.storage.VaultRecord
import com.patronhubdevs.phspm.ui.Gap
import com.patronhubdevs.phspm.ui.LabeledValue
import com.patronhubdevs.phspm.ui.PlainField
import com.patronhubdevs.phspm.ui.Routes
import com.patronhubdevs.phspm.ui.Screen
import com.patronhubdevs.phspm.ui.SecretField
import com.patronhubdevs.phspm.ui.SectionCard
import com.patronhubdevs.phspm.ui.StrengthMeter
import com.patronhubdevs.phspm.ui.findFragmentActivity
import kotlin.math.roundToInt

@Composable
private fun CheckRow(label: String, checked: Boolean, onChange: (Boolean) -> Unit) {
    Row(verticalAlignment = Alignment.CenterVertically) { Checkbox(checked, onChange); Text(label) }
}

@Composable
private fun <T> Choice(label: String, options: List<Pair<T, String>>, selected: T, onSelect: (T) -> Unit) {
    Text(label, style = MaterialTheme.typography.titleSmall)
    options.forEach { (value, text) ->
        Row(verticalAlignment = Alignment.CenterVertically) {
            RadioButton(selected = value == selected, onClick = { onSelect(value) })
            Text(text)
        }
    }
}

@Composable
fun GeneratorScreen(viewModel: MainViewModel, onBack: () -> Unit) {
    var passphraseMode by remember { mutableStateOf(false) }
    var options by remember { mutableStateOf(GeneratorOptions()) }
    var phrase by remember { mutableStateOf(PassphraseOptions()) }
    var result by remember { mutableStateOf("") }
    fun regenerate() {
        result = (if (passphraseMode) viewModel.generatePassphrase(phrase) else viewModel.generatePassword(options)) ?: ""
    }
    Screen(title = "Password generator", onBack = onBack) {
        SectionCard {
            Text(result.ifEmpty { "Press Generate" }, style = MaterialTheme.typography.titleLarge, fontFamily = FontFamily.Monospace)
            if (result.isNotEmpty()) StrengthMeter(result)
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(onClick = { regenerate() }) { Text("Generate") }
                OutlinedButton(enabled = result.isNotEmpty(), onClick = { viewModel.copySecret(result, "Generated password") }) { Text("Copy") }
            }
        }
        Row(verticalAlignment = Alignment.CenterVertically) {
            Switch(checked = passphraseMode, onCheckedChange = { passphraseMode = it; result = "" })
            Text("  Passphrase (random words)")
        }
        if (!passphraseMode) {
            SectionCard("Password options") {
                Text("Length: ${options.length}")
                Slider(
                    value = options.length.toFloat(),
                    onValueChange = { options = options.copy(length = it.roundToInt()) },
                    valueRange = PasswordGenerator.MIN_LENGTH.toFloat()..64f,
                )
                CheckRow("Uppercase letters (A-Z)", options.uppercase) { options = options.copy(uppercase = it) }
                CheckRow("Lowercase letters (a-z)", options.lowercase) { options = options.copy(lowercase = it) }
                CheckRow("Numbers (0-9)", options.digits) { options = options.copy(digits = it) }
                CheckRow("Special characters", options.symbols) { options = options.copy(symbols = it) }
                PlainField(options.exclude, { options = options.copy(exclude = it) }, "Excluded characters", supportingText = "For example 0O1lI to avoid look-alikes.")
                PlainField(options.custom, { options = options.copy(custom = it) }, "Custom character set (optional)")
                Text(
                    "Up to ${PasswordGenerator.passwordEntropyBits(options).toInt()} bits of entropy from ${PasswordGenerator.alphabet(options).length} possible characters.",
                    style = MaterialTheme.typography.bodySmall,
                )
            }
        } else {
            SectionCard("Passphrase options") {
                Text("Words: ${phrase.words}")
                Slider(
                    value = phrase.words.toFloat(),
                    onValueChange = { phrase = phrase.copy(words = it.roundToInt()) },
                    valueRange = PasswordGenerator.MIN_WORDS.toFloat()..PasswordGenerator.MAX_WORDS.toFloat(),
                    steps = PasswordGenerator.MAX_WORDS - PasswordGenerator.MIN_WORDS - 1,
                )
                PlainField(phrase.separator, { phrase = phrase.copy(separator = it.take(3)) }, "Separator")
                CheckRow("Capitalize each word", phrase.capitalize) { phrase = phrase.copy(capitalize = it) }
                CheckRow("Append a digit", phrase.appendDigit) { phrase = phrase.copy(appendDigit = it) }
                Text("Words come from the EFF large word list (7,776 words, about 12.9 bits per word).", style = MaterialTheme.typography.bodySmall)
            }
        }
        Text("Generated with the system's cryptographic random number generator; characters are chosen without modulo bias.", style = MaterialTheme.typography.bodySmall)
    }
}

/** UI for the single import workflow ([MainViewModel.importPicked]). The picker is owned by PhspmRoot. */
@Composable
fun ImportVaultScreen(viewModel: MainViewModel, onPickFile: () -> Unit, onBack: () -> Unit, onImported: () -> Unit) {
    val busy by viewModel.busy.collectAsState()
    val picked by viewModel.pendingImport.collectAsState()
    val context = LocalContext.current
    var password by remember { mutableStateOf("") }
    Screen(title = "Import vault", onBack = onBack, busy = busy) {
        Text("Choose an encrypted .phvault file and enter its master password. The file is fully verified before anything is stored, and it is added as a new vault: no existing vault is replaced or merged.")
        OutlinedButton(onClick = onPickFile, modifier = Modifier.fillMaxWidth()) {
            Text(if (picked == null) "Choose .phvault file" else "Choose a different file")
        }
        picked?.let { file ->
            val details = remember(file.uri) { describeDocument(context, file.uri) }
            SectionCard("Selected file") {
                Text(details)
                TextButton(onClick = { viewModel.clearPendingImport() }) { Text("Clear selection") }
            }
        }
        SecretField(password, { password = it }, "Master password of that vault")
        Button(
            enabled = !busy && picked != null && password.isNotEmpty(),
            modifier = Modifier.fillMaxWidth(),
            onClick = {
                val chars = password.toCharArray()
                password = ""
                viewModel.importPicked(chars, onImported)
            },
        ) { Text(if (busy) "Verifying and importing…" else "Import") }
        Text("Only PHV files are supported. KeePass/KDBX and plaintext formats are intentionally not supported.", style = MaterialTheme.typography.bodySmall)
    }
}

/** [onExport] receives the suggested file name and opens the system "create document" screen. */
@Composable
fun ExportVaultScreen(viewModel: MainViewModel, session: SessionState.Unlocked, onBack: () -> Unit, onExport: (String) -> Unit) {
    val busy by viewModel.busy.collectAsState()
    val safeName = session.record.name.replace(Regex("[^A-Za-z0-9 _.-]"), "_").trim().ifEmpty { "vault" }
    Screen(title = "Export vault", onBack = onBack, busy = busy) {
        Text("Exports an exact copy of the encrypted vault file. The copy can only be opened with this vault's master password, on this or any other device running PHSPM.")
        SectionCard {
            Text("• The export is always encrypted. There is no plaintext export.")
            Text("• You choose the location; the system file picker asks before replacing an existing file.")
            Text("• After writing, the copy is read back and compared with the vault. If that fails, the partial file is removed and the export is reported as failed.")
            Text("• Biometric unlock is device-bound and is not part of the exported file.")
        }
        Button(enabled = !busy, modifier = Modifier.fillMaxWidth(), onClick = { onExport("$safeName.phvault") }) {
            Text(if (busy) "Exporting…" else "Choose location and export")
        }
    }
}

/** Name, size and modification time of a picked document, so the user can see which export they selected. */
private fun describeDocument(context: Context, uri: Uri): String = try {
    var name = "(unnamed file)"
    var size = -1L
    var modified = 0L
    context.contentResolver.query(uri, null, null, null, null)?.use { cursor ->
        if (cursor.moveToFirst()) {
            val n = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
            val s = cursor.getColumnIndex(OpenableColumns.SIZE)
            val m = cursor.getColumnIndex(DocumentsContract.Document.COLUMN_LAST_MODIFIED)
            if (n >= 0 && !cursor.isNull(n)) name = cursor.getString(n)
            if (s >= 0 && !cursor.isNull(s)) size = cursor.getLong(s)
            if (m >= 0 && !cursor.isNull(m)) modified = cursor.getLong(m)
        }
    }
    val parts = ArrayList<String>()
    parts.add(name)
    if (size >= 0) parts.add("$size bytes")
    if (modified > 0) {
        parts.add("saved " + java.time.Instant.ofEpochMilli(modified).atZone(java.time.ZoneId.systemDefault()).toLocalDateTime().withNano(0).toString().replace('T', ' '))
    }
    parts.joinToString("  ·  ")
} catch (e: Exception) {
    "(file details unavailable)"
}

private fun formatMillis(millis: Long): String =
    java.time.Instant.ofEpochMilli(millis).atZone(java.time.ZoneId.systemDefault()).toLocalDateTime().withNano(0).toString().replace('T', ' ')

private fun autofillEnabled(context: Context): Boolean =
    context.getSystemService(AutofillManager::class.java)?.hasEnabledAutofillServices() == true

@Composable
fun AutofillSetupScreen(onBack: () -> Unit) {
    val context = LocalContext.current
    var enabled by remember { mutableStateOf(autofillEnabled(context)) }
    val launcher = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { enabled = autofillEnabled(context) }
    Screen(title = "Autofill setup", onBack = onBack) {
        SectionCard("Status") {
            Text(
                if (enabled) "PHSPM is the active autofill service." else "PHSPM is not the active autofill service.",
                color = if (enabled) MaterialTheme.colorScheme.tertiary else MaterialTheme.colorScheme.error,
            )
            Button(onClick = {
                try {
                    launcher.launch(Intent(SystemSettings.ACTION_REQUEST_SET_AUTOFILL_SERVICE, Uri.parse("package:${context.packageName}")))
                } catch (e: Exception) {
                    try {
                        context.startActivity(Intent(SystemSettings.ACTION_SETTINGS).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
                    } catch (ignored: Exception) {
                    }
                }
            }) { Text(if (enabled) "Open autofill settings" else "Set PHSPM as autofill service") }
        }
        SectionCard("How it works") {
            Text("1. In a login form, tap the suggestion \"Fill from PHSPM vault\".")
            Text("2. Unlock the vault if it is locked.")
            Text("3. Pick the credential. Only the one you pick is filled; nothing is filled automatically.")
        }
        SectionCard("Matching rules") {
            Text("• Websites are matched by the URL saved in the credential, in browsers PHSPM recognises.")
            Text("• Apps are matched by the Android app id saved in the credential. The first time, pick the credential manually and choose to remember the app.")
            Text("• If nothing matches you can still search the vault; the app or site you are filling into is shown so you can check it.")
        }
        Text("On some devices (including MIUI/HyperOS) the autofill setting is under Settings › Additional settings › Languages & input › Autofill service.", style = MaterialTheme.typography.bodySmall)
    }
}

@Composable
fun SecuritySettingsScreen(viewModel: MainViewModel, session: SessionState.Unlocked, onBack: () -> Unit) {
    val busy by viewModel.busy.collectAsState()
    val settings by viewModel.settings.collectAsState()
    val context = LocalContext.current
    var current by remember { mutableStateOf("") }
    var new by remember { mutableStateOf("") }
    var confirm by remember { mutableStateOf("") }
    Screen(title = "Security settings", onBack = onBack, busy = busy) {
        SectionCard {
            Choice(
                "Lock the vault automatically",
                listOf(0 to "When leaving the app", 30 to "After 30 seconds without interaction", 60 to "After 1 minute", 300 to "After 5 minutes", 900 to "After 15 minutes"),
                settings.autoLockSeconds,
            ) { v -> viewModel.updateSettings { it.copy(autoLockSeconds = v) } }
            Text("The vault also locks whenever the screen turns off.", style = MaterialTheme.typography.bodySmall)
        }
        SectionCard {
            Choice(
                "Clear copied secrets from the clipboard",
                listOf(10 to "After 10 seconds", 30 to "After 30 seconds", 60 to "After 1 minute", 120 to "After 2 minutes"),
                settings.clipboardClearSeconds,
            ) { v -> viewModel.updateSettings { it.copy(clipboardClearSeconds = v) } }
        }
        SectionCard("Biometric unlock") {
            Text("Stores a copy of this vault's key on this device, protected by a hardware-backed key that only a strong biometric can use. Your master password always still works, and is required after you change your fingerprints or face.", style = MaterialTheme.typography.bodySmall)
            if (session.record.biometricEnabled) {
                OutlinedButton(enabled = !busy, onClick = { viewModel.disableBiometrics() }) { Text("Turn off biometric unlock") }
            } else if (viewModel.biometricsAvailable) {
                Button(enabled = !busy, onClick = { context.findFragmentActivity()?.let { viewModel.enableBiometrics(it) } }) { Text("Enable biometric unlock") }
            } else {
                Text("No strong (class 3) biometric is enrolled on this device.", color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
        SectionCard("Change master password") {
            Text("Re-encrypts the vault with a new key, salt and freshly measured Argon2id settings. Biometric unlock is turned off and can be enabled again afterwards. Older exported copies still open with the old password.", style = MaterialTheme.typography.bodySmall)
            SecretField(current, { current = it }, "Current master password")
            SecretField(new, { new = it }, "New master password")
            if (new.isNotEmpty()) StrengthMeter(new)
            val mismatch = confirm.isNotEmpty() && confirm != new
            SecretField(confirm, { confirm = it }, "Confirm new master password", isError = mismatch, supportingText = if (mismatch) "The passwords do not match." else null)
            Button(
                enabled = !busy && current.isNotEmpty() && new.length >= 8 && new == confirm,
                onClick = {
                    val a = current.toCharArray(); val b = new.toCharArray()
                    current = ""; new = ""; confirm = ""
                    viewModel.changeMasterPassword(a, b) {}
                },
            ) { Text(if (busy) "Working…" else "Change master password") }
        }
        Gap(24)
    }
}

@Composable
fun AppSettingsScreen(viewModel: MainViewModel, session: SessionState.Unlocked, nav: NavHostController) {
    val busy by viewModel.busy.collectAsState()
    val settings by viewModel.settings.collectAsState()
    var name by remember(session.record.localId) { mutableStateOf(session.document.name) }
    val vaults by viewModel.vaults.collectAsState()
    var removing by remember { mutableStateOf<VaultRecord?>(null) }
    Screen(title = "Settings", onBack = { nav.popBackStack() }, busy = busy) {
        SectionCard {
            Choice("Theme", listOf(ThemeMode.SYSTEM to "Follow system", ThemeMode.LIGHT to "Light", ThemeMode.DARK to "Dark"), settings.themeMode) { v ->
                viewModel.updateSettings { it.copy(themeMode = v) }
            }
        }
        SectionCard("Current vault") {
            PlainField(name, { name = it.take(60) }, "Vault name")
            OutlinedButton(enabled = !busy && name.isNotBlank() && name.trim() != session.document.name, onClick = { viewModel.renameVault(name) }) { Text("Rename") }
            LabeledValue("Format", "PHV version ${session.document.formatVersion}, schema ${session.document.schemaVersion}")
            LabeledValue("Credentials", "${session.document.entries.size} in ${session.document.groups.size} group(s)")
            LabeledValue("Vault id", session.document.id.toString())
            LabeledValue("Local id", session.record.localId)
        }
        SectionCard("Vault management") {
            Text("Registered vaults", style = MaterialTheme.typography.titleSmall)
            (vaults ?: emptyList()).forEach { v ->
                val current = v.localId == session.record.localId
                Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text(v.name + if (current) "  (open)" else "", style = MaterialTheme.typography.bodyLarge)
                        Text("Added " + formatMillis(v.createdAt) + "  ·  id " + v.localId.take(8), style = MaterialTheme.typography.bodySmall)
                    }
                    if (!current) TextButton(enabled = !busy, onClick = { viewModel.switchTo(v.localId) }) { Text("Switch") }
                    TextButton(enabled = !busy, onClick = { removing = v }) { Text("Remove", color = MaterialTheme.colorScheme.error) }
                }
            }
            HorizontalDivider()
            TextButton(onClick = { nav.navigate(Routes.IMPORT) }) { Text("Import vault") }
            TextButton(onClick = { nav.navigate(Routes.EXPORT) }) { Text("Export vault") }
            TextButton(onClick = { nav.navigate(Routes.CREATE_VAULT) }) { Text("Create another vault") }
            TextButton(onClick = { viewModel.lock() }) { Text("Lock") }
        }
        SectionCard("More") {
            TextButton(onClick = { nav.navigate(Routes.SECURITY) }) { Text("Security settings") }
            TextButton(onClick = { nav.navigate(Routes.AUTOFILL) }) { Text("Autofill setup") }
            TextButton(onClick = { nav.navigate(Routes.ABOUT) }) { Text("About") }
        }
    }
    removing?.let { v ->
        AlertDialog(
            onDismissRequest = { removing = null },
            title = { Text("Remove \"${v.name}\" (id ${v.localId.take(8)})?") },
            text = { Text("The encrypted vault file is deleted from this app's storage. Copies you exported elsewhere are not affected. If you have no exported copy, the credentials are gone.") },
            confirmButton = { TextButton(onClick = { removing = null; viewModel.removeVault(v) {} }) { Text("Remove vault") } },
            dismissButton = { TextButton(onClick = { removing = null }) { Text("Cancel") } },
        )
    }
}

@Composable
fun AboutScreen(onBack: () -> Unit) {
    Screen(title = "About", onBack = onBack) {
        SectionCard("PatronHubDevs Secured Password Manager") {
            Text("Version 1.0.0 · PHSPM")
            Text("Vault format: PatronHubDevs Vault (PHV) version 1, file extension .phvault")
            Text("Offline only: the app requests no internet permission and contains no advertising, analytics or telemetry code.")
        }
        SectionCard("Cryptography") {
            Text("• Argon2id (version 1.3) derives the key-encryption key from the master password")
            Text("• AES-256-GCM encrypts the vault and authenticates the whole file header")
            Text("• HKDF-SHA-256 separates keys by purpose")
            Text("The PHV file format is PatronHubDevs' own; the algorithms are public standards, implemented by Bouncy Castle and the Android platform.")
        }
        SectionCard("What this app cannot protect against") {
            Text("• A weak or reused master password")
            Text("• Malware, a rooted or otherwise compromised device, or someone using the phone while the vault is unlocked")
            Text("• Secrets remaining in device memory for some time after locking: Android does not allow apps to guarantee that memory is erased")
            Text("• Copies of deleted data remaining on flash storage or in older exported files")
            Text("• A forgotten master password: there is no reset and no recovery")
            Text("This app has not been independently audited and holds no security certification.", color = MaterialTheme.colorScheme.error)
        }
        SectionCard("Third-party components") {
            Text("Bouncy Castle (MIT-style licence) · AndroidX and Jetpack Compose (Apache 2.0) · Kotlin (Apache 2.0) · EFF large word list (CC BY 3.0 US)")
        }
    }
}
