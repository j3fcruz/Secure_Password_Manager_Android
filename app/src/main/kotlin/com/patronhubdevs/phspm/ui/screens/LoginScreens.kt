@file:OptIn(ExperimentalMaterial3Api::class)

package com.patronhubdevs.phspm.ui.screens

import android.view.WindowManager
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.ArrowDropDown
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material3.Button
import androidx.compose.material3.Checkbox
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.luminance
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import com.patronhubdevs.phspm.MainViewModel
import com.patronhubdevs.phspm.R
import com.patronhubdevs.phspm.security.RecoveryCodes
import com.patronhubdevs.phspm.storage.VaultRecord
import com.patronhubdevs.phspm.ui.Gap
import com.patronhubdevs.phspm.ui.KeyFileSection
import com.patronhubdevs.phspm.ui.PlainField
import com.patronhubdevs.phspm.ui.Screen
import com.patronhubdevs.phspm.ui.SecretField
import com.patronhubdevs.phspm.ui.SectionCard
import com.patronhubdevs.phspm.ui.StrengthMeter
import com.patronhubdevs.phspm.ui.findFragmentActivity

private fun addedLabel(record: VaultRecord): String =
    java.time.Instant.ofEpochMilli(record.createdAt).atZone(java.time.ZoneId.systemDefault()).toLocalDate().toString()

/**
 * Locked-app entry screen. Deliberately has no way to create or import a vault: those are offered on the first-run
 * screen (no vault yet) and in Settings once unlocked.
 */
@Composable
fun UnlockScreen(
    viewModel: MainViewModel,
    vaults: List<VaultRecord>,
    onUnlocked: () -> Unit,
    onChooseKeyFile: () -> Unit,
    onForgot: (String) -> Unit,
) {
    val busy by viewModel.busy.collectAsState()
    val context = LocalContext.current
    val preferred by viewModel.preferredVault.collectAsState()
    val settings by viewModel.settings.collectAsState()
    var selectedId by remember(preferred) {
        mutableStateOf(
            preferred?.takeIf { id -> vaults.any { it.localId == id } }
                ?: settings.lastVaultId.takeIf { settings.rememberVault && vaults.any { v -> v.localId == it } }
                ?: vaults.first().localId,
        )
    }
    val selected = vaults.firstOrNull { it.localId == selectedId } ?: vaults.first()
    var password by remember { mutableStateOf("") }
    var visible by remember { mutableStateOf(false) }
    var menuOpen by remember { mutableStateOf(false) }
    val keyFiles by viewModel.keyFiles.collectAsState()
    val keyFile = keyFiles[MainViewModel.KeyFilePurpose.UNLOCK]
    val quickRev by viewModel.quickUnlockRev.collectAsState()
    val quickAllowed = remember(quickRev, selected.localId) { viewModel.quickUnlockAllowed(selected) }
    LaunchedEffect(selected.localId, selected.keyFileUri) { viewModel.selectRememberedKeyFile(selected) }
    val fieldShape = RoundedCornerShape(12.dp)

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(context.getString(R.string.login_title), maxLines = 1) },
                navigationIcon = {
                    IconButton(onClick = { context.findFragmentActivity()?.finish() }) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Close app")
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = MaterialTheme.colorScheme.surface,
                    titleContentColor = MaterialTheme.colorScheme.onSurface,
                ),
            )
        },
        containerColor = MaterialTheme.colorScheme.background,
    ) { padding ->
        Column(
            modifier = Modifier.padding(padding).fillMaxSize().verticalScroll(rememberScrollState()).padding(horizontal = 20.dp, vertical = 16.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            // Icon tile as in the reference: soft blue tile in light mode, deep navy tile in dark mode.
            val dark = MaterialTheme.colorScheme.background.luminance() < 0.5f
            Box(
                modifier = Modifier.size(112.dp).clip(RoundedCornerShape(28.dp))
                    .background(if (dark) Color(0xFF111C38) else Color(0xFFDDEBFF))
                    .border(1.5.dp, if (dark) Color(0xFF2A3F73) else Color(0xFFC4D8F5), RoundedCornerShape(28.dp)),
                contentAlignment = Alignment.Center,
            ) {
                Image(painter = painterResource(R.drawable.ic_login_shield), contentDescription = "PHSPM", modifier = Modifier.size(76.dp))
            }
            Text("Unlock Vault", style = MaterialTheme.typography.headlineMedium, fontWeight = FontWeight.Bold)
            Text(
                "Enter your master password to open your local vault.",
                style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant, textAlign = TextAlign.Center,
            )
            Gap(4)

            // Vault selector
            Box(Modifier.fillMaxWidth()) {
                Surface(
                    shape = fieldShape,
                    color = MaterialTheme.colorScheme.surface,
                    border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.5f)),
                    modifier = Modifier.fillMaxWidth().height(54.dp).clickable(enabled = vaults.size > 1) { menuOpen = true },
                ) {
                    Row(Modifier.padding(horizontal = 16.dp), verticalAlignment = Alignment.CenterVertically) {
                        Text("Local Vault: ${selected.name}", Modifier.weight(1f), maxLines = 1, style = MaterialTheme.typography.bodyLarge)
                        Icon(Icons.Filled.ArrowDropDown, contentDescription = if (vaults.size > 1) "Switch vault" else null)
                    }
                }
                DropdownMenu(expanded = menuOpen, onDismissRequest = { menuOpen = false }) {
                    vaults.forEach { v ->
                        DropdownMenuItem(
                            text = { Text(v.name + "  ·  added " + addedLabel(v)) },
                            onClick = { selectedId = v.localId; password = ""; menuOpen = false },
                        )
                    }
                }
            }

            // Master password
            OutlinedTextField(
                value = password,
                onValueChange = { password = it },
                label = { Text("Master Password") },
                singleLine = true,
                shape = fieldShape,
                leadingIcon = { Icon(Icons.Filled.Lock, contentDescription = null) },
                trailingIcon = {
                    IconButton(onClick = { visible = !visible }) {
                        Icon(
                            painterResource(if (visible) R.drawable.ic_eye_off else R.drawable.ic_eye),
                            contentDescription = if (visible) "Hide password" else "Show password",
                        )
                    }
                },
                visualTransformation = if (visible) VisualTransformation.None else PasswordVisualTransformation(),
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                modifier = Modifier.fillMaxWidth(),
            )

            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                Checkbox(checked = settings.rememberVault, onCheckedChange = { on -> viewModel.updateSettings { it.copy(rememberVault = on) } })
                Text("Remember vault selection", style = MaterialTheme.typography.bodyMedium, modifier = Modifier.weight(1f))
                TextButton(onClick = { onForgot(selected.localId) }) {
                    Text("Forgot Master Password?", fontWeight = FontWeight.SemiBold)
                }
            }

            if (selected.requiresKeyFile) {
                KeyFileSection(
                    picked = keyFile,
                    title = "Key file",
                    explanation = "This vault needs its key file as well as the master password.",
                    onChoose = onChooseKeyFile,
                )
            }

            Button(
                onClick = {
                    val chars = password.toCharArray()
                    password = ""
                    viewModel.unlock(selected, chars, onUnlocked)
                },
                enabled = !busy && password.isNotEmpty() && (!selected.requiresKeyFile || keyFile != null),
                shape = fieldShape,
                modifier = Modifier.fillMaxWidth().height(54.dp),
            ) {
                Icon(Icons.Filled.Lock, contentDescription = null, modifier = Modifier.size(20.dp))
                Text(if (busy) "  Unlocking…" else "  Unlock Vault", style = MaterialTheme.typography.titleMedium)
            }

            if (selected.biometricEnabled && quickAllowed) {
                OutlinedButton(
                    onClick = { context.findFragmentActivity()?.let { viewModel.unlockWithBiometrics(it, selected, onUnlocked) } },
                    enabled = !busy,
                    shape = fieldShape,
                    modifier = Modifier.fillMaxWidth().height(54.dp),
                ) {
                    Icon(painterResource(R.drawable.ic_fingerprint), contentDescription = null, modifier = Modifier.size(22.dp))
                    Text("  Unlock with Biometrics", style = MaterialTheme.typography.titleMedium)
                }
            }

            PinUnlockBlock(viewModel, selected, onUnlocked)

            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                Icon(painterResource(R.drawable.ic_key), contentDescription = null, modifier = Modifier.size(16.dp), tint = MaterialTheme.colorScheme.onSurfaceVariant)
                Text("Offline Vault • Keys and data never leave this device", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            Spacer(Modifier.height(20.dp))
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                Icon(painterResource(R.drawable.ic_shield_check), contentDescription = null, modifier = Modifier.size(16.dp), tint = MaterialTheme.colorScheme.onSurfaceVariant)
                Text("Secured by PatronHubDevs IT Services", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
    }
}

/** Forgot master password: a backup code re-opens the vault, then a new master password is set. */
@Composable
fun ForgotPasswordScreen(viewModel: MainViewModel, vaultId: String, onBack: () -> Unit, onRecovered: () -> Unit) {
    val busy by viewModel.busy.collectAsState()
    val vaults by viewModel.vaults.collectAsState()
    val record = (vaults ?: emptyList()).firstOrNull { it.localId == vaultId }
    var code by remember { mutableStateOf("") }
    var password by remember { mutableStateOf("") }
    var confirm by remember { mutableStateOf("") }
    val mismatch = confirm.isNotEmpty() && confirm != password
    Screen(title = "Forgot master password", onBack = onBack, busy = busy) {
        if (record == null) {
            Text("This vault is no longer on this device.")
            return@Screen
        }
        Text("Vault: ${record.name}", style = MaterialTheme.typography.titleMedium)
        val remaining = viewModel.backupCodesRemaining(record)
        if (remaining == 0) {
            SectionCard("No backup codes on this device") {
                Text(
                    "No backup codes were generated for this vault on this device, so the master password cannot be reset. " +
                        "There is no other recovery: the vault stays encrypted. If you remember the password, go back and unlock normally. " +
                        "To create codes in future: unlock the vault, then Settings > Security settings > Backup codes.",
                )
            }
            return@Screen
        }
        Text(
            "Enter one of your ${RecoveryCodes.COUNT} backup codes and choose a new master password. " +
                "The vault is re-encrypted under the new password, biometric and PIN unlock are turned off, " +
                "and ${RecoveryCodes.COUNT} new backup codes are generated (the old ones stop working).",
        )
        if (record.requiresKeyFile) {
            Text("This vault also requires its key file; it must still be available where you last picked it.", style = MaterialTheme.typography.bodySmall)
        }
        OutlinedTextField(
            value = code,
            onValueChange = { code = it.uppercase().take(24) },
            label = { Text("Backup code") },
            placeholder = { Text("XXXX-XXXX-XXXX-XXXX") },
            singleLine = true,
            textStyle = MaterialTheme.typography.bodyLarge.copy(fontFamily = FontFamily.Monospace),
            keyboardOptions = KeyboardOptions(capitalization = KeyboardCapitalization.Characters, keyboardType = KeyboardType.Ascii),
            modifier = Modifier.fillMaxWidth(),
        )
        SecretField(password, { password = it }, "New master password")
        if (password.isNotEmpty()) StrengthMeter(password)
        SecretField(confirm, { confirm = it }, "Confirm new master password", isError = mismatch, supportingText = if (mismatch) "The passwords do not match." else null)
        Button(
            enabled = !busy && RecoveryCodes.normalize(code) != null && password.length >= 8 && password == confirm,
            onClick = {
                val chars = password.toCharArray()
                val entered = code
                password = ""; confirm = ""; code = ""
                viewModel.recoverWithBackupCode(record, entered, chars, onRecovered)
            },
            modifier = Modifier.fillMaxWidth(),
        ) { Text(if (busy) "Resetting…" else "Reset master password") }
        if (password.isNotEmpty() && password.length < 8) Text("Use at least 8 characters.", color = MaterialTheme.colorScheme.error)
        Gap(16)
    }
}

/**
 * Full-screen display of freshly generated backup codes. Shown exactly once: the codes are not stored anywhere in
 * readable form. The window is marked secure (no screenshots / recents thumbnail) while this is on screen.
 */
@Composable
fun BackupCodesScreen(viewModel: MainViewModel, codes: List<String>, onDone: () -> Unit) {
    val context = LocalContext.current
    var saved by remember { mutableStateOf(false) }
    androidx.activity.compose.BackHandler(enabled = true) { }   // leaving needs the explicit "Done"
    DisposableEffect(Unit) {
        val window = context.findFragmentActivity()?.window
        window?.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        onDispose { window?.clearFlags(WindowManager.LayoutParams.FLAG_SECURE) }
    }
    Surface(Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background) {
        Screen(title = "Your backup codes") {
            Text(
                "Write these ${codes.size} codes down or store them somewhere safe and offline, away from this phone. " +
                    "Each code can reset the master password of this vault on this device. They are shown only once.",
            )
            SectionCard {
                codes.forEachIndexed { i, c ->
                    Text(
                        "${(i + 1).toString().padStart(2, ' ')}.  $c",
                        style = MaterialTheme.typography.titleMedium.copy(fontFamily = FontFamily.Monospace),
                    )
                }
            }
            Text(
                "Anyone with a code and access to this app's data can reset the vault password, so treat the codes like the master password. " +
                    "They do not work on another device or on an exported copy.",
                style = MaterialTheme.typography.bodySmall,
            )
            OutlinedButton(
                onClick = { viewModel.copySecret(codes.joinToString("\n"), "Backup codes") },
                modifier = Modifier.fillMaxWidth(),
            ) { Text("Copy all (clipboard clears automatically)") }
            Row(verticalAlignment = Alignment.CenterVertically) {
                Checkbox(checked = saved, onCheckedChange = { saved = it })
                Text("I have saved these codes", style = MaterialTheme.typography.bodyMedium)
            }
            Button(enabled = saved, onClick = onDone, modifier = Modifier.fillMaxWidth()) { Text("Done") }
            Gap(16)
        }
    }
}
