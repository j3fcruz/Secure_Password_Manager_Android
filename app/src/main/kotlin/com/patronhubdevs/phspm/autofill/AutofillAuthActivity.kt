package com.patronhubdevs.phspm.autofill

import android.app.Activity
import android.app.assist.AssistStructure
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.service.autofill.Dataset
import android.view.WindowManager
import android.view.autofill.AutofillManager
import android.view.autofill.AutofillValue
import android.widget.RemoteViews
import androidx.activity.compose.setContent
import androidx.activity.viewModels
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.material3.Button
import androidx.compose.material3.Checkbox
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.fragment.app.FragmentActivity
import com.patronhubdevs.phspm.MainViewModel
import com.patronhubdevs.phspm.R
import com.patronhubdevs.phspm.container
import com.patronhubdevs.phspm.data.AutofillMatcher
import com.patronhubdevs.phspm.data.Entry
import com.patronhubdevs.phspm.data.SearchFilter
import com.patronhubdevs.phspm.data.UrlUtil
import com.patronhubdevs.phspm.data.VaultOps
import com.patronhubdevs.phspm.security.SessionState
import com.patronhubdevs.phspm.storage.VaultRecord
import com.patronhubdevs.phspm.ui.PlainField
import com.patronhubdevs.phspm.ui.Screen
import com.patronhubdevs.phspm.ui.SecretField
import com.patronhubdevs.phspm.ui.SectionCard
import com.patronhubdevs.phspm.ui.theme.PhspmTheme
import kotlinx.coroutines.launch

/**
 * Opened when the user taps the PHSPM suggestion in another app. Unlocks the vault if necessary, shows the
 * credentials that match the requesting site or app, and returns exactly the one the user taps.
 */
class AutofillAuthActivity : FragmentActivity() {
    private val viewModel: MainViewModel by viewModels()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        val structure: AssistStructure? = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            intent.getParcelableExtra(AutofillManager.EXTRA_ASSIST_STRUCTURE, AssistStructure::class.java)
        } else {
            @Suppress("DEPRECATION")
            intent.getParcelableExtra(AutofillManager.EXTRA_ASSIST_STRUCTURE)
        }
        val form = try {
            structure?.let { StructureParser.parse(it) }
        } catch (e: RuntimeException) {
            null
        }
        if (form == null || !form.isFillable || form.packageName == packageName) {
            setResult(Activity.RESULT_CANCELED)
            finish()
            return
        }
        setContent {
            val settings by viewModel.settings.collectAsState()
            PhspmTheme(settings.themeMode) {
                AutofillPicker(viewModel, form, onCancel = { setResult(Activity.RESULT_CANCELED); finish() }, onPick = { entry, remember -> deliver(form, entry, remember) })
            }
        }
    }

    private fun deliver(form: ParsedForm, entry: Entry, rememberApp: Boolean) {
        val presentation = RemoteViews(packageName, R.layout.autofill_item).apply {
            setTextViewText(R.id.autofill_text, entry.title.ifBlank { "PHSPM" })
        }
        @Suppress("DEPRECATION")
        val builder = Dataset.Builder(presentation)
        var any = false
        val login = entry.username.ifEmpty { entry.email }
        form.usernameId?.let { if (login.isNotEmpty()) { builder.setValue(it, AutofillValue.forText(login)); any = true } }
        form.passwordId?.let { if (entry.password.isNotEmpty()) { builder.setValue(it, AutofillValue.forText(entry.password)); any = true } }
        if (!any) {
            viewModel.showMessage("That credential has nothing to fill into this form.")
            return
        }
        val result = Intent().putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, builder.build())
        val remember = rememberApp && form.trustedWebDomain == null && form.insecureWebDomain == null &&
            form.packageName !in entry.androidPackages
        if (!remember) {
            setResult(Activity.RESULT_OK, result)
            finish()
            return
        }
        // Remembering the app is a convenience, but it must be saved before the vault can auto-lock (leaving the
        // app locks at once), so the result is returned only after the write finished. It runs on the application
        // scope so it survives this activity; a failure never blocks the fill.
        val updated = entry.copy(androidPackages = entry.androidPackages + form.packageName)
        container.scope.launch {
            try {
                container.session.mutate { doc -> VaultOps.upsertEntry(doc, updated, System.currentTimeMillis()) }
            } catch (e: Exception) {
                // ignored: the fill does not depend on it
            }
            runOnUiThread {
                setResult(Activity.RESULT_OK, result)
                finish()
            }
        }
    }

    override fun onStart() {
        super.onStart()
        container.autoLock.onActivityStarted()
    }

    override fun onStop() {
        super.onStop()
        if (!isChangingConfigurations) container.autoLock.onActivityStopped()
    }

    override fun onUserInteraction() {
        super.onUserInteraction()
        container.autoLock.onUserInteraction()
    }
}

@Composable
private fun AutofillPicker(viewModel: MainViewModel, form: ParsedForm, onCancel: () -> Unit, onPick: (Entry, Boolean) -> Unit) {
    val session by viewModel.session.collectAsState()
    val vaults by viewModel.vaults.collectAsState()
    val busy by viewModel.busy.collectAsState()
    val message by viewModel.message.collectAsState()
    val target = form.trustedWebDomain ?: form.insecureWebDomain ?: form.packageName

    Screen(title = "Fill from PHSPM", onBack = onCancel, busy = busy) {
        SectionCard("Filling into") {
            Text(target, style = MaterialTheme.typography.titleMedium)
            Text(
                if (form.trustedWebDomain != null || form.insecureWebDomain != null) "Website shown in ${form.packageName}" else "Android app",
                style = MaterialTheme.typography.bodySmall,
            )
            form.insecureWebDomain?.let {
                Text("\"$it\" is open over plain http, so anything you fill can be read or altered on the network. Credentials are not suggested automatically. Fill only if you accept that risk.", color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
            }
            form.unverifiedWebDomain?.let {
                Text("This app claims to show \"$it\". PHSPM cannot verify that, so website credentials are not suggested automatically.", color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
            }
        }
        message?.let { Text(it, color = MaterialTheme.colorScheme.error) }

        when (val state = session) {
            is SessionState.Locked -> UnlockPanel(viewModel, vaults ?: emptyList(), busy)
            is SessionState.Unlocked -> {
                val doc = state.document
                val matches = remember(doc) { AutofillMatcher.match(doc, form.trustedWebDomain, form.packageName) }
                var query by remember { mutableStateOf("") }
                var rememberApp by remember { mutableStateOf(true) }
                var showAll by remember { mutableStateOf(matches.isEmpty()) }
                if (matches.isNotEmpty()) {
                    Text("Matching credentials", style = MaterialTheme.typography.titleSmall)
                    matches.forEach { e -> PickRow(e) { onPick(e, false) } }
                    if (!showAll) OutlinedButton(onClick = { showAll = true }) { Text("Choose a different credential") }
                } else {
                    Text("No saved credential matches. Search the vault and check carefully that you are filling into the right place.")
                }
                if (showAll) {
                    PlainField(query, { query = it }, "Search vault \"${doc.name}\"")
                    if (form.trustedWebDomain == null && form.insecureWebDomain == null) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Checkbox(rememberApp, { rememberApp = it })
                            Text("Remember this app for the credential I pick")
                        }
                    }
                    val results = remember(doc, query) { VaultOps.search(doc, SearchFilter(query), System.currentTimeMillis()).take(50) }
                    results.forEach { e -> PickRow(e) { onPick(e, rememberApp) } }
                }
            }
        }
    }
}

@Composable
private fun PickRow(entry: Entry, onClick: () -> Unit) {
    SectionCard {
        Column(Modifier.fillMaxWidth().clickable(onClick = onClick)) {
            Text(entry.title.ifBlank { "(untitled)" }, style = MaterialTheme.typography.titleMedium)
            Text(
                listOf(entry.username.ifEmpty { entry.email }, UrlUtil.host(entry.url) ?: "").filter { it.isNotEmpty() }.joinToString("  ·  "),
                style = MaterialTheme.typography.bodySmall,
            )
        }
    }
}

@Composable
private fun UnlockPanel(viewModel: MainViewModel, vaults: List<VaultRecord>, busy: Boolean) {
    if (vaults.isEmpty()) {
        Text("There is no vault on this device yet. Open PHSPM to create one.")
        return
    }
    // Start on the vault opened most recently, not on whichever happens to be listed first.
    var index by remember(vaults) { mutableStateOf(vaults.indices.maxByOrNull { vaults[it].lastOpenedAt } ?: 0) }
    val record = vaults[index.coerceIn(0, vaults.size - 1)]
    var password by remember { mutableStateOf("") }
    val activity = androidx.compose.ui.platform.LocalContext.current as? FragmentActivity
    Text("Vault: ${record.name}", style = MaterialTheme.typography.titleMedium)
    if (vaults.size > 1) OutlinedButton(onClick = { index = (index + 1) % vaults.size; password = "" }) { Text("Use another vault") }
    SecretField(password, { password = it }, "Master password")
    Button(
        enabled = !busy && password.isNotEmpty(),
        modifier = Modifier.fillMaxWidth(),
        onClick = {
            val chars = password.toCharArray()
            password = ""
            viewModel.unlock(record, chars) {}
        },
    ) { Text(if (busy) "Unlocking…" else "Unlock") }
    com.patronhubdevs.phspm.ui.screens.PinUnlockBlock(viewModel, record) {}
    if (record.biometricEnabled && activity != null) {
        OutlinedButton(enabled = !busy, modifier = Modifier.fillMaxWidth(), onClick = { viewModel.unlockWithBiometrics(activity, record) {} }) {
            Text("Unlock with biometrics")
        }
    }
}
