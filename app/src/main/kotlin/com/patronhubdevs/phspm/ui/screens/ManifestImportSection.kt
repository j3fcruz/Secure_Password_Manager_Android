package com.patronhubdevs.phspm.ui.screens

import android.content.ActivityNotFoundException
import android.content.Context
import android.net.Uri
import android.provider.OpenableColumns
import android.widget.Toast
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import com.patronhubdevs.phspm.about.IntegrityInfo
import com.patronhubdevs.phspm.about.ManifestStore
import com.patronhubdevs.phspm.about.ReleaseManifestCheck
import com.patronhubdevs.phspm.about.ReleaseManifestCheck.Kind
import com.patronhubdevs.phspm.ui.LabeledValue
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone

private class Pending(val manifest: ReleaseManifestCheck.Manifest, val json: String, val fileName: String)

private fun displayName(context: Context, uri: Uri): String = try {
    context.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { c ->
        if (c.moveToFirst()) c.getString(0) else null
    } ?: uri.lastPathSegment ?: "manifest.json"
} catch (_: Exception) {
    "manifest.json"
}

private fun formatTime(millis: Long): String =
    SimpleDateFormat("yyyy-MM-dd HH:mm 'UTC'", Locale.US).apply { timeZone = TimeZone.getTimeZone("UTC") }.format(Date(millis))

@Composable
private fun ManifestFields(m: ReleaseManifestCheck.Manifest) {
    LabeledValue("Publisher", m.str("publisher"))
    LabeledValue("Application name", m.str("applicationName"))
    SelectionContainer { LabeledValue("Package ID", m.str("packageId")) }
    LabeledValue("Version name", m.str("versionName"))
    LabeledValue("Version code", m.num("versionCode").toString())
    LabeledValue("APK file name", m.str("apkFileName"))
    LabeledValue("APK size", "${m.num("apkSizeBytes")} bytes")
    Text("APK SHA-256", style = MaterialTheme.typography.labelMedium)
    SelectionContainer { Text(m.str("apkSha256"), fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall) }
    Text("Signing certificate SHA-256", style = MaterialTheme.typography.labelMedium)
    SelectionContainer { Text(m.str("signingCertSha256"), fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall) }
    LabeledValue("Signature scheme", m.str("signatureScheme"))
    LabeledValue("Release channel", m.str("releaseChannel"))
    LabeledValue("Build timestamp", m.str("buildTimestampUtc"))
    LabeledValue("Manifest schema version", m.schemaVersion.toString())
}

/**
 * Manual release-manifest import for the About screen: system file picker (SAF, no storage permission) → validation →
 * preview with Import / Cancel → private storage → verification of the installed app. An invalid manifest is never
 * stored, a failed replacement keeps the previous one, and authenticity is never claimed (no detached signature support).
 */
@Composable
fun ManifestImportSection(info: IntegrityInfo, onExternalStarted: () -> Unit, onExternalFinished: () -> Unit) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val store = remember { ManifestStore(File(context.filesDir, "integrity")) }
    var state by remember { mutableStateOf<ManifestStore.State?>(null) }
    var pending by remember { mutableStateOf<Pending?>(null) }
    var feedback by remember { mutableStateOf<String?>(null) }
    var feedbackIsError by remember { mutableStateOf(false) }
    var report by remember { mutableStateOf<ReleaseManifestCheck.Report?>(null) }
    var showStored by remember { mutableStateOf(false) }
    var confirmRemove by remember { mutableStateOf(false) }

    LaunchedEffect(Unit) { state = withContext(Dispatchers.IO) { store.load() } }

    fun say(text: String, error: Boolean) { feedback = text; feedbackIsError = error }

    val picker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        onExternalFinished()
        if (uri == null) { say("Import cancelled. Nothing was changed.", false); return@rememberLauncherForActivityResult }
        scope.launch {
            val outcome = withContext(Dispatchers.IO) {
                try {
                    val bytes = context.contentResolver.openInputStream(uri)?.use { input ->
                        val buf = ByteArray(ReleaseManifestCheck.MAX_BYTES + 1)
                        var n = 0
                        while (n < buf.size) { val r = input.read(buf, n, buf.size - n); if (r < 0) break; n += r }
                        buf.copyOf(n)
                    }
                    if (bytes == null) null else Triple(String(bytes, Charsets.UTF_8), displayName(context, uri), true)
                } catch (e: Exception) {
                    null
                }
            }
            if (outcome == null) { say("INVALID RELEASE MANIFEST — the file could not be read.", true); return@launch }
            when (val parsed = ReleaseManifestCheck.parse(outcome.first)) {
                is ReleaseManifestCheck.Parsed.Invalid -> { pending = null; say("INVALID RELEASE MANIFEST — ${parsed.reason}", true) }
                is ReleaseManifestCheck.Parsed.Ok -> { pending = Pending(parsed.manifest, outcome.first, outcome.second); say("Manifest read. Review the preview, then Import or Cancel.", false) }
            }
        }
    }

    fun launchPicker() {
        try {
            onExternalStarted()
            picker.launch(arrayOf("application/json", "text/json", "text/plain", "application/octet-stream"))
        } catch (e: ActivityNotFoundException) {
            onExternalFinished()
            Toast.makeText(context, "No file picker is available on this device.", Toast.LENGTH_LONG).show()
        }
    }

    val current = state
    val stored = (current as? ManifestStore.State.Present)?.stored
    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
        Text("Release manifest", style = MaterialTheme.typography.titleSmall)
        val statusLine = when (current) {
            null -> "Checking stored manifest…"
            ManifestStore.State.None -> "MANIFEST NOT IMPORTED"
            is ManifestStore.State.Corrupted -> "INVALID RELEASE MANIFEST — stored copy unusable (${current.reason})"
            is ManifestStore.State.Present -> "MANIFEST IMPORTED — ${current.stored.fileName}, ${formatTime(current.stored.importedAtMillis)}" +
                if (ReleaseManifestCheck.isCompatible(current.stored.manifest, info)) "" else " — INCOMPATIBLE with this application"
        }
        Text(statusLine, style = MaterialTheme.typography.labelLarge, color = if (current is ManifestStore.State.Present && ReleaseManifestCheck.isCompatible(current.stored.manifest, info)) MaterialTheme.colorScheme.tertiary else MaterialTheme.colorScheme.error)
        Text("MANIFEST AUTHENTICITY NOT VERIFIED", style = MaterialTheme.typography.labelLarge, color = MaterialTheme.colorScheme.error)
        Text(
            "Importing a JSON file does not automatically prove that the file was issued by PatronHubDevs. Get the manifest from an official PatronHubDevs channel, not from where you got the APK.",
            style = MaterialTheme.typography.bodySmall,
        )
        feedback?.let { Text(it, color = if (feedbackIsError) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurface, style = MaterialTheme.typography.bodySmall) }

        pending?.let { p ->
            Text("Manifest preview", style = MaterialTheme.typography.titleSmall)
            ManifestFields(p.manifest)
            if (!ReleaseManifestCheck.isCompatible(p.manifest, info)) {
                Text("INCOMPATIBLE: this manifest is for ${p.manifest.str("packageId")}, not for this application. It can be imported for inspection but will never verify this app.", color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
            }
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(onClick = {
                    scope.launch {
                        when (val r = withContext(Dispatchers.IO) { store.save(p.json, p.fileName) }) {
                            is ManifestStore.SaveResult.Saved -> {
                                state = ManifestStore.State.Present(r.stored); pending = null; report = null; showStored = false
                                say("Manifest imported: ${p.fileName}", false)
                            }
                            is ManifestStore.SaveResult.Rejected -> say("INVALID RELEASE MANIFEST — ${r.reason} The previous manifest was kept.", true)
                        }
                    }
                }) { Text("Import") }
                OutlinedButton(onClick = { pending = null; say("Import cancelled. Nothing was changed.", false) }) { Text("Cancel") }
            }
        }

        if (pending == null) {
            Button(modifier = Modifier.fillMaxWidth(), onClick = { launchPicker() }) { Text(if (stored == null) "IMPORT RELEASE MANIFEST" else "Replace manifest") }
        }

        if (stored != null && pending == null) {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(onClick = { report = ReleaseManifestCheck.verify(stored.manifest, info) }) { Text("Verify installed application") }
            }
            Row {
                TextButton(onClick = { showStored = !showStored }) { Text(if (showStored) "Hide imported manifest" else "View imported manifest") }
                TextButton(onClick = { confirmRemove = true }) { Text("Remove manifest") }
            }
            if (showStored) ManifestFields(stored.manifest)
        }
        if (current is ManifestStore.State.Corrupted) {
            TextButton(onClick = { confirmRemove = true }) { Text("Remove damaged manifest") }
        }

        report?.let { r ->
            Text(r.overall.label, style = MaterialTheme.typography.titleSmall, color = if (r.overall.isVerified) MaterialTheme.colorScheme.tertiary else MaterialTheme.colorScheme.error)
            r.checks.forEach { c ->
                val mark = when (c.kind) { Kind.PASS -> "✔"; Kind.FAIL -> "✘"; Kind.NOT_PERFORMED -> "?" }
                Text("$mark ${c.label}" + if (c.detail.isNotEmpty()) " — ${c.detail}" else "", style = MaterialTheme.typography.bodySmall)
            }
            r.notes.forEach { Text(it, style = MaterialTheme.typography.bodySmall) }
            Text("This compares the installed app with the manifest you imported; it does not prove the manifest itself is authentic.", style = MaterialTheme.typography.bodySmall)
        }
    }

    if (confirmRemove) {
        AlertDialog(
            onDismissRequest = { confirmRemove = false },
            title = { Text("Remove imported manifest?") },
            text = { Text("Only PHSPM's private copy is deleted. Your original file is not touched.") },
            confirmButton = {
                TextButton(onClick = {
                    confirmRemove = false
                    scope.launch {
                        val ok = withContext(Dispatchers.IO) { store.remove() }
                        if (ok) { state = ManifestStore.State.None; report = null; showStored = false; say("Manifest removed.", false) } else say("The manifest could not be removed.", true)
                    }
                }) { Text("Remove") }
            },
            dismissButton = { TextButton(onClick = { confirmRemove = false }) { Text("Keep") } },
        )
    }
}
