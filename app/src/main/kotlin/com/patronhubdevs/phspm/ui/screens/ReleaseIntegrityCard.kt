package com.patronhubdevs.phspm.ui.screens

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.widget.Toast
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import com.patronhubdevs.phspm.about.IntegrityInfo
import com.patronhubdevs.phspm.about.PublisherIdentity
import com.patronhubdevs.phspm.about.ReleaseIntegrity
import com.patronhubdevs.phspm.about.collectIntegrity
import com.patronhubdevs.phspm.ui.LabeledValue
import com.patronhubdevs.phspm.ui.SectionCard
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

private fun copyPlain(context: Context, label: String, value: String) {
    val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
    cm.setPrimaryClip(ClipData.newPlainText(label, value))
    Toast.makeText(context, "$label copied", Toast.LENGTH_SHORT).show()
}

/** "PatronHubDevs Release Integrity": values computed on this device; never claims verification by itself. */
@Composable
fun ReleaseIntegrityCard(
    appName: String,
    versionName: String,
    buildNumber: Long,
    onExternalStarted: () -> Unit = {},
    onExternalFinished: () -> Unit = {},
) {
    val context = LocalContext.current
    var info by remember { mutableStateOf<IntegrityInfo?>(null) }
    LaunchedEffect(Unit) { info = withContext(Dispatchers.IO) { collectIntegrity(context) } }
    var showDetails by remember { mutableStateOf(false) }
    var showHowTo by remember { mutableStateOf(false) }

    SectionCard("PatronHubDevs Release Integrity") {
        val i = info
        LabeledValue("Publisher", PublisherIdentity.NAME)
        LabeledValue("Application", appName)
        LabeledValue("Version name", versionName)
        LabeledValue("Version code", buildNumber.toString())
        if (i == null) {
            Text("Reading the installed package…", style = MaterialTheme.typography.bodySmall)
            return@SectionCard
        }
        SelectionContainer { LabeledValue("Package ID", i.packageId) }
        LabeledValue("Build date (UTC)", i.buildDateUtc)
        LabeledValue("Signature scheme", i.signatureScheme ?: "Not detected")
        LabeledValue("Release channel", i.releaseChannel)
        val apk = i.apkSha256
        val cert = i.certSha256
        Text("APK SHA-256 (computed on this device)", style = MaterialTheme.typography.labelMedium)
        SelectionContainer { Text(apk?.let { ReleaseIntegrity.group(it) } ?: "Unavailable", fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall) }
        Text("Signing certificate SHA-256", style = MaterialTheme.typography.labelMedium)
        SelectionContainer { Text(cert?.let { ReleaseIntegrity.group(it) } ?: "Unavailable", fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall) }
        val status = i.status
        ManifestImportSection(i, onExternalStarted, onExternalFinished)
        Text("Signer check: ${status.label}", color = if (status.isOfficialMatch) MaterialTheme.colorScheme.tertiary else MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
        if (i.splitApks) Text("This install uses split APKs; the checksum covers the base APK only.", style = MaterialTheme.typography.bodySmall)
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedButton(enabled = apk != null, onClick = { copyPlain(context, "SHA-256", ReleaseIntegrity.normalizeSha256(apk)!!) }) { Text("Copy SHA-256") }
            OutlinedButton(enabled = cert != null, onClick = { copyPlain(context, "Signing fingerprint", ReleaseIntegrity.colonForm(cert!!)) }) { Text("Copy fingerprint") }
        }
        Row {
            TextButton(onClick = { showDetails = !showDetails }) { Text(if (showDetails) "Hide release information" else "View release information") }
            TextButton(onClick = { showHowTo = !showHowTo }) { Text(if (showHowTo) "Hide instructions" else "Verification instructions") }
        }
        if (showDetails) {
            LabeledValue("APK file", i.apkFileName ?: "Unavailable")
            LabeledValue("Build type", if (i.debuggable) "Debug" else "Release")
            LabeledValue("Integrity information", "Computed on this device from the installed package")
            LabeledValue("Official certificate configured", if (ReleaseIntegrity.normalizeSha256(i.officialCertSha256) != null) "Yes" else "No")
        }
        if (showHowTo) {
            Text(ReleaseIntegrity.VERIFY_INSTRUCTIONS, style = MaterialTheme.typography.bodySmall)
        }
    }
}
