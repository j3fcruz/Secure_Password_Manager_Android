package com.patronhubdevs.phspm.ui.screens

import android.widget.Toast
import androidx.compose.foundation.Image
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextDecoration
import androidx.compose.ui.unit.dp
import com.patronhubdevs.phspm.R
import com.patronhubdevs.phspm.about.AboutInfo
import com.patronhubdevs.phspm.about.PublisherIdentity
import com.patronhubdevs.phspm.about.collectAboutInfo
import com.patronhubdevs.phspm.about.openInBrowser
import com.patronhubdevs.phspm.ui.LabeledValue
import com.patronhubdevs.phspm.ui.Screen
import com.patronhubdevs.phspm.ui.SectionCard

/**
 * Official PatronHubDevs About screen (standard 1.1). Fully offline: every value comes from the installed package,
 * the device or bundled resources. Section order follows the standard; the app's own security notes sit before the
 * copyright line.
 */
@Composable
fun AboutScreen(onBack: () -> Unit, onExternalStarted: () -> Unit = {}, onExternalFinished: () -> Unit = {}) {
    val context = LocalContext.current
    val info = remember { collectAboutInfo(context) }
    Screen(title = "About", onBack = onBack) {
        Header(info)
        SectionCard("Application information") {
            LabeledValue("Application name", info.appName)
            LabeledValue("Version name", info.versionName)
            LabeledValue("Build number", info.buildNumber.toString())
            LabeledValue("Publisher", PublisherIdentity.NAME)
            SelectionContainer { LabeledValue("Package name", info.packageName) }
            LabeledValue("Build type", info.buildType)
        }
        SectionCard("Device information") {
            LabeledValue("Android version", "${info.androidRelease} (API ${info.androidApi})")
        }
        if (info.technology.isNotEmpty()) {
            SectionCard("Technology information") {
                info.technology.forEach { (k, v) -> LabeledValue(k, v) }
            }
        }
        SectionCard("What’s new in ${info.versionName}") {
            val notes = info.releaseNotes
            if (notes == null) {
                Text("No release notes are bundled for this version.", style = MaterialTheme.typography.bodyMedium)
            } else {
                notes.sections().forEach { (title, items) ->
                    Text(title, style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
                    items.forEach { Text("• $it", style = MaterialTheme.typography.bodyMedium) }
                }
            }
        }
        info.productWebsite?.let { url ->
            LinkCard(
                title = PublisherIdentity.PRODUCT_WEBSITE_LABEL,
                url = url,
                container = MaterialTheme.colorScheme.secondaryContainer,
                content = MaterialTheme.colorScheme.onSecondaryContainer,
            )
        }
        LinkCard(
            title = PublisherIdentity.WEBSITE_LABEL,
            subtitle = PublisherIdentity.NAME,
            url = PublisherIdentity.WEBSITE_URL,
            container = MaterialTheme.colorScheme.primaryContainer,
            content = MaterialTheme.colorScheme.onPrimaryContainer,
        )
        ReleaseIntegrityCard(info.appName, info.versionName, info.buildNumber, onExternalStarted, onExternalFinished)
        SectionCard("Security and storage") {
            Text("Vault format: PatronHubDevs Vault (PHV), file extension .phvault")
            Text("Offline only: the app requests no internet permission and contains no advertising, analytics or telemetry code.")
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
        Text(
            info.copyright,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            textAlign = TextAlign.Center,
            modifier = Modifier.fillMaxWidth().padding(vertical = 8.dp),
        )
    }
}

@Composable
private fun Header(info: AboutInfo) {
    Column(Modifier.fillMaxWidth(), horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(4.dp)) {
        Image(painterResource(R.drawable.ic_about_logo), contentDescription = null, modifier = Modifier.size(88.dp))
        Text(info.appName, style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.SemiBold, textAlign = TextAlign.Center)
        Text("Version ${info.versionName} (build ${info.buildNumber})", style = MaterialTheme.typography.bodyMedium)
        Text("by ${PublisherIdentity.NAME}", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}

/** A tappable website card (48dp+ target, announced as a button). Product and publisher cards use different tones. */
@Composable
private fun LinkCard(
    title: String,
    url: String,
    container: androidx.compose.ui.graphics.Color,
    content: androidx.compose.ui.graphics.Color,
    subtitle: String? = null,
) {
    val context = LocalContext.current
    Card(
        modifier = Modifier
            .fillMaxWidth()
            .semantics(mergeDescendants = true) { contentDescription = "$title, $url. Opens in your browser." }
            .clickable(role = Role.Button) {
                if (!openInBrowser(context, url)) {
                    Toast.makeText(context, "No browser available to open $url", Toast.LENGTH_LONG).show()
                }
            },
        colors = CardDefaults.cardColors(containerColor = container, contentColor = content),
    ) {
        Column(Modifier.heightIn(min = 56.dp).padding(16.dp), verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(title, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
            if (subtitle != null) Text(subtitle, style = MaterialTheme.typography.bodySmall)
            Row { Text(url, style = MaterialTheme.typography.bodyLarge, textDecoration = TextDecoration.Underline) }
        }
    }
}
