package com.patronhubdevs.phspm.about

import java.net.URI
import java.util.Calendar

/** Official PatronHubDevs publisher identity (PatronHubDevs Android About Signature, standard 1.1). */
object PublisherIdentity {
    const val NAME = "PatronHubDevs IT Services"
    const val WEBSITE_URL = "https://patronhubdevs.com"
    const val WEBSITE_LABEL = "Official Website"
    const val PRODUCT_WEBSITE_LABEL = "Official Product Website"

    /** "© <year> PatronHubDevs IT Services. All rights reserved." The year is always supplied at display time. */
    fun copyright(year: Int = Calendar.getInstance().get(Calendar.YEAR)): String =
        "© $year $NAME. All rights reserved."
}

/** Link policy: HTTPS only, no credentials in the URL, and a PatronHubDevs host for product sites. */
object AboutLinks {
    private const val PUBLISHER_DOMAIN = "patronhubdevs.com"

    fun isSafeHttps(url: String?): Boolean {
        if (url.isNullOrBlank()) return false
        val uri = try { URI(url.trim()) } catch (_: Exception) { return false }
        return uri.scheme == "https" && !uri.host.isNullOrEmpty() && uri.userInfo == null
    }

    /**
     * The product website to show, or null to omit the entry. A product website is only shown when it has been
     * assigned (non-blank), is a safe HTTPS URL, and sits on the publisher domain or one of its sub-domains.
     * Nothing is ever guessed or derived from the app name.
     */
    fun verifiedProductWebsite(configured: String?): String? {
        val url = configured?.trim().orEmpty()
        if (!isSafeHttps(url)) return null
        val host = URI(url).host.lowercase()
        return if (host == PUBLISHER_DOMAIN || host.endsWith(".$PUBLISHER_DOMAIN")) url else null
    }
}

/** Release notes for exactly one version. Empty categories are not displayed. */
data class ReleaseNotes(
    val version: String,
    val newFeatures: List<String> = emptyList(),
    val improvements: List<String> = emptyList(),
    val bugFixes: List<String> = emptyList(),
    val performance: List<String> = emptyList(),
    val security: List<String> = emptyList(),
) {
    /** Category title to items, non-empty categories only, in the standard's order. */
    fun sections(): List<Pair<String, List<String>>> = listOf(
        "New features" to newFeatures,
        "Improvements" to improvements,
        "Bug fixes" to bugFixes,
        "Performance enhancements" to performance,
        "Security enhancements" to security,
    ).filter { it.second.isNotEmpty() }
}

/**
 * Bundled, offline, version-keyed changelog. Add one entry per released versionName; lookup is by exact match so a
 * build can never display the notes of a newer or unrelated release.
 */
object Changelog {
    val entries: List<ReleaseNotes> = listOf(
        ReleaseNotes(
            version = "1.5.0",
            improvements = listOf(
                "About › Release Integrity: IMPORT RELEASE MANIFEST opens the system file picker, validates the 13-field schema v1 JSON, shows a preview and only then stores it privately (no storage permission needed).",
                "View, replace and remove the imported manifest; a failed replacement keeps the previous one and a damaged stored copy is handled safely.",
                "Verify installed application: separate results for application ID, version, signing certificate and APK hash/size, with the overall status VERIFIED / PARTIALLY VERIFIED / HASH MISMATCH / SIGNATURE MISMATCH / INCOMPLETE VERIFICATION. Split installs are never reported as fully verified.",
                "Release builds now write release/release-manifest.json and release/release-report.txt next to an unchanged copy of the signed APK.",
            ),
            security = listOf(
                "MANIFEST AUTHENTICITY NOT VERIFIED is always shown: an imported JSON file does not prove it was issued by PatronHubDevs. Detached manifest signatures are not implemented.",
            ),
        ),
        ReleaseNotes(
            version = "1.4.3",
            improvements = listOf(
                "Fixed copied passwords disappearing: leaving PHSPM to paste (auto-lock on leaving the app or inactivity) no longer clears the clipboard immediately; the timed clear still removes it.",
                "New setting Security › \"Hide copied secrets from clipboard history\": turn it off to see copied entries in your keyboard's clipboard panel.",
            ),
            security = listOf(
                "Manual lock and screen-off still clear the clipboard at once; hiding from history stays on by default.",
            ),
        ),
        ReleaseNotes(
            version = "1.4.2",
            improvements = listOf(
                "About › Release Integrity: upload the official release manifest (JSON) to verify the installed APK. The app checks package, version, APK SHA-256, size, signing certificate and signature scheme; no SHA-256 typing needed.",
            ),
            security = listOf(
                "A match is reported only as \"matches the manifest you provided\": it is as trustworthy as the manifest's source, which must be independent of the APK download.",
            ),
        ),
        ReleaseNotes(
            version = "1.4.1",
            improvements = listOf(
                "Release Integrity now also shows package ID, version code, signature scheme and release channel, with full selectable fingerprints.",
                "Release builds write the canonical PatronHubDevs manifest (schema v1, 13 fields) and a SHA-256 release report next to the signed APK.",
                "The verification utility also checks file name, size, signature scheme, package ID and version, and can pin the publisher certificate.",
            ),
            security = listOf(
                "The About screen states EXTERNAL RELEASE VERIFICATION UNAVAILABLE: the app never reports itself as verified; only an independently obtained manifest can.",
            ),
        ),
        ReleaseNotes(
            version = "1.4.0",
            improvements = listOf(
                "New PatronHubDevs Release Integrity section in About: APK SHA-256 and signing-certificate SHA-256 computed on this device, copy buttons, release details and verification instructions.",
                "Paste the SHA-256 published on the official release page to compare it with the installed APK.",
                "Release builds now produce a release manifest (JSON) and a .sha256 file next to the signed APK, plus an independent verification utility for Windows, Linux and macOS.",
            ),
            security = listOf(
                "The app never reports itself as verified: only the signing-certificate check against the official fingerprint is shown, and the APK checksum must be compared with the independently published manifest.",
                "The Gradle wrapper now pins the SHA-256 of the Gradle distribution (distributionSha256Sum).",
            ),
        ),
        ReleaseNotes(
            version = "1.3.3",
            improvements = listOf(
                "Autofill: the credential picker opens on the vault you used last, and a credential picked with \"Remember this app\" is now always saved before the vault can lock.",
                "Autofill setup refreshes its status when you return from system settings and explains how to allow third-party autofill in Chrome.",
                "More browsers are recognised for website matching (Brave Beta/Nightly, Opera GX, Samsung Internet Beta).",
            ),
            security = listOf(
                "Pages opened over plain http are no longer matched automatically; the picker warns before anything is filled.",
                "Apps that merely claim to show a website are still never trusted for that website.",
            ),
        ),
        ReleaseNotes(
            version = "1.3.2",
            improvements = listOf(
                "After importing a vault (including KeePass .kdbx), the app opens the Quick unlock setup so biometrics, PIN and backup codes can be turned on straight away.",
                "Biometric unlock explains why it is unavailable (no fingerprint enrolled, no strong sensor, sensor busy) and can open the system screen to add a fingerprint.",
            ),
            security = listOf(
                "Imported vaults are now prompted for the same quick-unlock protection as newly created ones.",
            ),
        ),
        ReleaseNotes(
            version = "1.3.1",
            improvements = listOf(
                "Login screen matches the reference more closely: shield icon tile (light and dark), back arrow, vault selector.",
                "A reminder offers to create the 10 backup codes when an unlocked vault has none.",
            ),
            bugFixes = listOf(
                "Backup codes can be regenerated on Windows builds.",
            ),
        ),
        ReleaseNotes(
            version = "1.3.0",
            newFeatures = listOf(
                "Forgot Master Password: ten backup codes reset the master password on this device. Generate them in Security settings or right after creating a vault.",
                "New login screen: vault selector, show/hide password, remember vault selection, biometrics and PIN, light and dark themes.",
            ),
            improvements = listOf(
                "The login screen now shows the PHSPM shield icon and app name.",
                "Backup codes are shown once on a screen-capture-protected page and are replaced automatically when the master password changes.",
            ),
            security = listOf(
                "Backup codes are 80-bit random, never stored in readable form, never logged and cleared from memory when the vault locks.",
                "A wrong backup code or weak new password changes nothing; a half-finished reset locks the vault.",
            ),
        ),
        ReleaseNotes(
            version = "1.2.0",
            newFeatures = listOf(
                "Quick unlock setup right after you create a vault: register biometrics and/or a 6-digit PIN first.",
                "PIN unlock, in Security settings and on the unlock screens (including autofill).",
            ),
            improvements = listOf(
                "The unlock screen no longer offers \"New vault\". Creating another vault is in Settings while unlocked.",
            ),
            security = listOf(
                "The PIN is checked on this device only, protected by a non-exportable Keystore key. Wrong guesses are counted, delayed after the 3rd and PIN unlock is destroyed after the 5th.",
                "Biometric and PIN unlock now require the master password again after a device restart or after 14 days.",
                "Changing the master password turns off PIN and biometric unlock.",
            ),
        ),
        ReleaseNotes(
            version = "1.1.0",
            newFeatures = listOf(
                "New app icon: a shield with a padlock, with a themed (monochrome) variant for Android 13+.",
                "About screen now follows the official PatronHubDevs identity standard: application, device and technology information, release notes, publisher website and copyright.",
            ),
            improvements = listOf(
                "Version, build number, package name, build type and Android version are read from the installed app and the device at runtime.",
                "Website links open in your default browser over HTTPS only. No WebView is used and no network permission was added.",
            ),
        ),
        ReleaseNotes(
            version = "1.0.0",
            newFeatures = listOf(
                "Offline encrypted PHV vault with Argon2id key derivation and AES-256-GCM.",
                "KeePass key file support and KDBX import/export.",
                "Autofill service and password/passphrase generator.",
            ),
        ),
    )

    fun forVersion(versionName: String?): ReleaseNotes? = entries.firstOrNull { it.version == versionName }
}

/** Everything the About screen shows. Built from runtime sources by [collectAboutInfo]; never hardcoded. */
data class AboutInfo(
    val appName: String,
    val versionName: String,
    val buildNumber: Long,
    val packageName: String,
    val buildType: String,
    val androidRelease: String,
    val androidApi: Int,
    val technology: List<Pair<String, String>>,
    val releaseNotes: ReleaseNotes?,
    val productWebsite: String?,
    val copyright: String,
)
