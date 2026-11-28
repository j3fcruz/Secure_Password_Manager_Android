package com.patronhubdevs.phspm.about

/**
 * PatronHubDevs Release Integrity (pure logic, JVM-testable).
 *
 * An APK cannot prove its own integrity: whoever repackages it also controls what it displays. The values shown in
 * the app are therefore *computed on this device from the installed package* and are meant to be compared with the
 * official release manifest obtained from an independent channel. This type never reports "verified" on its own.
 */
object ReleaseIntegrity {
    private val HEX64 = Regex("^[0-9a-f]{64}$")

    /** Canonical lower-case 64-digit hex, or null when [text] is not a SHA-256 (separators and spaces are ignored). */
    fun normalizeSha256(text: String?): String? {
        val cleaned = text.orEmpty().lowercase().filter { it.isLetterOrDigit() }
        return cleaned.takeIf { HEX64.matches(it) }
    }

    /** Readable form: eight groups of eight hex digits, upper case. Input must already be a valid SHA-256. */
    fun group(sha256: String): String =
        normalizeSha256(sha256)?.uppercase()?.chunked(8)?.joinToString(" ") ?: sha256

    /** Colon-separated pairs, the format used by keytool/apksigner for certificate fingerprints. */
    fun colonForm(sha256: String): String =
        normalizeSha256(sha256)?.uppercase()?.chunked(2)?.joinToString(":") ?: sha256

    fun sameDigest(a: String?, b: String?): Boolean {
        val x = normalizeSha256(a) ?: return false
        val y = normalizeSha256(b) ?: return false
        return x == y
    }

    enum class Status(val label: String, val isOfficialMatch: Boolean) {
        DEBUG_BUILD("Debug build — not an official release", false),
        CERTIFICATE_UNREADABLE("Signing certificate could not be read on this device", false),
        OFFICIAL_CERT_NOT_CONFIGURED("Not verified — this build has no official certificate fingerprint to compare with", false),
        CERTIFICATE_MISMATCH("Signing certificate does NOT match the official PatronHubDevs certificate", false),
        CERTIFICATE_MATCH("Signed with the official PatronHubDevs certificate (still compare the APK SHA-256 with the published manifest)", true),
    }

    fun status(debuggable: Boolean, officialCertSha256: String, installedCertSha256: String?): Status = when {
        debuggable -> Status.DEBUG_BUILD
        normalizeSha256(installedCertSha256) == null -> Status.CERTIFICATE_UNREADABLE
        normalizeSha256(officialCertSha256) == null -> Status.OFFICIAL_CERT_NOT_CONFIGURED
        sameDigest(officialCertSha256, installedCertSha256) -> Status.CERTIFICATE_MATCH
        else -> Status.CERTIFICATE_MISMATCH
    }

    /** Result of comparing a value the user pasted with the value computed on the device. */
    fun compare(expected: String, actual: String?): String {
        val e = normalizeSha256(expected) ?: return "Not a valid SHA-256 (64 hexadecimal digits expected)."
        val a = normalizeSha256(actual) ?: return "The installed APK checksum is unavailable."
        return if (e == a) "MATCH — the installed APK has the SHA-256 you entered." else "MISMATCH — the installed APK differs from the value you entered."
    }

    /** Always shown: the app has no trusted external manifest, so it can never claim verification by itself. */
    const val EXTERNAL_VERIFICATION_UNAVAILABLE = "EXTERNAL RELEASE VERIFICATION UNAVAILABLE"

    const val VERIFY_INSTRUCTIONS =
        "1. Download the release manifest (<apk>.manifest.json) from the official PatronHubDevs release page, " +
            "not from the place you got the APK.\n" +
            "2. Tap IMPORT RELEASE MANIFEST, pick that .json file, check the preview and tap Import. Then tap " +
            "\"Verify installed application\": package, version, APK SHA-256, size, signing certificate and scheme are compared.\n" +
            "3. For an APK file run: python tools/verify_apk.py --apk app-release.apk --manifest <manifest> " +
            "(Windows: tools\\verify_apk.ps1). It checks hash, size, file name, signature, certificate, package and version.\n" +
            "A checksum shown by an app cannot vouch for that same app; only the independently obtained manifest can."
}

/** Values computed on this device for the installed package. */
data class IntegrityInfo(
    val apkFileName: String?,
    val apkSha256: String?,
    val apkSizeBytes: Long?,
    val certSha256: String?,
    val debuggable: Boolean,
    val splitApks: Boolean,
    val signatureScheme: String?,
    val packageId: String,
    val appLabel: String?,
    val versionCode: Long,
    val versionName: String,
    val releaseChannel: String,
    val buildDateUtc: String,
    val officialCertSha256: String,
) {
    val status: ReleaseIntegrity.Status get() = ReleaseIntegrity.status(debuggable, officialCertSha256, certSha256)
}
