package com.patronhubdevs.phspm

import com.patronhubdevs.phspm.about.IntegrityInfo
import com.patronhubdevs.phspm.about.ReleaseManifestCheck
import com.patronhubdevs.phspm.about.ReleaseManifestCheck.Parsed
import com.patronhubdevs.phspm.about.ReleaseManifestCheck.Overall
import com.patronhubdevs.phspm.about.ReleaseManifestCheck.Kind
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class ReleaseManifestCheckTest {
    private val apk = "a".repeat(64)
    private val cert = "b".repeat(64)

    private fun manifest(
        sha: String = apk, size: Long = 1234, certHash: String = cert, pkg: String = "com.patronhubdevs.phspm",
        code: Long = 12, name: String = "1.4.2", scheme: String = "v3", extra: String = "", drop: String? = null,
    ): String {
        val fields = linkedMapOf(
            "apkFileName" to "\"app-release.apk\"", "apkSha256" to "\"$sha\"", "apkSizeBytes" to "$size",
            "applicationName" to "\"PatronHubDevs Secured Password Manager\"", "buildTimestampUtc" to "\"2026-11-27T05:33:04Z\"",
            "packageId" to "\"$pkg\"", "publisher" to "\"PatronHubDevs IT Services\"", "releaseChannel" to "\"stable\"",
            "schemaVersion" to "1", "signatureScheme" to "\"$scheme\"", "signingCertSha256" to "\"$certHash\"",
            "versionCode" to "$code", "versionName" to "\"$name\"",
        )
        drop?.let { fields.remove(it) }
        return "{\n" + fields.entries.joinToString(",\n") { "  \"${it.key}\": ${it.value}" } + extra + "\n}\n"
    }

    private val info = IntegrityInfo(
        apkFileName = "base.apk", apkSha256 = apk, apkSizeBytes = 1234, certSha256 = cert, debuggable = false, splitApks = false,
        signatureScheme = "v3", packageId = "com.patronhubdevs.phspm", appLabel = "Secure Password Manager", versionCode = 12, versionName = "1.4.2",
        releaseChannel = "stable", buildDateUtc = "2026-11-27", officialCertSha256 = cert,
    )

    private fun report(text: String, i: IntegrityInfo = info): ReleaseManifestCheck.Report {
        val p = ReleaseManifestCheck.parse(text) as Parsed.Ok
        return ReleaseManifestCheck.verify(p.manifest, i)
    }

    private fun overall(text: String, i: IntegrityInfo = info) = report(text, i).overall
    private fun invalid(text: String) = ReleaseManifestCheck.parse(text) is Parsed.Invalid

    @Test fun matchingManifestIsVerifiedWithEverySeparateCheck() {
        val r = report(manifest())
        assertEquals(Overall.VERIFIED, r.overall)
        assertEquals(
            listOf("APPLICATION ID MATCH", "VERSION MATCH", "SIGNING CERTIFICATE MATCH", "APK HASH MATCH"),
            r.checks.map { it.label },
        )
        assertTrue(r.checks.all { it.kind == Kind.PASS })
        assertEquals("VERIFIED — HASH AND SIGNATURE MATCH", r.overall.label)
    }

    @Test fun eachMismatchSetsTheSpecifiedStatus() {
        assertEquals(Overall.HASH_MISMATCH, overall(manifest(sha = "c".repeat(64))))
        assertEquals(Overall.HASH_MISMATCH, overall(manifest(size = 99)))
        assertEquals(Overall.SIGNATURE_MISMATCH, overall(manifest(certHash = "d".repeat(64))))
        assertEquals(Overall.APP_ID_MISMATCH, overall(manifest(pkg = "com.evil.app")))
        assertEquals(Overall.VERSION_MISMATCH, overall(manifest(code = 13)))
        assertEquals(Overall.VERSION_MISMATCH, overall(manifest(name = "9.9")))
        assertEquals(Overall.SIGNATURE_MISMATCH, overall(manifest(scheme = "v2")))
    }

    @Test fun hashMatchWithWrongCertificateIsASignatureMismatch() {
        val r = report(manifest(certHash = "d".repeat(64)))
        assertEquals(Overall.SIGNATURE_MISMATCH, r.overall)
        assertTrue(r.checks.any { it.label == "APK HASH MATCH" })
        assertTrue(r.checks.any { it.label == "SIGNATURE MISMATCH" && it.kind == Kind.FAIL })
    }

    @Test fun hashMismatchExplainsThatItIsNotAutomaticallyTampering() {
        val r = report(manifest(sha = "c".repeat(64)))
        assertTrue(r.notes.any { it.contains("not automatically proof of tampering") })
    }

    @Test fun unverifiableThingsAreNeverReportedAsAMatch() {
        val noHash = report(manifest(), info.copy(apkSha256 = null))
        assertEquals(Overall.PARTIAL, noHash.overall)
        assertEquals("PARTIALLY VERIFIED — APK HASH NOT VERIFIED", noHash.overall.label)
        assertEquals(Kind.NOT_PERFORMED, noHash.checks.last().kind)
        assertEquals(Overall.INCOMPLETE, overall(manifest(), info.copy(certSha256 = null)))
        assertEquals(Overall.INCOMPLETE, overall(manifest(), info.copy(apkSha256 = null, certSha256 = null)))
    }

    @Test fun splitInstallsAreNeverFullyVerified() {
        val r = report(manifest(), info.copy(splitApks = true))
        assertEquals(Overall.INCOMPLETE, r.overall)
        assertTrue(r.notes.any { it.contains("split APKs") })
    }

    @Test fun incompatibleManifestNeverVerifies() {
        val p = ReleaseManifestCheck.parse(manifest(pkg = "com.other.app")) as Parsed.Ok
        assertTrue(!ReleaseManifestCheck.isCompatible(p.manifest, info))
        assertEquals(Overall.APP_ID_MISMATCH, ReleaseManifestCheck.verify(p.manifest, info).overall)
    }

    @Test fun applicationLabelDifferenceIsInformationalOnly() {
        val r = report(manifest(), info.copy(appLabel = "Something Else"))
        assertEquals(Overall.VERIFIED, r.overall)
        assertTrue(r.notes.any { it.contains("informational") })
    }

    @Test fun invalidManifestsAreRejected() {
        assertTrue(invalid("{not json"))
        assertTrue(invalid(""))
        assertTrue(invalid(manifest(drop = "packageId")))
        assertTrue(invalid(manifest(extra = ",\n  \"extra\": 1")))
        assertTrue(invalid(manifest(sha = "A".repeat(64))))
        assertTrue(invalid(manifest(sha = "a".repeat(63))))
        assertTrue(invalid(manifest().replace("\"schemaVersion\": 1", "\"schemaVersion\": 2")))
        assertTrue(invalid(manifest().replace("\"apkSizeBytes\": 1234", "\"apkSizeBytes\": \"1234\"")))
        assertTrue(invalid(manifest().replace("PatronHubDevs IT Services", "Someone Else")))
        assertTrue(invalid(manifest() + "garbage"))
        assertTrue(invalid(manifest().replace("\"versionCode\": 12", "\"versionCode\": 1.5")))
        assertTrue(invalid(manifest().replace("\"releaseChannel\": \"stable\"", "\"releaseChannel\": \"nightly\"")))
        assertTrue(invalid("x".repeat(ReleaseManifestCheck.MAX_BYTES + 1)))
    }

    @Test fun onlyVerifiedIsFlaggedAsVerified() {
        assertTrue(Overall.VERIFIED.isVerified)
        assertTrue(Overall.values().filter { it != Overall.VERIFIED }.none { it.isVerified })
    }

    private fun src(name: String): String {
        val root = listOf(java.io.File("src/main/kotlin"), java.io.File("app/src/main/kotlin")).first { it.isDirectory }
        return root.walkTopDown().first { it.name == name }.readText()
    }

    @Test fun aboutImportUsesSafPrivateStorageAndStatesAuthenticity() {
        val ui = src("ManifestImportSection.kt")
        assertTrue(ui.contains("ActivityResultContracts.OpenDocument()") && ui.contains("application/json"))
        for (label in listOf("IMPORT RELEASE MANIFEST", "MANIFEST NOT IMPORTED", "INVALID RELEASE MANIFEST", "MANIFEST AUTHENTICITY NOT VERIFIED",
            "Verify installed application", "View imported manifest", "Replace manifest", "Remove manifest", "Import", "Cancel")) assertTrue(label, ui.contains("\"$label")  || ui.contains(label))
        assertTrue(ui.contains("does not automatically prove that the file was issued by PatronHubDevs"))
        assertTrue(ui.contains("filesDir"))
        assertTrue(!ui.contains("READ_EXTERNAL_STORAGE"))
    }
}
