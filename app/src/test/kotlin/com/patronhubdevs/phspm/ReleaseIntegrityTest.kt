package com.patronhubdevs.phspm

import com.patronhubdevs.phspm.about.ReleaseIntegrity
import com.patronhubdevs.phspm.about.ReleaseIntegrity.Status
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import com.patronhubdevs.phspm.about.ApkSignatureScheme
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

class ReleaseIntegrityTest {
    private val a = "0123456789abcdef".repeat(4)
    private val b = "fedcba9876543210".repeat(4)

    @Test fun normalizeAcceptsOnlyExactSha256() {
        assertEquals(a, ReleaseIntegrity.normalizeSha256(a.uppercase()))
        assertEquals(a, ReleaseIntegrity.normalizeSha256(ReleaseIntegrity.colonForm(a)))
        assertEquals(a, ReleaseIntegrity.normalizeSha256(ReleaseIntegrity.group(a)))
        assertNull(ReleaseIntegrity.normalizeSha256(a.dropLast(1)))
        assertNull(ReleaseIntegrity.normalizeSha256(a + "0"))
        assertNull(ReleaseIntegrity.normalizeSha256("g".repeat(64)))
        assertNull(ReleaseIntegrity.normalizeSha256(null))
    }

    @Test fun formatting() {
        assertEquals(8, ReleaseIntegrity.group(a).split(" ").size)
        assertEquals(32, ReleaseIntegrity.colonForm(a).split(":").size)
    }

    @Test fun statusNeverClaimsMatchWithoutAnOfficialCertificate() {
        assertEquals(Status.DEBUG_BUILD, ReleaseIntegrity.status(true, a, a))
        assertEquals(Status.CERTIFICATE_UNREADABLE, ReleaseIntegrity.status(false, a, null))
        assertEquals(Status.OFFICIAL_CERT_NOT_CONFIGURED, ReleaseIntegrity.status(false, "", a))
        assertEquals(Status.CERTIFICATE_MISMATCH, ReleaseIntegrity.status(false, a, b))
        assertEquals(Status.CERTIFICATE_MATCH, ReleaseIntegrity.status(false, a, a.uppercase()))
        assertFalse(Status.OFFICIAL_CERT_NOT_CONFIGURED.isOfficialMatch)
        assertFalse(Status.CERTIFICATE_MISMATCH.isOfficialMatch)
        assertFalse(Status.DEBUG_BUILD.isOfficialMatch)
        assertTrue(Status.CERTIFICATE_MATCH.isOfficialMatch)
    }

    @Test fun compareReportsMatchMismatchAndInvalidInput() {
        assertTrue(ReleaseIntegrity.compare(a, a).startsWith("MATCH"))
        assertTrue(ReleaseIntegrity.compare(a, b).startsWith("MISMATCH"))
        assertTrue(ReleaseIntegrity.compare("abc", a).startsWith("Not a valid"))
        assertTrue(ReleaseIntegrity.compare(a, null).contains("unavailable"))
    }

    @Test fun buildConfigFieldsAndManifestTaskAreWired() {
        val root = listOf(File("app"), File(".")).first { File(it, "src/main").isDirectory }.canonicalFile
        val gradle = File(root, "build.gradle.kts").readText()
        for (f in listOf("RELEASE_CHANNEL", "BUILD_DATE_UTC", "OFFICIAL_CERT_SHA256")) assertTrue(f, gradle.contains("\"$f\""))
        assertTrue(gradle.contains("generateReleaseManifest") && gradle.contains("finalizedBy"))
        assertTrue(gradle.contains("tools/make_release_manifest.py"))
        assertFalse("no credentials may be passed to the generator", gradle.substringAfter("val generateReleaseManifest").contains("storePassword"))
        val props = File(root.parentFile, "release-identity.properties")
        assertTrue(props.isFile)
        assertFalse("no secrets in release-identity.properties", props.readText().contains("assword"))
    }

    private fun apkWithSigningBlock(ids: List<Int>): File {
        val bos = java.io.ByteArrayOutputStream()
        ZipOutputStream(bos).use { it.putNextEntry(ZipEntry("AndroidManifest.xml")); it.write(1); it.closeEntry() }
        val zip = bos.toByteArray()
        val eocd = (zip.size - 22 downTo 0).first { zip[it] == 0x50.toByte() && zip[it + 1] == 0x4B.toByte() && zip[it + 2] == 5.toByte() }
        val cdOffset = ByteBuffer.wrap(zip, eocd + 16, 4).order(ByteOrder.LITTLE_ENDIAN).int
        val pairs = ByteArrayOutputStreamLE()
        ids.forEach { pairs.long(8); pairs.int(it); pairs.bytes(byteArrayOf(1, 2, 3, 4)) }
        val size = pairs.size() + 8 + 16
        val block = ByteArrayOutputStreamLE().apply { long(size.toLong()); bytes(pairs.toByteArray()); long(size.toLong()); bytes("APK Sig Block 42".toByteArray()) }.toByteArray()
        val out = zip.copyOfRange(0, cdOffset) + block + zip.copyOfRange(cdOffset, eocd + 16) +
            ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN).putInt(cdOffset + block.size).array() + zip.copyOfRange(eocd + 20, zip.size)
        return File.createTempFile("sig", ".apk").apply { writeBytes(out); deleteOnExit() }
    }

    private class ByteArrayOutputStreamLE {
        private val o = java.io.ByteArrayOutputStream()
        fun long(v: Long) { o.write(ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN).putLong(v).array()) }
        fun int(v: Int) { o.write(ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN).putInt(v).array()) }
        fun bytes(b: ByteArray) = o.write(b)
        fun size() = o.size()
        fun toByteArray(): ByteArray = o.toByteArray()
    }

    @Test fun signatureSchemeDetectionReadsTheSigningBlock() {
        assertEquals(setOf("v2"), ApkSignatureScheme.detect(apkWithSigningBlock(listOf(0x7109871A))))
        val both = ApkSignatureScheme.detect(apkWithSigningBlock(listOf(0x7109871A, 0xF05368C0.toInt())))
        assertEquals(setOf("v2", "v3"), both)
        assertEquals("v3", ApkSignatureScheme.best(both))
        assertEquals("v3.1", ApkSignatureScheme.best(setOf("v2", "v3", "v3.1")))
        assertEquals(emptySet<String>(), ApkSignatureScheme.detect(apkWithSigningBlock(listOf(0x12345678))))
        assertNull(ApkSignatureScheme.best(emptySet()))
    }

    @Test fun unreadableFilesYieldNoScheme() {
        val junk = File.createTempFile("junk", ".apk").apply { writeText("not a zip"); deleteOnExit() }
        assertEquals(emptySet<String>(), ApkSignatureScheme.detect(junk))
        assertEquals(emptySet<String>(), ApkSignatureScheme.detect(File("/nonexistent/x.apk")))
    }
}
