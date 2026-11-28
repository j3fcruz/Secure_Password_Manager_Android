package com.patronhubdevs.phv

import com.patronhubdevs.phv.cbor.Cbor
import com.patronhubdevs.phv.cbor.CborDecoder
import com.patronhubdevs.phv.cbor.CborEncoder
import com.patronhubdevs.phv.cbor.CborException
import com.patronhubdevs.phv.cbor.CborLimits
import com.patronhubdevs.phv.crypto.Argon2Params
import com.patronhubdevs.phv.crypto.RandomSource
import com.patronhubdevs.phv.format.AtomicFileWriter
import com.patronhubdevs.phv.format.PhvException
import com.patronhubdevs.phv.format.PhvFormat
import com.patronhubdevs.phv.format.PhvLimits
import com.patronhubdevs.phv.format.PhvReader
import com.patronhubdevs.phv.format.PhvWriter
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.io.IOException
import java.nio.ByteBuffer
import java.nio.file.Files
import java.util.Properties

internal fun hex(s: String): ByteArray = ByteArray(s.length / 2) { s.substring(2 * it, 2 * it + 2).toInt(16).toByte() }
internal fun ByteArray.toHex(): String = joinToString("") { "%02x".format(it) }
internal inline fun <reified T : Throwable> assertThrows(block: () -> Unit): T {
    try {
        block()
    } catch (e: Throwable) {
        if (e is T) return e
        throw AssertionError("expected ${T::class.java.simpleName} but got $e")
    }
    throw AssertionError("expected ${T::class.java.simpleName} but nothing was thrown")
}

/** Cheapest parameters the format accepts, to keep the suite fast. */
internal val FAST = Argon2Params(19_456, 2, 1)
internal val VAULT_ID = ByteArray(16) { (it + 1).toByte() }
internal const val TYPE = PhvFormat.CONTENT_TYPE_PHSPM

class CborTest {
    private fun rt(v: Cbor) = assertEquals(v, CborDecoder.decode(CborEncoder.encode(v)))

    @Test fun roundTripsEverySupportedType() {
        listOf(0L, 1L, 23L, 24L, 255L, 256L, 65535L, 65536L, 4294967295L, 4294967296L, Long.MAX_VALUE, -1L, -24L, -25L, -256L, -257L, Long.MIN_VALUE)
            .forEach { rt(Cbor.Int(it)) }
        rt(Cbor.Bytes(ByteArray(300) { it.toByte() })); rt(Cbor.Text("h\u00e9llo \uD83D\uDD12")); rt(Cbor.Bool(true)); rt(Cbor.Null)
        rt(Cbor.Arr(listOf(Cbor.Int(1), Cbor.Arr(emptyList()), Cbor.Map(emptyList()))))
        rt(Cbor.Map(listOf(Cbor.Int(0) to Cbor.Text("a"), Cbor.Int(1) to Cbor.Null, Cbor.Text("k") to Cbor.Bool(false))))
    }

    @Test fun encodingMatchesRfc8949Examples() {
        assertEquals("1903e8", CborEncoder.encode(Cbor.Int(1000)).toHex())
        assertEquals("3863", CborEncoder.encode(Cbor.Int(-100)).toHex())
        assertEquals("6449455446", CborEncoder.encode(Cbor.Text("IETF")).toHex())
        assertEquals("83010203", CborEncoder.encode(Cbor.Arr(listOf(Cbor.Int(1), Cbor.Int(2), Cbor.Int(3)))).toHex())
        assertEquals("a201020304", CborEncoder.encode(Cbor.Map(listOf(Cbor.Int(3) to Cbor.Int(4), Cbor.Int(1) to Cbor.Int(2)))).toHex())
    }

    @Test fun encoderRejectsDuplicateAndUnsupportedKeys() {
        assertThrows<CborException> { CborEncoder.encode(Cbor.Map(listOf(Cbor.Int(1) to Cbor.Null, Cbor.Int(1) to Cbor.Null))) }
        assertThrows<CborException> { CborEncoder.encode(Cbor.Map(listOf(Cbor.Bool(true) to Cbor.Null))) }
    }

    @Test fun decoderRejectsEverythingOutsideTheSubset() {
        val bad = listOf(
            "1817",               // 23 in non-shortest form
            "190017",             // non-shortest 16-bit
            "1a00000017",         // non-shortest 32-bit
            "1b0000000000000017", // non-shortest 64-bit
            "1bffffffffffffffff", // above 2^63-1
            "3bffffffffffffffff", // below -2^63
            "5f4100ff",           // indefinite byte string
            "9f01ff",             // indefinite array
            "bf0102ff",           // indefinite map
            "c11a514b67b0",       // tag
            "f93c00",             // half float
            "fb3ff0000000000000", // double
            "f7",                 // undefined
            "f820",               // simple value
            "a20101010 2".replace(" ", ""), // duplicate key
            "a202010102",         // keys out of order
            "a1f501",             // bool key
            "a12001",             // negative key
            "0000",               // trailing bytes
            "62c328",             // invalid UTF-8
            "44010203",           // truncated byte string
            "8301",               // truncated array
            "a101",               // truncated map
            "5affffffff",         // declared length far beyond the data
            "9affffffff",         // array count far beyond the data
            "",                   // empty
        )
        for (h in bad) assertThrows<CborException> { CborDecoder.decode(hex(h)) }
    }

    @Test fun decoderEnforcesDepthAndItemLimits() {
        val deep = hex("81".repeat(20) + "00")
        assertThrows<CborException> { CborDecoder.decode(deep) }
        CborDecoder.decode(hex("81".repeat(10) + "00"))
        assertThrows<CborException> { CborDecoder.decode(hex("83010203"), CborLimits(maxItems = 3)) }
        assertThrows<CborException> { CborDecoder.decode(hex("4401020304"), CborLimits(maxStringBytes = 3)) }
    }
}

class PhvFormatTest {
    private val vectors = Properties().apply {
        PhvFormatTest::class.java.getResourceAsStream("/phv_v1_vectors.properties")!!.use { load(it) }
    }
    private fun v(name: String) = hex(vectors.getProperty(name))
    private fun password(case: String): CharArray {
        val b = ByteBuffer.wrap(v("$case.password_utf16_hex")).asCharBuffer()
        return CharArray(b.remaining()).also { b.get(it) }
    }
    private fun params(case: String) = Argon2Params(
        vectors.getProperty("$case.memory_kib").toInt(), vectors.getProperty("$case.iterations").toInt(),
        vectors.getProperty("$case.parallelism").toInt(),
    )
    /** TEST-ONLY deterministic source: returns the queued values in order. */
    private class Fixed(vararg values: ByteArray) : RandomSource {
        private val queue = ArrayDeque(values.toList())
        override fun bytes(count: Int): ByteArray = queue.removeFirst().also { check(it.size == count) }
    }
    private val pw get() = "TEST-ONLY master password".toCharArray()
    private fun sample(payload: ByteArray = "secret payload".toByteArray()) = PhvWriter.create(pw, FAST, TYPE, VAULT_ID, payload)

    // ---- independent test vectors ----

    @Test fun opensFilesWrittenByIndependentReferenceImplementation() {
        for (case in listOf("a", "b")) {
            val opened = PhvReader.open(v("$case.file"), password(case))
            assertArrayEquals(v("$case.payload"), opened.payload)
            assertArrayEquals(v("$case.dek"), opened.dek)
            assertArrayEquals(v("$case.vault_id"), opened.header.vaultId)
            assertEquals(params(case), opened.header.kdf)
        }
    }

    @Test fun writesByteIdenticalFilesToIndependentReferenceImplementation() {
        for (case in listOf("a", "b")) {
            val random = Fixed(v("$case.dek"), v("$case.salt"), v("$case.wrap_nonce"), v("$case.payload_nonce"))
            val sealed = PhvWriter.create(password(case), params(case), TYPE, v("$case.vault_id"), v("$case.payload"), random)
            assertEquals(vectors.getProperty("$case.file"), sealed.bytes.toHex())
        }
    }

    @Test fun headerLayoutMatchesSpecification() {
        val f = sample().bytes
        assertEquals("89504856" + "0d0a1a0a", f.copyOfRange(0, 8).toHex())
        assertEquals("0001" + "00a0" + "01" + "01" + "0000", f.copyOfRange(8, 16).toHex())
        assertEquals("00004c00" + "00000002" + "00000001" + "50485350", f.copyOfRange(16, 32).toHex())
        assertArrayEquals(VAULT_ID, f.copyOfRange(32, 48))
        assertEquals((f.size - 160).toLong(), ByteBuffer.wrap(f).getLong(152))
        assertEquals(160 + "secret payload".length + 16, f.size)
    }

    // ---- round trips and authentication ----

    @Test fun roundTripWithPasswordAndWithDek() {
        val payload = ByteArray(100_000) { (it * 31).toByte() }
        val sealed = sample(payload)
        assertArrayEquals(payload, PhvReader.open(sealed.bytes, pw).payload)
        assertArrayEquals(payload, PhvReader.openWithDek(sealed.bytes, sealed.dek).payload)
        assertArrayEquals(ByteArray(0), PhvReader.open(sample(ByteArray(0)).bytes, pw).payload)
    }

    @Test fun plaintextDoesNotAppearInFile() {
        val marker = "UNIQUE-PLAINTEXT-MARKER-0123456789"
        val file = sample(marker.toByteArray()).bytes
        assertFalse(String(file, Charsets.ISO_8859_1).contains(marker))
        assertFalse(String(file, Charsets.ISO_8859_1).contains("TEST-ONLY master password"))
    }

    @Test fun wrongPasswordIsRejected() {
        val file = sample().bytes
        for (wrong in listOf("TEST-ONLY master passwore", "", "TEST-ONLY master password ", "test-only master password")) {
            assertThrows<PhvException.WrongPasswordOrCorruptKeySlot> { PhvReader.open(file, wrong.toCharArray()) }
        }
    }

    @Test fun wrongDekIsRejected() {
        val sealed = sample()
        val wrong = sealed.dek.copyOf().also { it[0] = (it[0].toInt() xor 1).toByte() }
        assertThrows<PhvException.PayloadAuthenticationFailed> { PhvReader.openWithDek(sealed.bytes, wrong) }
        assertThrows<PhvException.PayloadAuthenticationFailed> { PhvReader.openWithDek(sealed.bytes, ByteArray(16)) }
    }

    @Test fun everySingleBitFlippedHeaderByteIsRejectedOnPasswordOpen() {
        val file = sample().bytes
        for (i in 0 until PhvFormat.HEADER_LENGTH_V1) {
            val copy = file.copyOf(); copy[i] = (copy[i].toInt() xor 0x01).toByte()
            assertThrows<PhvException> { PhvReader.open(copy, pw) }
        }
    }

    @Test fun everySingleBitFlippedHeaderByteIsRejectedOnDekOpen() {
        val sealed = sample()
        for (i in 0 until PhvFormat.HEADER_LENGTH_V1) {
            val copy = sealed.bytes.copyOf(); copy[i] = (copy[i].toInt() xor 0x80).toByte()
            assertThrows<PhvException> { PhvReader.openWithDek(copy, sealed.dek) }
        }
    }

    @Test fun modifiedCiphertextAndTagAreRejected() {
        val sealed = sample(ByteArray(64) { it.toByte() })
        for (i in PhvFormat.HEADER_LENGTH_V1 until sealed.bytes.size) {
            val copy = sealed.bytes.copyOf(); copy[i] = (copy[i].toInt() xor 0x04).toByte()
            assertThrows<PhvException.PayloadAuthenticationFailed> { PhvReader.openWithDek(copy, sealed.dek) }
        }
    }

    @Test fun keySlotTransplantFromAnotherVaultIsRejected() {
        val a = sample("payload A".toByteArray()); val b = sample("payload B".toByteArray())
        val spliced = a.bytes.copyOf()
        System.arraycopy(b.bytes, PhvFormat.OFF_SALT, spliced, PhvFormat.OFF_SALT, PhvFormat.OFF_PAYLOAD_NONCE - PhvFormat.OFF_SALT)
        assertThrows<PhvException.PayloadAuthenticationFailed> { PhvReader.open(spliced, pw) }
    }

    // ---- structural validation ----

    @Test fun everyTruncationIsDetected() {
        val file = sample().bytes
        for (n in 0 until file.size) {
            val e = assertThrows<PhvException> { PhvReader.parseHeader(file.copyOf(n)) }
            assertTrue("length $n gave $e", e is PhvException.Truncated)
        }
    }

    @Test fun trailingDataIsRejected() {
        assertThrows<PhvException.MalformedHeader> { PhvReader.parseHeader(sample().bytes + byteArrayOf(0)) }
    }

    @Test fun invalidSignatureIsRejected() {
        assertThrows<PhvException.InvalidSignature> { PhvReader.parseHeader("PK\u0003\u0004 not a vault at all, long enough".toByteArray()) }
        assertThrows<PhvException.InvalidSignature> { PhvReader.parseHeader(byteArrayOf(0x50)) }
        val file = sample().bytes; file[1] = 'Q'.code.toByte()
        assertThrows<PhvException.InvalidSignature> { PhvReader.parseHeader(file) }
    }

    private fun patched(offset: Int, vararg bytes: Int): ByteArray {
        val file = sample().bytes
        bytes.forEachIndexed { i, b -> file[offset + i] = b.toByte() }
        return file
    }

    @Test fun unsupportedVersionsAreRejectedNotReinterpreted() {
        assertEquals(3, assertThrows<PhvException.UnsupportedVersion> { PhvReader.parseHeader(patched(8, 0, 3)) }.version)
        // Version 2 is known, but a version-2 header without the key-file flag is malformed, not reinterpreted.
        assertThrows<PhvException.MalformedHeader> { PhvReader.parseHeader(patched(8, 0, 2)) }
        assertEquals(0xFFFF, assertThrows<PhvException.UnsupportedVersion> { PhvReader.parseHeader(patched(8, 0xFF, 0xFF)) }.version)
        assertThrows<PhvException.MalformedHeader> { PhvReader.parseHeader(patched(8, 0, 0)) }
    }

    @Test fun malformedHeadersAreRejected() {
        assertThrows<PhvException.MalformedHeader> { PhvReader.parseHeader(patched(10, 0, 0xA1)) }      // header length
        assertThrows<PhvException.MalformedHeader> { PhvReader.parseHeader(patched(10, 0, 0x0C)) }
        assertThrows<PhvException.MalformedHeader> { PhvReader.parseHeader(patched(14, 0, 1)) }         // flags
        assertThrows<PhvException.MalformedHeader> { PhvReader.parseHeader(patched(28, 0, 0, 0, 0)) }   // content type
        assertThrows<PhvException.MalformedHeader> { PhvReader.parseHeader(patched(152, 0, 0, 0, 0, 0, 0, 0, 15)) } // payload < tag
        assertThrows<PhvException.Truncated> { PhvReader.parseHeader(patched(152, 0, 0, 0, 0, 0, 0, 1, 0)) }
        assertThrows<PhvException.ResourceLimitExceeded> { PhvReader.parseHeader(patched(152, 0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF)) }
        assertThrows<PhvException.MalformedHeader> { PhvReader.parseHeader(patched(152, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF)) }
    }

    @Test fun unsupportedAlgorithmsAreRejected() {
        assertThrows<PhvException.UnsupportedAlgorithm> { PhvReader.parseHeader(patched(12, 2)) }
        assertThrows<PhvException.UnsupportedAlgorithm> { PhvReader.parseHeader(patched(12, 0)) }
        assertThrows<PhvException.UnsupportedAlgorithm> { PhvReader.parseHeader(patched(13, 2)) }
    }

    @Test fun invalidKdfParametersAreRejectedBeforeAnyDerivation() {
        val start = System.nanoTime()
        assertThrows<PhvException.InvalidKdfParameters> { PhvReader.open(patched(16, 0, 0, 0x4B, 0xFF), pw) }       // 19455 KiB
        assertThrows<PhvException.InvalidKdfParameters> { PhvReader.open(patched(16, 0x7F, 0xFF, 0xFF, 0xFF), pw) } // 2 TiB
        assertThrows<PhvException.InvalidKdfParameters> { PhvReader.open(patched(16, 0xFF, 0xFF, 0xFF, 0xFF), pw) } // negative
        assertThrows<PhvException.InvalidKdfParameters> { PhvReader.open(patched(20, 0, 0, 0, 1), pw) }             // t = 1
        assertThrows<PhvException.InvalidKdfParameters> { PhvReader.open(patched(20, 0, 0, 0, 65), pw) }
        assertThrows<PhvException.InvalidKdfParameters> { PhvReader.open(patched(24, 0, 0, 0, 0), pw) }
        assertThrows<PhvException.InvalidKdfParameters> { PhvReader.open(patched(24, 0, 0, 0, 17), pw) }
        // In range for the format, above this device's limit:
        assertThrows<PhvException.ResourceLimitExceeded> {
            PhvReader.open(patched(16, 0, 0x10, 0, 0), pw, PhvLimits(maxArgon2MemoryKiB = 262_144))
        }
        // 7 rejected opens plus 8 sample() creations: must be far below the cost of running a hostile KDF setting.
        assertTrue("validation must happen before Argon2", System.nanoTime() - start < 20_000_000_000L)
    }

    @Test fun fileSizeLimitIsEnforced() {
        assertThrows<PhvException.ResourceLimitExceeded> { PhvReader.parseHeader(sample().bytes, PhvLimits(maxFileSize = 100)) }
    }

    @Test fun writerRejectsInvalidInput() {
        assertThrows<PhvException.InvalidKdfParameters> { PhvWriter.create(pw, Argon2Params(1024, 1, 1), TYPE, VAULT_ID, ByteArray(1)) }
        assertThrows<PhvException.InvalidKdfParameters> { PhvWriter.create(pw, Argon2Params(524_288, 3, 1), TYPE, VAULT_ID, ByteArray(1), maxArgon2MemoryKiB = 262_144) }
        assertThrows<PhvException.MalformedHeader> { PhvWriter.create(pw, FAST, TYPE, ByteArray(15), ByteArray(1)) }
        assertThrows<PhvException.MalformedHeader> { PhvWriter.create(pw, FAST, 0, VAULT_ID, ByteArray(1)) }
    }

    // ---- envelope behaviour ----

    @Test fun resealKeepsKeySlotAndUsesFreshNonce() {
        val sealed = sample("v1".toByteArray())
        val second = PhvWriter.reseal(sealed.header, sealed.dek, "v2 payload".toByteArray())
        assertArrayEquals(sealed.bytes.copyOfRange(0, PhvFormat.OFF_PAYLOAD_NONCE), second.copyOfRange(0, PhvFormat.OFF_PAYLOAD_NONCE))
        assertFalse(sealed.header.payloadNonce.contentEquals(PhvReader.parseHeader(second).payloadNonce))
        assertArrayEquals("v2 payload".toByteArray(), PhvReader.open(second, pw).payload)
        assertArrayEquals("v2 payload".toByteArray(), PhvReader.openWithDek(second, sealed.dek).payload)
    }

    @Test fun noncesSaltsAndKeysAreUniqueAcrossOperations() {
        val sealed = sample()
        val nonces = HashSet<String>()
        nonces.add(sealed.header.payloadNonce.toHex())
        var header = sealed.header
        repeat(500) {
            header = PhvReader.parseHeader(PhvWriter.reseal(header, sealed.dek, ByteArray(8)))
            assertTrue("payload nonce repeated", nonces.add(header.payloadNonce.toHex()))
        }
        val other = sample()
        assertFalse(sealed.dek.contentEquals(other.dek))
        assertFalse(sealed.header.salt.contentEquals(other.header.salt))
        assertFalse(sealed.header.wrapNonce.contentEquals(other.header.wrapNonce))
        assertFalse(sealed.header.wrapNonce.contentEquals(sealed.header.payloadNonce))
    }

    @Test fun resealRefusesARepeatedNonce() {
        val sealed = sample()
        val stuck = RandomSource { sealed.header.payloadNonce.copyOf() }
        assertThrows<IllegalStateException> { PhvWriter.reseal(sealed.header, sealed.dek, ByteArray(1), stuck) }
    }

    @Test fun masterPasswordChangeRewrapsWithFreshKeyMaterial() {
        val payload = "contents".toByteArray()
        val old = sample(payload)
        val newPw = "a different TEST-ONLY password".toCharArray()
        val changed = PhvWriter.create(newPw, Argon2Params(20_480, 3, 1), TYPE, old.header.vaultId, payload)
        assertArrayEquals(payload, PhvReader.open(changed.bytes, newPw).payload)
        assertThrows<PhvException.WrongPasswordOrCorruptKeySlot> { PhvReader.open(changed.bytes, pw) }
        assertThrows<PhvException.PayloadAuthenticationFailed> { PhvReader.openWithDek(changed.bytes, old.dek) }
        assertFalse(old.header.salt.contentEquals(changed.header.salt))
        assertFalse(old.header.wrappedDek.contentEquals(changed.header.wrappedDek))
        assertArrayEquals(old.header.vaultId, changed.header.vaultId)
        assertEquals(Argon2Params(20_480, 3, 1), changed.header.kdf)   // KDF upgrade travels with the change
    }
}

class AtomicFileWriterTest {
    private fun dir(): File = Files.createTempDirectory("phv-test").toFile()
    private fun cleanup(d: File) { AtomicFileWriter.faultInjector = null; d.deleteRecursively() }

    @Test fun writesNewFileAndReplacesExistingKeepingBackup() {
        val d = dir()
        try {
            val target = File(d, "v.phvault")
            AtomicFileWriter.replace(target, "one".toByteArray()) {}
            assertArrayEquals("one".toByteArray(), target.readBytes())
            assertFalse(AtomicFileWriter.backupFile(target).exists())
            AtomicFileWriter.replace(target, "two".toByteArray()) {}
            assertArrayEquals("two".toByteArray(), target.readBytes())
            assertArrayEquals("one".toByteArray(), AtomicFileWriter.backupFile(target).readBytes())
            assertFalse(AtomicFileWriter.tempFile(target).exists())
        } finally { cleanup(d) }
    }

    @Test fun failureAtAnyStepLeavesOriginalIntact() {
        for (step in 1..4) {
            val d = dir()
            try {
                val target = File(d, "v.phvault")
                AtomicFileWriter.replace(target, "original".toByteArray()) {}
                AtomicFileWriter.faultInjector = { s -> if (s == step) throw IOException("injected failure at step $s") }
                assertThrows<IOException> { AtomicFileWriter.replace(target, "replacement".toByteArray()) {} }
                assertArrayEquals("original".toByteArray(), target.readBytes())
                assertFalse(AtomicFileWriter.tempFile(target).exists())
            } finally { cleanup(d) }
        }
    }

    @Test fun failedVerificationLeavesOriginalIntact() {
        val d = dir()
        try {
            val target = File(d, "v.phvault")
            AtomicFileWriter.replace(target, "original".toByteArray()) {}
            assertThrows<IOException> { AtomicFileWriter.replace(target, "bad".toByteArray()) { throw IllegalStateException("does not decrypt") } }
            assertArrayEquals("original".toByteArray(), target.readBytes())
            assertFalse(AtomicFileWriter.tempFile(target).exists())
        } finally { cleanup(d) }
    }

    @Test fun verifierSeesTheBytesReadBackFromDisk() {
        val d = dir()
        try {
            var seen: ByteArray? = null
            AtomicFileWriter.replace(File(d, "v.phvault"), "payload".toByteArray()) { seen = it }
            assertArrayEquals("payload".toByteArray(), seen!!)
        } finally { cleanup(d) }
    }
}

/** Regression tests for the export path: a failed or partial export must never be left looking like a backup. */
class VerifiedExportTest {
    private val pw get() = "TEST-ONLY export password".toCharArray()
    private val vault = PhvWriter.create(pw, FAST, TYPE, VAULT_ID, "exported secret payload".toByteArray()).bytes
    private fun dir(): File = Files.createTempDirectory("phv-export").toFile()

    private fun fileTarget(file: File, output: (() -> java.io.OutputStream)? = null, discardWorks: Boolean = true) =
        com.patronhubdevs.phv.format.ExportTarget(
            openOutput = output ?: { java.io.FileOutputStream(file) },
            openInput = { java.io.FileInputStream(file) },
            discard = { if (discardWorks) (!file.exists() || file.delete()) else false },
        )

    private fun export(target: com.patronhubdevs.phv.format.ExportTarget) = com.patronhubdevs.phv.format.VerifiedExport.write(vault, target)
    private inline fun failure(block: () -> Unit) = assertThrows<com.patronhubdevs.phv.format.ExportFailedException>(block)

    @Test fun exportedFileImportsAndDecryptsWithTheMasterPassword() {
        val d = dir()
        try {
            val out = File(d, "backup.phvault")
            export(fileTarget(out))
            assertArrayEquals(vault, out.readBytes())                                     // encrypted, byte for byte
            assertFalse(String(out.readBytes(), Charsets.ISO_8859_1).contains("exported secret payload"))
            assertArrayEquals("exported secret payload".toByteArray(), PhvReader.open(out.readBytes(), pw).payload)
            assertThrows<PhvException.WrongPasswordOrCorruptKeySlot> { PhvReader.open(out.readBytes(), "wrong".toCharArray()) }
        } finally { d.deleteRecursively() }
    }

    @Test fun writeFailureHalfwayRemovesThePartialFile() {
        val d = dir()
        try {
            val out = File(d, "backup.phvault")
            val failing = {
                object : java.io.FileOutputStream(out) {
                    override fun write(b: ByteArray) { super.write(b, 0, b.size / 2); throw IOException("No space left on device") }
                }
            }
            val e = failure { export(fileTarget(out, failing)) }
            assertFalse(e.incompleteFileRemains)
            assertFalse(out.exists())
            assertTrue(e.reason.contains("No space left"))
        } finally { d.deleteRecursively() }
    }

    @Test fun unavailableStorageAndPermissionErrorsAreReportedAndCleanedUp() {
        val d = dir()
        try {
            val out = File(d, "backup.phvault").apply { writeBytes(ByteArray(0)) }       // empty document made by the picker
            val e1 = failure { export(fileTarget(out, { throw java.io.FileNotFoundException("storage removed") })) }
            assertFalse(e1.incompleteFileRemains); assertFalse(out.exists())
            out.writeBytes(ByteArray(0))
            val e2 = failure { export(fileTarget(out, { throw SecurityException("Permission Denial") })) }
            assertFalse(e2.incompleteFileRemains); assertFalse(out.exists())
        } finally { d.deleteRecursively() }
    }

    @Test fun silentlyTruncatedOrAlteredCopyIsNotReportedAsSuccess() {
        val d = dir()
        try {
            val out = File(d, "backup.phvault")
            val truncating = { object : java.io.FileOutputStream(out) { override fun write(b: ByteArray) = super.write(b, 0, b.size - 7) } }
            failure { export(fileTarget(out, truncating)) }
            assertFalse(out.exists())
            val corrupting = { object : java.io.FileOutputStream(out) { override fun write(b: ByteArray) = super.write(b.copyOf().also { it[200] = (it[200].toInt() xor 1).toByte() }) } }
            failure { export(fileTarget(out, corrupting)) }
            assertFalse(out.exists())
            // Destination already held a longer file and the provider did not truncate it.
            val appendingStale = { object : java.io.FileOutputStream(out) { override fun write(b: ByteArray) = super.write(b + ByteArray(32)) } }
            failure { export(fileTarget(out, appendingStale)) }
            assertFalse(out.exists())
        } finally { d.deleteRecursively() }
    }

    @Test fun whenCleanUpAlsoFailsTheCallerIsToldAFileRemains() {
        val d = dir()
        try {
            val out = File(d, "backup.phvault")
            val failing = { object : java.io.FileOutputStream(out) { override fun write(b: ByteArray) { super.write(b, 0, 10); throw IOException("I/O error") } } }
            val e = failure { export(fileTarget(out, failing, discardWorks = false)) }
            assertTrue(e.incompleteFileRemains)
            assertThrows<PhvException> { PhvReader.open(out.readBytes(), pw) }           // and that leftover does not open as a vault
        } finally { d.deleteRecursively() }
    }

    @Test fun plaintextOrNonVaultDataIsNeverExported() {
        val d = dir()
        try {
            val out = File(d, "backup.phvault").apply { writeBytes(ByteArray(0)) }
            val e = failure { com.patronhubdevs.phv.format.VerifiedExport.write("username,password\nalice,hunter2".toByteArray(), fileTarget(out)) }
            assertFalse(e.incompleteFileRemains); assertFalse(out.exists())
        } finally { d.deleteRecursively() }
    }
}

/** PHV version 2: a KeePass-compatible key file is part of the key. Vector C comes from tools/phv_reference.py. */
class PhvKeyFileTest {
    private val vectors = Properties().apply { PhvKeyFileTest::class.java.getResourceAsStream("/phv_v1_vectors.properties")!!.use { load(it) } }
    private fun v(name: String) = hex(vectors.getProperty(name))
    private val pw get() = "correct horse battery staple".toCharArray()

    @Test fun opensIndependentVersion2VectorWithItsKeyFile() {
        val kf = com.patronhubdevs.phv.crypto.KeePassKeyFile.key(v("c.keyfile"))
        assertArrayEquals(v("c.keyfile_key"), kf)
        val opened = PhvReader.open(v("c.file"), pw, keyFileKey = kf)
        assertArrayEquals(v("c.payload"), opened.payload)
        assertTrue(opened.header.requiresKeyFile)
        assertEquals(2, opened.header.formatVersion)
    }

    @Test fun version2WithoutOrWithWrongKeyFileIsRejected() {
        assertThrows<PhvException.KeyFileRequired> { PhvReader.open(v("c.file"), pw) }
        val wrong = v("c.keyfile_key").also { it[0] = (it[0].toInt() xor 1).toByte() }
        assertThrows<PhvException.WrongPasswordOrCorruptKeySlot> { PhvReader.open(v("c.file"), pw, keyFileKey = wrong) }
        assertThrows<PhvException.WrongPasswordOrCorruptKeySlot> {
            PhvReader.open(v("c.file"), "wrong".toCharArray(), keyFileKey = com.patronhubdevs.phv.crypto.KeePassKeyFile.key(v("c.keyfile")))
        }
    }

    @Test fun keyFileFlagCannotBeStripped() {
        // Turning a v2 file into a v1 header (version 1, flags 0) must not open without the key file.
        val f = v("c.file"); f[9] = 1; f[15] = 0
        assertThrows<PhvException> { PhvReader.open(f, pw) }
    }

    @Test fun writerProducesVersion2OnlyWithKeyFile() {
        val kf = ByteArray(32) { 7 }
        val withKey = PhvWriter.create(pw, FAST, TYPE, VAULT_ID, "x".toByteArray(), keyFileKey = kf)
        assertEquals(2, withKey.header.formatVersion); assertTrue(withKey.header.requiresKeyFile)
        assertArrayEquals("x".toByteArray(), PhvReader.open(withKey.bytes, pw, keyFileKey = kf).payload)
        val without = PhvWriter.create(pw, FAST, TYPE, VAULT_ID, "x".toByteArray())
        assertEquals(1, without.header.formatVersion); assertFalse(without.header.requiresKeyFile)
        assertArrayEquals("x".toByteArray(), PhvReader.open(without.bytes, pw, keyFileKey = kf).payload)   // ignored
        // Re-sealing keeps the key slot, so the key file stays required.
        val resealed = PhvWriter.reseal(withKey.header, withKey.dek, "y".toByteArray())
        assertThrows<PhvException.KeyFileRequired> { PhvReader.open(resealed, pw) }
    }
}
