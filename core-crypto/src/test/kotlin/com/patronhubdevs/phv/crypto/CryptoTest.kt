package com.patronhubdevs.phv.crypto

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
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

class CryptoTest {
    private val cross = Properties().apply {
        CryptoTest::class.java.getResourceAsStream("/crypto_crosscheck.properties")!!.use { load(it) }
    }
    private fun v(name: String) = hex(cross.getProperty(name))

    // ---- Argon2id ----

    /** RFC 9106 section 5.3 known-answer test. */
    @Test fun argon2idMatchesRfc9106Vector() {
        val out = Argon2id.deriveRaw(
            password = ByteArray(32) { 1 }, salt = ByteArray(16) { 2 }, memoryKiB = 32, iterations = 3,
            parallelism = 4, outputLength = 32, secret = ByteArray(8) { 3 }, associatedData = ByteArray(12) { 4 },
        )
        assertEquals("0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659", out.toHex())
    }

    /** Same inputs through the reference C implementation (argon2-cffi); see tools/phv_reference.py. */
    @Test fun argon2idMatchesReferenceImplementation() {
        val out = Argon2id.derive(v("argon2.password"), v("argon2.salt"), Argon2Params(19_456, 2, 1))
        assertArrayEquals(v("argon2.output"), out)
    }

    @Test fun argon2idIsDeterministicAndSaltAndPasswordSensitive() {
        val p = Argon2Params(19_456, 2, 1)
        val a = Argon2id.derive("pw".toByteArray(), ByteArray(32) { 7 }, p)
        assertArrayEquals(a, Argon2id.derive("pw".toByteArray(), ByteArray(32) { 7 }, p))
        assertFalse(a.contentEquals(Argon2id.derive("pw".toByteArray(), ByteArray(32) { 8 }, p)))
        assertFalse(a.contentEquals(Argon2id.derive("pW".toByteArray(), ByteArray(32) { 7 }, p)))
        assertFalse(a.contentEquals(Argon2id.derive("pw".toByteArray(), ByteArray(32) { 7 }, Argon2Params(19_456, 3, 1))))
    }

    @Test fun kdfParametersOutsideWindowAreRejected() {
        val bad = listOf(
            Argon2Params(19_455, 2, 1), Argon2Params(1_048_577, 2, 1), Argon2Params(0, 2, 1), Argon2Params(-1, 2, 1),
            Argon2Params(65_536, 1, 1), Argon2Params(65_536, 65, 1), Argon2Params(65_536, 0, 1),
            Argon2Params(65_536, 3, 0), Argon2Params(65_536, 3, 17), Argon2Params(Int.MAX_VALUE, 3, 1),
        )
        for (p in bad) assertThrows<CryptoParameterException> { p.validate() }
        listOf(Argon2Params(19_456, 2, 1), Argon2Params(1_048_576, 64, 16), Argon2Params.DEFAULT).forEach { it.validate() }
    }

    @Test fun kdfLocalMemoryLimitIsEnforcedBeforeDerivation() {
        val start = System.nanoTime()
        assertThrows<CryptoParameterException> {
            Argon2id.derive(ByteArray(1), ByteArray(32), Argon2Params(1_048_576, 64, 1), maxMemoryKiB = 262_144)
        }
        assertTrue("rejection must not run the KDF", (System.nanoTime() - start) < 1_000_000_000L)
    }

    @Test fun shortSaltIsRejected() {
        assertThrows<CryptoParameterException> { Argon2id.derive(ByteArray(4), ByteArray(15), Argon2Params(19_456, 2, 1)) }
    }

    // ---- HKDF ----

    /** RFC 5869 appendix A.1. */
    @Test fun hkdfMatchesRfc5869Case1() {
        val okm = HkdfSha256.derive(ByteArray(22) { 0x0b }, hex("000102030405060708090a0b0c"), hex("f0f1f2f3f4f5f6f7f8f9"), 42)
        assertEquals("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865", okm.toHex())
    }

    @Test fun hkdfWithoutSaltMatchesOpenSsl() {
        assertArrayEquals(v("hkdf.nosalt.output"), HkdfSha256.derive(v("hkdf.nosalt.ikm"), null, v("hkdf.nosalt.info"), 32))
    }

    @Test fun hkdfInfoSeparatesKeys() {
        val ikm = ByteArray(32) { 9 }
        assertFalse(HkdfSha256.derive(ikm, null, "a".toByteArray(), 32).contentEquals(HkdfSha256.derive(ikm, null, "b".toByteArray(), 32)))
        assertThrows<CryptoParameterException> { HkdfSha256.derive(ikm, null, ByteArray(0), 0) }
    }

    // ---- AES-256-GCM ----

    @Test fun gcmMatchesOpenSsl() {
        val sealed = AesGcm.seal(v("gcm.key"), v("gcm.nonce"), v("gcm.aad"), v("gcm.plaintext"))
        assertArrayEquals(v("gcm.sealed"), sealed)
        assertArrayEquals(v("gcm.plaintext"), AesGcm.open(v("gcm.key"), v("gcm.nonce"), v("gcm.aad"), sealed))
    }

    @Test fun gcmRejectsEveryModifiedByteOfCiphertextAndTag() {
        val key = SystemRandom.bytes(32); val nonce = SystemRandom.bytes(12); val aad = "aad".toByteArray()
        val sealed = AesGcm.seal(key, nonce, aad, "some secret plaintext".toByteArray())
        for (i in sealed.indices) {
            val copy = sealed.copyOf(); copy[i] = (copy[i].toInt() xor 0x01).toByte()
            assertThrows<AuthenticationFailedException> { AesGcm.open(key, nonce, aad, copy) }
        }
    }

    @Test fun gcmRejectsModifiedAadWrongKeyWrongNonceAndTruncation() {
        val key = SystemRandom.bytes(32); val nonce = SystemRandom.bytes(12)
        val sealed = AesGcm.seal(key, nonce, "aad".toByteArray(), "plaintext".toByteArray())
        assertThrows<AuthenticationFailedException> { AesGcm.open(key, nonce, "aae".toByteArray(), sealed) }
        assertThrows<AuthenticationFailedException> { AesGcm.open(SystemRandom.bytes(32), nonce, "aad".toByteArray(), sealed) }
        assertThrows<AuthenticationFailedException> { AesGcm.open(key, SystemRandom.bytes(12), "aad".toByteArray(), sealed) }
        assertThrows<AuthenticationFailedException> { AesGcm.open(key, nonce, "aad".toByteArray(), sealed.copyOf(sealed.size - 1)) }
        assertThrows<AuthenticationFailedException> { AesGcm.open(key, nonce, "aad".toByteArray(), ByteArray(15)) }
    }

    @Test fun gcmRejectsWrongKeyAndNonceSizes() {
        assertThrows<CryptoParameterException> { AesGcm.seal(ByteArray(16), ByteArray(12), ByteArray(0), ByteArray(1)) }
        assertThrows<CryptoParameterException> { AesGcm.seal(ByteArray(32), ByteArray(16), ByteArray(0), ByteArray(1)) }
    }

    // ---- password encoding, randomness, wiping ----

    @Test fun passwordEncodingIsUtf8OfNfc() {
        assertArrayEquals("abc123".toByteArray(), PasswordEncoding.encode("abc123".toCharArray()))
        val composed = "\u00e9".toCharArray()            // e-acute, one code point
        val decomposed = "e\u0301".toCharArray()         // e + combining acute
        assertArrayEquals(hex("c3a9"), PasswordEncoding.encode(composed))
        assertArrayEquals(PasswordEncoding.encode(composed), PasswordEncoding.encode(decomposed))
        assertThrows<CryptoParameterException> { PasswordEncoding.encode(charArrayOf('a', '\uD800')) }
    }

    @Test fun systemRandomReturnsRequestedLengthsAndDistinctValues() {
        assertEquals(32, SystemRandom.bytes(32).size)
        val seen = HashSet<String>()
        repeat(2000) { assertTrue(seen.add(SystemRandom.bytes(12).toHex())) }
    }

    @Test fun wipeClearsBuffers() {
        val b = byteArrayOf(1, 2, 3); b.wipe(); assertArrayEquals(ByteArray(3), b)
        val c = charArrayOf('a', 'b'); c.wipe(); assertEquals("\u0000\u0000", String(c))
    }
}

class KdfCalibrationTest {
    @Test fun chosenParametersAlwaysValidAndNeverBelowMinimumIterations() {
        assertEquals(Argon2Params(65_536, 3, 1), KdfCalibration.choose(65_536, 900, 1_000))
        assertEquals(Argon2Params(65_536, 5, 1), KdfCalibration.choose(65_536, 200, 1_000))
        assertEquals(Argon2Params(65_536, 12, 1), KdfCalibration.choose(65_536, 1, 1_000))
        assertEquals(Argon2Params(32_768, 3, 1), KdfCalibration.choose(32_768, 5_000, 1_000))
    }

    @Test fun calibrationOnThisMachineProducesAcceptableParameters() {
        val p = KdfCalibration.calibrate(maxMemoryKiB = 262_144, targetMillis = 300)
        p.validate()
        assertTrue(p.memoryKiB >= 32_768 && p.iterations >= 3)
        assertEquals(32_768, KdfCalibration.calibrate(maxMemoryKiB = 32_768, targetMillis = 300).memoryKiB)
    }
}

class KeePassKeyFileTest {
    @Test fun generatedKeyFilesAreXml20WithAValidCheckValue() {
        val file = KeePassKeyFile.generate()
        val text = String(file, Charsets.UTF_8)
        assertTrue(text.contains("<Version>2.0</Version>") && text.contains("<Data Hash=\""))
        assertEquals(32, KeePassKeyFile.key(file).size)
        assertFalse(KeePassKeyFile.key(file).contentEquals(KeePassKeyFile.key(KeePassKeyFile.generate())))
    }

    @Test fun damagedXmlKeyFileIsRejected() {
        val text = String(KeePassKeyFile.generate(), Charsets.UTF_8)
        val i = text.indexOf("\t\t\t") + 3
        val damaged = text.substring(0, i) + (if (text[i] == '0') '1' else '0') + text.substring(i + 1)
        assertThrows<KeyFileException> { KeePassKeyFile.key(damaged.toByteArray()) }
        assertThrows<KeyFileException> { KeePassKeyFile.key(ByteArray(0)) }
    }

    @Test fun binaryHexAndOtherFilesFollowKeePassRules() {
        val raw = ByteArray(32) { it.toByte() }
        assertArrayEquals(raw, KeePassKeyFile.key(raw))
        assertArrayEquals(raw, KeePassKeyFile.key(raw.toHex().toByteArray()))
        val other = "any file at all".toByteArray()
        assertArrayEquals(java.security.MessageDigest.getInstance("SHA-256").digest(other), KeePassKeyFile.key(other))
        val v1 = "<?xml version=\"1.0\"?><KeyFile><Meta><Version>1.00</Version></Meta><Key><Data>${java.util.Base64.getEncoder().encodeToString(raw)}</Data></Key></KeyFile>"
        assertArrayEquals(raw, KeePassKeyFile.key(v1.toByteArray()))
        val doctype = "<?xml version=\"1.0\"?><!DOCTYPE x [<!ENTITY e \"y\">]><KeyFile><Meta><Version>2.0</Version></Meta></KeyFile>"
        // Never parsed as XML (no entity expansion); like any other non-key-file data it is hashed.
        assertArrayEquals(java.security.MessageDigest.getInstance("SHA-256").digest(doctype.toByteArray()), KeePassKeyFile.key(doctype.toByteArray()))
    }

    @Test fun compositeKeyMatchesKeePassDefinition() {
        val kf = ByteArray(32) { 9 }
        val md = java.security.MessageDigest.getInstance("SHA-256")
        val expected = md.digest(md.digest("password".toByteArray()) + kf)
        assertArrayEquals(expected, KeePassKeyFile.kdbxCompositeKey("password".toCharArray(), kf))
        assertArrayEquals(md.digest(md.digest("password".toByteArray())), KeePassKeyFile.kdbxCompositeKey("password".toCharArray(), null))
        assertArrayEquals(md.digest(kf), KeePassKeyFile.kdbxCompositeKey(null, kf))
        assertThrows<KeyFileException> { KeePassKeyFile.kdbxCompositeKey(CharArray(0), null) }
    }
}
