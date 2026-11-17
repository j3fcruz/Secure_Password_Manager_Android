package com.patronhubdevs.phv.crypto

import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.generators.Argon2BytesGenerator
import org.bouncycastle.crypto.generators.HKDFBytesGenerator
import org.bouncycastle.crypto.params.Argon2Parameters
import org.bouncycastle.crypto.params.HKDFParameters
import java.nio.ByteBuffer
import java.nio.CharBuffer
import java.nio.charset.CodingErrorAction
import java.security.GeneralSecurityException
import java.security.SecureRandom
import java.text.Normalizer
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/** Thrown for misuse of the crypto layer (bad key length, bad parameters). Never carries secrets. */
class CryptoParameterException(message: String) : IllegalArgumentException(message)

/** Thrown when an AEAD authentication tag does not verify. No plaintext is ever released. */
class AuthenticationFailedException : GeneralSecurityException("authentication tag mismatch")

/** Best-effort overwrite of a secret buffer. See PHV_KEY_MANAGEMENT.md for what this cannot guarantee. */
fun ByteArray.wipe() = java.util.Arrays.fill(this, 0)
fun CharArray.wipe() = java.util.Arrays.fill(this, '\u0000')

/** Source of cryptographic randomness. Production code uses [SystemRandom]; tests inject fixed TEST-ONLY bytes. */
fun interface RandomSource {
    fun bytes(count: Int): ByteArray
}

object SystemRandom : RandomSource {
    private val secureRandom = SecureRandom()
    override fun bytes(count: Int): ByteArray = ByteArray(count).also { secureRandom.nextBytes(it) }
}

/** Argon2id (v1.3) cost parameters, with the PHV v1 acceptance window. */
data class Argon2Params(val memoryKiB: Int, val iterations: Int, val parallelism: Int) {

    /** @throws CryptoParameterException when outside the PHV v1 window or above [maxMemoryKiB]. */
    fun validate(maxMemoryKiB: Int = MAX_MEMORY_KIB) {
        if (memoryKiB < MIN_MEMORY_KIB || memoryKiB > MAX_MEMORY_KIB) {
            throw CryptoParameterException("Argon2 memory out of range")
        }
        if (memoryKiB > maxMemoryKiB) throw CryptoParameterException("Argon2 memory exceeds local limit")
        if (iterations < MIN_ITERATIONS || iterations > MAX_ITERATIONS) {
            throw CryptoParameterException("Argon2 iterations out of range")
        }
        if (parallelism < MIN_PARALLELISM || parallelism > MAX_PARALLELISM) {
            throw CryptoParameterException("Argon2 parallelism out of range")
        }
    }

    companion object {
        const val MIN_MEMORY_KIB = 19_456       // 19 MiB
        const val MAX_MEMORY_KIB = 1_048_576    // 1 GiB
        const val MIN_ITERATIONS = 2
        const val MAX_ITERATIONS = 64
        const val MIN_PARALLELISM = 1
        const val MAX_PARALLELISM = 16
        /** Secure default used when no device benchmark has been run. */
        val DEFAULT = Argon2Params(memoryKiB = 65_536, iterations = 3, parallelism = 1)
    }
}

object Argon2id {
    const val OUTPUT_LENGTH = 32
    const val MIN_SALT_LENGTH = 16

    /** Derives [OUTPUT_LENGTH] bytes. Parameters are validated before any memory is allocated. */
    fun derive(
        password: ByteArray,
        salt: ByteArray,
        params: Argon2Params,
        maxMemoryKiB: Int = Argon2Params.MAX_MEMORY_KIB,
    ): ByteArray {
        params.validate(maxMemoryKiB)
        if (salt.size < MIN_SALT_LENGTH) throw CryptoParameterException("Argon2 salt too short")
        return deriveRaw(password, salt, params.memoryKiB, params.iterations, params.parallelism, OUTPUT_LENGTH)
    }

    /**
     * Unvalidated entry point. Exists for known-answer tests (RFC 9106 uses parameters below the PHV window)
     * and for benchmarking. Application code must call [derive].
     */
    fun deriveRaw(
        password: ByteArray,
        salt: ByteArray,
        memoryKiB: Int,
        iterations: Int,
        parallelism: Int,
        outputLength: Int,
        secret: ByteArray? = null,
        associatedData: ByteArray? = null,
    ): ByteArray {
        val builder = Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
            .withVersion(Argon2Parameters.ARGON2_VERSION_13)
            .withSalt(salt)
            .withMemoryAsKB(memoryKiB)
            .withIterations(iterations)
            .withParallelism(parallelism)
        if (secret != null) builder.withSecret(secret)
        if (associatedData != null) builder.withAdditional(associatedData)
        val generator = Argon2BytesGenerator()
        generator.init(builder.build())
        val out = ByteArray(outputLength)
        generator.generateBytes(password, out)
        return out
    }
}

object HkdfSha256 {
    /** RFC 5869 extract-and-expand. A null [salt] means the RFC's all-zero default salt. */
    fun derive(inputKey: ByteArray, salt: ByteArray?, info: ByteArray, length: Int): ByteArray {
        if (length < 1 || length > 255 * 32) throw CryptoParameterException("HKDF length out of range")
        val generator = HKDFBytesGenerator(SHA256Digest())
        generator.init(HKDFParameters(inputKey, salt, info))
        val out = ByteArray(length)
        generator.generateBytes(out, 0, length)
        return out
    }
}

/** AES-256-GCM with a 96-bit nonce and a 128-bit tag. Output layout is ciphertext || tag. */
object AesGcm {
    const val KEY_LENGTH = 32
    const val NONCE_LENGTH = 12
    const val TAG_LENGTH = 16
    private const val TRANSFORMATION = "AES/GCM/NoPadding"

    fun seal(key: ByteArray, nonce: ByteArray, associatedData: ByteArray, plaintext: ByteArray): ByteArray {
        val cipher = init(Cipher.ENCRYPT_MODE, key, nonce)
        cipher.updateAAD(associatedData)
        return cipher.doFinal(plaintext)
    }

    /** @throws AuthenticationFailedException when the tag does not verify; nothing is returned in that case. */
    fun open(key: ByteArray, nonce: ByteArray, associatedData: ByteArray, sealed: ByteArray): ByteArray {
        if (sealed.size < TAG_LENGTH) throw AuthenticationFailedException()
        val cipher = init(Cipher.DECRYPT_MODE, key, nonce)
        cipher.updateAAD(associatedData)
        return try {
            cipher.doFinal(sealed)
        } catch (e: AEADBadTagException) {
            throw AuthenticationFailedException()
        }
    }

    private fun init(mode: Int, key: ByteArray, nonce: ByteArray): Cipher {
        if (key.size != KEY_LENGTH) throw CryptoParameterException("AES-256 key must be 32 bytes")
        if (nonce.size != NONCE_LENGTH) throw CryptoParameterException("GCM nonce must be 12 bytes")
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(mode, SecretKeySpec(key, "AES"), GCMParameterSpec(TAG_LENGTH * 8, nonce))
        return cipher
    }
}

/** Converts a master password to the exact byte string fed to Argon2id (see PHV_FORMAT_SPEC.md section 6). */
object PasswordEncoding {
    /**
     * UTF-8 of the NFC-normalised password. Pure ASCII input is already NFC and is encoded without creating
     * an immutable String. Non-ASCII input goes through java.text.Normalizer, which does create a String that
     * cannot be wiped; this is a documented limitation.
     * @throws CryptoParameterException for unpaired surrogates.
     */
    fun encode(password: CharArray): ByteArray {
        val ascii = password.all { it.code < 0x80 }
        val source: CharBuffer =
            if (ascii) CharBuffer.wrap(password)
            else CharBuffer.wrap(Normalizer.normalize(CharBuffer.wrap(password), Normalizer.Form.NFC))
        val encoder = Charsets.UTF_8.newEncoder()
            .onMalformedInput(CodingErrorAction.REPORT)
            .onUnmappableCharacter(CodingErrorAction.REPORT)
        val buffer: ByteBuffer = try {
            encoder.encode(source)
        } catch (e: java.nio.charset.CharacterCodingException) {
            throw CryptoParameterException("password is not valid Unicode")
        }
        val out = ByteArray(buffer.remaining())
        buffer.get(out)
        if (buffer.hasArray()) java.util.Arrays.fill(buffer.array(), 0)
        return out
    }
}

/** Chooses Argon2id cost parameters from a measurement on the device that will do the unlocking. */
object KdfCalibration {
    const val PREFERRED_MEMORY_KIB = 65_536
    const val FALLBACK_MEMORY_KIB = 32_768
    const val MIN_CHOSEN_ITERATIONS = 3
    const val MAX_CHOSEN_ITERATIONS = 12

    /** Wall-clock milliseconds of one Argon2id pass at [memoryKiB] (always at least 1). */
    fun measurePassMillis(memoryKiB: Int): Long {
        val start = System.nanoTime()
        Argon2id.deriveRaw(ByteArray(16), ByteArray(32), memoryKiB, 1, 1, Argon2id.OUTPUT_LENGTH).wipe()
        return ((System.nanoTime() - start) / 1_000_000).coerceAtLeast(1)
    }

    /** Iterations that bring the unlock time close to [targetMillis], never fewer than [MIN_CHOSEN_ITERATIONS]. */
    fun choose(memoryKiB: Int, millisPerPass: Long, targetMillis: Long): Argon2Params {
        val iterations = (targetMillis / millisPerPass.coerceAtLeast(1)).toInt()
            .coerceIn(MIN_CHOSEN_ITERATIONS, MAX_CHOSEN_ITERATIONS)
        return Argon2Params(memoryKiB, iterations, 1).also { it.validate() }
    }

    /**
     * Benchmarks this device. Starts at 64 MiB; if even the minimum iteration count would take more than three
     * times the target, or the allocation fails, falls back to 32 MiB.
     */
    fun calibrate(maxMemoryKiB: Int, targetMillis: Long = 1_000): Argon2Params {
        val first = minOf(PREFERRED_MEMORY_KIB, maxMemoryKiB).coerceAtLeast(Argon2Params.MIN_MEMORY_KIB)
        val perPass = try {
            measurePassMillis(first)
        } catch (e: OutOfMemoryError) {
            Long.MAX_VALUE / 4
        }
        if (perPass * MIN_CHOSEN_ITERATIONS > targetMillis * 3 && first > FALLBACK_MEMORY_KIB) {
            return choose(FALLBACK_MEMORY_KIB, measurePassMillis(FALLBACK_MEMORY_KIB), targetMillis)
        }
        return choose(first, perPass, targetMillis)
    }
}
