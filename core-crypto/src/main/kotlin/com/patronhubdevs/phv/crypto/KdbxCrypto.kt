package com.patronhubdevs.phv.crypto

import org.bouncycastle.crypto.engines.AESEngine
import org.bouncycastle.crypto.engines.ChaCha7539Engine
import org.bouncycastle.crypto.engines.Salsa20Engine
import org.bouncycastle.crypto.generators.Argon2BytesGenerator
import org.bouncycastle.crypto.params.Argon2Parameters
import org.bouncycastle.crypto.params.KeyParameter
import org.bouncycastle.crypto.params.ParametersWithIV
import java.security.MessageDigest
import javax.crypto.BadPaddingException
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Primitives used by KeePass KDBX 3.1 / 4.x, all from maintained libraries (Bouncy Castle, the platform JCA).
 * Only what KDBX needs; PHV itself does not use any of these.
 */
object KdbxCrypto {

    fun sha256(vararg parts: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").run { parts.forEach { update(it) }; digest() }
    fun sha512(vararg parts: ByteArray): ByteArray = MessageDigest.getInstance("SHA-512").run { parts.forEach { update(it) }; digest() }

    fun hmacSha256(key: ByteArray, vararg parts: ByteArray): ByteArray =
        Mac.getInstance("HmacSHA256").run { init(SecretKeySpec(key, "HmacSHA256")); parts.forEach { update(it) }; doFinal() }

    /** Argon2 (type d or id, version 0x13) as KeePass uses it: the composite key is the "password". */
    fun argon2(type: Argon2Type, password: ByteArray, salt: ByteArray, memoryKiB: Int, iterations: Int, parallelism: Int, version: Int): ByteArray {
        val builder = Argon2Parameters.Builder(if (type == Argon2Type.D) Argon2Parameters.ARGON2_d else Argon2Parameters.ARGON2_id)
            .withVersion(version)
            .withSalt(salt)
            .withMemoryAsKB(memoryKiB)
            .withIterations(iterations)
            .withParallelism(parallelism)
        val generator = Argon2BytesGenerator()
        generator.init(builder.build())
        val out = ByteArray(32)
        generator.generateBytes(password, out)
        return out
    }

    enum class Argon2Type { D, ID }

    /** KeePass "AES-KDF": [rounds] AES-256-ECB encryptions of both 16-byte halves, then SHA-256. */
    fun aesKdf(compositeKey: ByteArray, seed: ByteArray, rounds: Long): ByteArray {
        if (seed.size != 32) throw CryptoParameterException("AES-KDF seed must be 32 bytes")
        val engine = AESEngine()
        engine.init(true, KeyParameter(seed))
        val block = compositeKey.copyOf()
        try {
            var r = 0L
            while (r < rounds) {
                engine.processBlock(block, 0, block, 0)
                engine.processBlock(block, 16, block, 16)
                r++
            }
            return sha256(block)
        } finally {
            block.wipe()
        }
    }

    fun aesCbcDecrypt(key: ByteArray, iv: ByteArray, data: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/CBC/PKCS5Padding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), IvParameterSpec(iv))
        return try {
            cipher.doFinal(data)
        } catch (e: BadPaddingException) {
            throw AuthenticationFailedException()
        } catch (e: javax.crypto.IllegalBlockSizeException) {
            throw AuthenticationFailedException()
        }
    }

    fun aesCbcEncrypt(key: ByteArray, iv: ByteArray, data: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/CBC/PKCS5Padding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), IvParameterSpec(iv))
        return cipher.doFinal(data)
    }

    /** RFC 7539 ChaCha20 (96-bit nonce, counter from 0), as KeePass uses for the KDBX 4 cipher and inner stream. */
    fun chaCha20(key: ByteArray, nonce: ByteArray): StreamXor {
        val engine = ChaCha7539Engine()
        engine.init(true, ParametersWithIV(KeyParameter(key), nonce))
        return StreamXor { input -> ByteArray(input.size).also { engine.processBytes(input, 0, input.size, it, 0) } }
    }

    /** Salsa20 with the fixed KDBX 3 nonce, for protected values in KDBX 3.1 files. */
    fun salsa20(key: ByteArray, nonce: ByteArray): StreamXor {
        val engine = Salsa20Engine()
        engine.init(true, ParametersWithIV(KeyParameter(key), nonce))
        return StreamXor { input -> ByteArray(input.size).also { engine.processBytes(input, 0, input.size, it, 0) } }
    }

    /** A running keystream: each call continues where the previous one stopped. */
    fun interface StreamXor {
        fun xor(input: ByteArray): ByteArray
    }
}
