package com.patronhubdevs.phv.format

import com.patronhubdevs.phv.crypto.AesGcm
import com.patronhubdevs.phv.crypto.Argon2Params
import com.patronhubdevs.phv.crypto.Argon2id
import com.patronhubdevs.phv.crypto.AuthenticationFailedException
import com.patronhubdevs.phv.crypto.CryptoParameterException
import com.patronhubdevs.phv.crypto.HkdfSha256
import com.patronhubdevs.phv.crypto.PasswordEncoding
import com.patronhubdevs.phv.crypto.RandomSource
import com.patronhubdevs.phv.crypto.SystemRandom
import com.patronhubdevs.phv.crypto.wipe
import java.nio.ByteBuffer

/** Result of opening a vault. The caller owns [dek] and [payload] and must wipe them when done. */
class OpenedPhv(val header: PhvHeader, val payload: ByteArray, val dek: ByteArray)

/** Result of creating a vault. The caller owns [dek]. */
class SealedPhv(val bytes: ByteArray, val header: PhvHeader, val dek: ByteArray)

object PhvReader {

    /**
     * Validates everything that can be validated without a key, in the order given in the specification.
     * Runs before any large allocation and before Argon2id.
     */
    fun parseHeader(file: ByteArray, limits: PhvLimits = PhvLimits()): PhvHeader {
        if (file.size.toLong() > minOf(limits.maxFileSize, PhvFormat.MAX_FILE_SIZE)) {
            throw PhvException.ResourceLimitExceeded("file size")
        }
        val magic = PhvFormat.MAGIC
        for (i in 0 until minOf(file.size, magic.size)) {
            if (file[i] != magic[i]) throw PhvException.InvalidSignature()
        }
        if (file.size < PhvFormat.MIN_PREFIX) throw PhvException.Truncated()
        val b = ByteBuffer.wrap(file)
        val version = b.getShort(PhvFormat.OFF_VERSION).toInt() and 0xFFFF
        if (version == 0) throw PhvException.MalformedHeader("version 0")
        if (version != PhvFormat.VERSION_1 && version != PhvFormat.VERSION_2) throw PhvException.UnsupportedVersion(version)
        val headerLength = b.getShort(PhvFormat.OFF_HEADER_LENGTH).toInt() and 0xFFFF
        if (headerLength != PhvFormat.HEADER_LENGTH_V1) throw PhvException.MalformedHeader("header length")
        if (file.size < headerLength) throw PhvException.Truncated()

        val kdfId = file[PhvFormat.OFF_KDF_ID].toInt() and 0xFF
        if (kdfId != PhvFormat.KDF_ARGON2ID_V13) throw PhvException.UnsupportedAlgorithm("KDF $kdfId")
        val aeadId = file[PhvFormat.OFF_AEAD_ID].toInt() and 0xFF
        if (aeadId != PhvFormat.AEAD_AES_256_GCM) throw PhvException.UnsupportedAlgorithm("AEAD $aeadId")
        val flags = b.getShort(PhvFormat.OFF_FLAGS).toInt() and 0xFFFF
        val allowedFlags = if (version == PhvFormat.VERSION_2) PhvFormat.FLAG_KEY_FILE else 0
        if (flags != allowedFlags) throw PhvException.MalformedHeader("flags do not match format version")

        val memory = b.getInt(PhvFormat.OFF_KDF_MEMORY)
        val iterations = b.getInt(PhvFormat.OFF_KDF_ITERATIONS)
        val parallelism = b.getInt(PhvFormat.OFF_KDF_PARALLELISM)
        if (memory < 0 || iterations < 0 || parallelism < 0) throw PhvException.InvalidKdfParameters("out of range")
        val kdf = Argon2Params(memory, iterations, parallelism)
        try {
            kdf.validate()
        } catch (e: CryptoParameterException) {
            throw PhvException.InvalidKdfParameters(e.message ?: "out of range")
        }
        if (kdf.memoryKiB > limits.maxArgon2MemoryKiB) throw PhvException.ResourceLimitExceeded("Argon2 memory")

        val contentType = b.getInt(PhvFormat.OFF_CONTENT_TYPE)
        if (contentType == 0) throw PhvException.MalformedHeader("content type 0")

        val payloadLength = b.getLong(PhvFormat.OFF_PAYLOAD_LENGTH)
        if (payloadLength < PhvFormat.TAG_LENGTH) throw PhvException.MalformedHeader("payload length")
        if (payloadLength > PhvFormat.MAX_PAYLOAD_CIPHERTEXT) throw PhvException.ResourceLimitExceeded("payload length")
        val expected = headerLength + payloadLength
        if (file.size < expected) throw PhvException.Truncated()
        if (file.size > expected) throw PhvException.MalformedHeader("trailing data after payload")

        return PhvHeader(
            formatVersion = version, kdfId = kdfId, aeadId = aeadId, flags = flags, kdf = kdf,
            contentType = contentType,
            vaultId = file.copyOfRange(PhvFormat.OFF_VAULT_ID, PhvFormat.OFF_SALT),
            salt = file.copyOfRange(PhvFormat.OFF_SALT, PhvFormat.OFF_WRAP_NONCE),
            wrapNonce = file.copyOfRange(PhvFormat.OFF_WRAP_NONCE, PhvFormat.OFF_WRAPPED_DEK),
            wrappedDek = file.copyOfRange(PhvFormat.OFF_WRAPPED_DEK, PhvFormat.OFF_PAYLOAD_NONCE),
            payloadNonce = file.copyOfRange(PhvFormat.OFF_PAYLOAD_NONCE, PhvFormat.OFF_PAYLOAD_LENGTH),
            payloadCiphertextLength = payloadLength,
        )
    }

    /**
     * Unlocks with the master password and, for a vault that requires one, the 32-byte key from its key file
     * ([com.patronhubdevs.phv.crypto.KeePassKeyFile.key]). A key file given for a vault that does not use one is
     * ignored. Inputs are not modified; the caller wipes them.
     */
    fun open(file: ByteArray, password: CharArray, limits: PhvLimits = PhvLimits(), keyFileKey: ByteArray? = null): OpenedPhv {
        val header = parseHeader(file, limits)
        if (header.requiresKeyFile && keyFileKey == null) throw PhvException.KeyFileRequired()
        val dek = unwrapDek(file, header, password, limits, if (header.requiresKeyFile) keyFileKey else null)
        try {
            return OpenedPhv(header, decryptPayload(file, dek), dek)
        } catch (e: PhvException) {
            dek.wipe()
            throw e
        }
    }

    /** Unlocks with a DEK obtained elsewhere (the device-bound biometric copy). [dek] is copied, not retained. */
    fun openWithDek(file: ByteArray, dek: ByteArray, limits: PhvLimits = PhvLimits()): OpenedPhv {
        val header = parseHeader(file, limits)
        if (dek.size != PhvFormat.DEK_LENGTH) throw PhvException.PayloadAuthenticationFailed()
        return OpenedPhv(header, decryptPayload(file, dek), dek.copyOf())
    }

    private fun unwrapDek(file: ByteArray, header: PhvHeader, password: CharArray, limits: PhvLimits, keyFileKey: ByteArray?): ByteArray {
        val kek = PhvKeys.deriveKek(password, header.salt, header.kdf, limits.maxArgon2MemoryKiB, keyFileKey)
        try {
            return AesGcm.open(kek, header.wrapNonce, file.copyOfRange(0, PhvFormat.WRAP_AAD_LENGTH), header.wrappedDek)
        } catch (e: AuthenticationFailedException) {
            throw PhvException.WrongPasswordOrCorruptKeySlot()
        } finally {
            kek.wipe()
        }
    }

    private fun decryptPayload(file: ByteArray, dek: ByteArray): ByteArray {
        val key = PhvKeys.payloadKey(dek)
        try {
            val nonce = file.copyOfRange(PhvFormat.OFF_PAYLOAD_NONCE, PhvFormat.OFF_PAYLOAD_LENGTH)
            val aad = file.copyOfRange(0, PhvFormat.HEADER_LENGTH_V1)
            val ciphertext = file.copyOfRange(PhvFormat.HEADER_LENGTH_V1, file.size)
            return AesGcm.open(key, nonce, aad, ciphertext)
        } catch (e: AuthenticationFailedException) {
            throw PhvException.PayloadAuthenticationFailed()
        } finally {
            key.wipe()
        }
    }
}

object PhvWriter {

    /**
     * Creates a complete vault file with a fresh DEK, salt and nonces. Also used for master-password changes
     * and KDF upgrades, which therefore always rotate the DEK.
     */
    fun create(
        password: CharArray,
        kdf: Argon2Params,
        contentType: Int,
        vaultId: ByteArray,
        payload: ByteArray,
        random: RandomSource = SystemRandom,
        maxArgon2MemoryKiB: Int = Argon2Params.MAX_MEMORY_KIB,
        /** 32-byte key from a KeePass-compatible key file; when given, the file is written as PHV version 2. */
        keyFileKey: ByteArray? = null,
    ): SealedPhv {
        if (keyFileKey != null && keyFileKey.size != 32) throw PhvException.MalformedHeader("key file key must be 32 bytes")
        val version = if (keyFileKey != null) PhvFormat.VERSION_2 else PhvFormat.VERSION_1
        val flags = if (keyFileKey != null) PhvFormat.FLAG_KEY_FILE else 0
        try {
            kdf.validate(maxArgon2MemoryKiB)
        } catch (e: CryptoParameterException) {
            throw PhvException.InvalidKdfParameters(e.message ?: "out of range")
        }
        if (contentType == 0) throw PhvException.MalformedHeader("content type 0")
        if (vaultId.size != PhvFormat.VAULT_ID_LENGTH) throw PhvException.MalformedHeader("vault id length")
        checkPayloadSize(payload)

        val dek = random.bytes(PhvFormat.DEK_LENGTH)
        val salt = random.bytes(PhvFormat.SALT_LENGTH)
        val wrapNonce = random.bytes(PhvFormat.NONCE_LENGTH)
        val payloadNonce = random.bytes(PhvFormat.NONCE_LENGTH)

        val unwrapped = PhvHeader(
            version, PhvFormat.KDF_ARGON2ID_V13, PhvFormat.AEAD_AES_256_GCM, flags, kdf, contentType,
            vaultId.copyOf(), salt, wrapNonce, ByteArray(PhvFormat.WRAPPED_DEK_LENGTH), payloadNonce,
            payload.size.toLong() + PhvFormat.TAG_LENGTH,
        )
        val wrapAad = unwrapped.encode().copyOfRange(0, PhvFormat.WRAP_AAD_LENGTH)
        val kek = PhvKeys.deriveKek(password, salt, kdf, maxArgon2MemoryKiB, keyFileKey)
        val wrappedDek = try {
            AesGcm.seal(kek, wrapNonce, wrapAad, dek)
        } finally {
            kek.wipe()
        }
        val header = PhvHeader(
            unwrapped.formatVersion, unwrapped.kdfId, unwrapped.aeadId, flags, kdf, contentType, unwrapped.vaultId,
            salt, wrapNonce, wrappedDek, payloadNonce, unwrapped.payloadCiphertextLength,
        )
        return SealedPhv(seal(header, dek, payload), header, dek)
    }

    /**
     * Re-encrypts a modified payload under the existing DEK. The key slot is carried over unchanged and a fresh
     * random payload nonce is drawn. This is the only operation that reuses a key, so it is where nonce
     * uniqueness matters (PHV_CRYPTOGRAPHIC_DESIGN.md section 5).
     */
    fun reseal(previous: PhvHeader, dek: ByteArray, payload: ByteArray, random: RandomSource = SystemRandom): ByteArray {
        if (dek.size != PhvFormat.DEK_LENGTH) throw CryptoParameterException("DEK must be 32 bytes")
        checkPayloadSize(payload)
        var nonce = random.bytes(PhvFormat.NONCE_LENGTH)
        if (nonce.contentEquals(previous.payloadNonce)) nonce = random.bytes(PhvFormat.NONCE_LENGTH)
        if (nonce.contentEquals(previous.payloadNonce)) throw IllegalStateException("random source repeated a nonce")
        return seal(previous.withPayload(nonce, payload.size.toLong() + PhvFormat.TAG_LENGTH), dek, payload)
    }

    private fun seal(header: PhvHeader, dek: ByteArray, payload: ByteArray): ByteArray {
        val headerBytes = header.encode()
        val key = PhvKeys.payloadKey(dek)
        val ciphertext = try {
            AesGcm.seal(key, header.payloadNonce, headerBytes, payload)
        } finally {
            key.wipe()
        }
        return headerBytes + ciphertext
    }

    private fun checkPayloadSize(payload: ByteArray) {
        if (payload.size > PhvFormat.MAX_PAYLOAD_PLAINTEXT) throw PhvException.ResourceLimitExceeded("payload size")
    }
}

internal object PhvKeys {
    /**
     * Version 1: KEK = HKDF(Argon2id(password), salt, "PHV1 key-encryption-key").
     * Version 2: KEK = HKDF(Argon2id(password) || key-file key, salt, "PHV2 key-encryption-key").
     */
    fun deriveKek(password: CharArray, salt: ByteArray, kdf: Argon2Params, maxMemoryKiB: Int, keyFileKey: ByteArray? = null): ByteArray {
        val passwordBytes = PasswordEncoding.encode(password)
        val master = try {
            Argon2id.derive(passwordBytes, salt, kdf, maxMemoryKiB)
        } finally {
            passwordBytes.wipe()
        }
        if (keyFileKey == null) {
            try {
                return HkdfSha256.derive(master, salt, PhvFormat.INFO_KEK, AesGcm.KEY_LENGTH)
            } finally {
                master.wipe()
            }
        }
        val ikm = master + keyFileKey
        try {
            return HkdfSha256.derive(ikm, salt, PhvFormat.INFO_KEK_KEY_FILE, AesGcm.KEY_LENGTH)
        } finally {
            master.wipe()
            ikm.wipe()
        }
    }

    fun payloadKey(dek: ByteArray): ByteArray =
        HkdfSha256.derive(dek, null, PhvFormat.INFO_PAYLOAD_KEY, AesGcm.KEY_LENGTH)
}
