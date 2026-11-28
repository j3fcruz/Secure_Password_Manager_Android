package com.patronhubdevs.phv.format

import com.patronhubdevs.phv.crypto.Argon2Params
import java.nio.ByteBuffer

/** PHV v1 constants. The normative description is docs/PHV_FORMAT_SPEC.md; this file must match it. */
object PhvFormat {
    /** 0x89 'P' 'H' 'V' CR LF 0x1A LF */
    val MAGIC: ByteArray = byteArrayOf(0x89.toByte(), 0x50, 0x48, 0x56, 0x0D, 0x0A, 0x1A, 0x0A)

    const val VERSION_1 = 1
    /** Version 2: version-1 layout; flag bit 0 says a KeePass-compatible key file is part of the key. */
    const val VERSION_2 = 2
    const val FLAG_KEY_FILE = 0x0001
    const val HEADER_LENGTH_V1 = 160
    const val KDF_ARGON2ID_V13 = 1
    const val AEAD_AES_256_GCM = 1

    const val VAULT_ID_LENGTH = 16
    const val SALT_LENGTH = 32
    const val NONCE_LENGTH = 12
    const val TAG_LENGTH = 16
    const val DEK_LENGTH = 32
    const val WRAPPED_DEK_LENGTH = DEK_LENGTH + TAG_LENGTH

    // Field offsets (all integers big-endian, unsigned).
    const val OFF_MAGIC = 0
    const val OFF_VERSION = 8
    const val OFF_HEADER_LENGTH = 10
    const val OFF_KDF_ID = 12
    const val OFF_AEAD_ID = 13
    const val OFF_FLAGS = 14
    const val OFF_KDF_MEMORY = 16
    const val OFF_KDF_ITERATIONS = 20
    const val OFF_KDF_PARALLELISM = 24
    const val OFF_CONTENT_TYPE = 28
    const val OFF_VAULT_ID = 32
    const val OFF_SALT = 48
    const val OFF_WRAP_NONCE = 80
    const val OFF_WRAPPED_DEK = 92
    const val OFF_PAYLOAD_NONCE = 140
    const val OFF_PAYLOAD_LENGTH = 152

    /** Bytes [0, 80) are the associated data of the DEK wrap; bytes [0, 160) of the payload. */
    const val WRAP_AAD_LENGTH = OFF_WRAP_NONCE

    const val MAX_PAYLOAD_PLAINTEXT = 64 * 1024 * 1024
    const val MAX_PAYLOAD_CIPHERTEXT = MAX_PAYLOAD_PLAINTEXT + TAG_LENGTH
    const val MAX_FILE_SIZE = HEADER_LENGTH_V1.toLong() + MAX_PAYLOAD_CIPHERTEXT

    /** Smallest prefix needed to learn the version and header length. */
    const val MIN_PREFIX = 12

    val INFO_KEK: ByteArray = "PHV1 key-encryption-key".toByteArray(Charsets.US_ASCII)
    val INFO_KEK_KEY_FILE: ByteArray = "PHV2 key-encryption-key".toByteArray(Charsets.US_ASCII)
    val INFO_PAYLOAD_KEY: ByteArray = "PHV1 payload-encryption-key".toByteArray(Charsets.US_ASCII)

    /** Content type of PHSPM credential vaults: ASCII "PHSP". */
    const val CONTENT_TYPE_PHSPM = 0x50485350
}

sealed class PhvException(message: String) : Exception(message) {
    class InvalidSignature : PhvException("not a PHV file")
    class UnsupportedVersion(val version: Int) : PhvException("unsupported PHV format version $version")
    class MalformedHeader(reason: String) : PhvException("malformed PHV header: $reason")
    class UnsupportedAlgorithm(what: String) : PhvException("unsupported algorithm: $what")
    class InvalidKdfParameters(reason: String) : PhvException("invalid KDF parameters: $reason")
    class Truncated : PhvException("PHV file is truncated")
    class ResourceLimitExceeded(what: String) : PhvException("resource limit exceeded: $what")
    /** The DEK wrap did not authenticate: wrong master password or key file, or the key slot / header was modified. */
    class WrongPasswordOrCorruptKeySlot : PhvException("wrong master password or key file, or damaged key slot")
    /** The vault was created with a key file and none was supplied. */
    class KeyFileRequired : PhvException("this vault requires its key file")
    /** The payload did not authenticate under the DEK: header or ciphertext modified, or wrong DEK. */
    class PayloadAuthenticationFailed : PhvException("vault payload failed authentication")
}

/** Local policy applied before any allocation or key derivation. Values may only tighten the format limits. */
data class PhvLimits(
    val maxFileSize: Long = PhvFormat.MAX_FILE_SIZE,
    val maxArgon2MemoryKiB: Int = Argon2Params.MAX_MEMORY_KIB,
)

/** A parsed, structurally valid PHV v1 header. Structural validity says nothing about authenticity. */
class PhvHeader(
    val formatVersion: Int,
    val kdfId: Int,
    val aeadId: Int,
    val flags: Int,
    val kdf: Argon2Params,
    val contentType: Int,
    val vaultId: ByteArray,
    val salt: ByteArray,
    val wrapNonce: ByteArray,
    val wrappedDek: ByteArray,
    val payloadNonce: ByteArray,
    val payloadCiphertextLength: Long,
) {
    val requiresKeyFile: Boolean get() = flags and PhvFormat.FLAG_KEY_FILE != 0

    fun encode(): ByteArray {
        require(vaultId.size == PhvFormat.VAULT_ID_LENGTH && salt.size == PhvFormat.SALT_LENGTH)
        require(wrapNonce.size == PhvFormat.NONCE_LENGTH && payloadNonce.size == PhvFormat.NONCE_LENGTH)
        require(wrappedDek.size == PhvFormat.WRAPPED_DEK_LENGTH)
        val b = ByteBuffer.allocate(PhvFormat.HEADER_LENGTH_V1) // big-endian by default
        b.put(PhvFormat.MAGIC)
        b.putShort(formatVersion.toShort())
        b.putShort(PhvFormat.HEADER_LENGTH_V1.toShort())
        b.put(kdfId.toByte())
        b.put(aeadId.toByte())
        b.putShort(flags.toShort())
        b.putInt(kdf.memoryKiB)
        b.putInt(kdf.iterations)
        b.putInt(kdf.parallelism)
        b.putInt(contentType)
        b.put(vaultId)
        b.put(salt)
        b.put(wrapNonce)
        b.put(wrappedDek)
        b.put(payloadNonce)
        b.putLong(payloadCiphertextLength)
        check(b.position() == PhvFormat.HEADER_LENGTH_V1)
        return b.array()
    }

    /** Same key slot (KDF parameters, salt, wrapped DEK), new payload nonce and length. */
    fun withPayload(nonce: ByteArray, ciphertextLength: Long) = PhvHeader(
        formatVersion, kdfId, aeadId, flags, kdf, contentType, vaultId, salt, wrapNonce, wrappedDek,
        nonce, ciphertextLength,
    )
}
