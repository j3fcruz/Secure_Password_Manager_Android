package com.patronhubdevs.phv.kdbx

import com.patronhubdevs.phv.crypto.AuthenticationFailedException
import com.patronhubdevs.phv.crypto.KdbxCrypto
import com.patronhubdevs.phv.crypto.RandomSource
import com.patronhubdevs.phv.crypto.SystemRandom
import com.patronhubdevs.phv.crypto.wipe
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.zip.GZIPInputStream
import java.util.zip.GZIPOutputStream

sealed class KdbxException(message: String) : Exception(message) {
    class NotKdbx : KdbxException("not a KeePass KDBX database")
    class LegacyKdb : KdbxException("KeePass 1.x (.kdb) databases are not supported; convert the file to KDBX in KeePass first")
    class UnsupportedVersion(val version: String) : KdbxException("unsupported KDBX version $version")
    class UnsupportedCipher(val name: String) : KdbxException("the database uses the $name cipher, which is not supported; change it to AES-256 or ChaCha20 in KeePass")
    class UnsupportedKdf(val name: String) : KdbxException("unsupported key derivation $name")
    class WrongCredentials : KdbxException("wrong master password or key file")
    class Corrupt(reason: String) : KdbxException("the database is damaged or was modified: $reason")
    class Malformed(reason: String) : KdbxException("the database is malformed: $reason")
    class ResourceLimit(what: String) : KdbxException("the database exceeds a safety limit: $what")
}

enum class KdbxInnerStream(val id: Int) { NONE(0), SALSA20(2), CHACHA20(3) }

/** Decrypted KDBX: the XML document, attachments from the KDBX 4 inner header, and the protected-value keystream. */
class KdbxPayload(
    val majorVersion: Int,
    val minorVersion: Int,
    val xml: ByteArray,
    /** KDBX 4 inner-header binaries, in order. KDBX 3.1 keeps attachments inside the XML instead. */
    val binaries: List<ByteArray>,
    val innerStream: KdbxInnerStream,
    val innerStreamKey: ByteArray,
) {
    val versionLabel: String get() = "KDBX $majorVersion.$minorVersion"

    /** Keystream for values marked Protected="True", to be applied in document order. */
    fun newProtectedValueStream(): KdbxCrypto.StreamXor = when (innerStream) {
        KdbxInnerStream.CHACHA20 -> {
            val h = KdbxCrypto.sha512(innerStreamKey)
            KdbxCrypto.chaCha20(h.copyOfRange(0, 32), h.copyOfRange(32, 44))
        }
        KdbxInnerStream.SALSA20 -> KdbxCrypto.salsa20(KdbxCrypto.sha256(innerStreamKey), KdbxFormat.SALSA20_NONCE)
        KdbxInnerStream.NONE -> KdbxCrypto.StreamXor { it.copyOf() }
    }
}

/** KDF settings written into a new KDBX 4 file (Argon2id, version 0x13). */
data class KdbxArgon2(val memoryKiB: Int, val iterations: Int, val parallelism: Int)

/** Upper bounds applied before any allocation or key derivation. */
data class KdbxLimits(
    val maxFileSize: Int = 64 * 1024 * 1024,
    val maxXmlSize: Int = 128 * 1024 * 1024,
    val maxArgon2MemoryKiB: Int = 1_048_576,
    val maxArgon2Iterations: Long = 1_000,
    val maxAesKdfRounds: Long = 200_000_000,
)

internal object KdbxFormat {
    const val SIG1 = 0x9AA2D903.toInt()
    const val SIG2 = 0xB54BFB67.toInt()
    const val SIG2_KDB = 0xB54BFB65.toInt()
    val CIPHER_AES256 = hex("31c1f2e6bf714350be5805216afc5aff")
    val CIPHER_CHACHA20 = hex("d6038a2b8b6f4cb5a524339a31dbb59a")
    val CIPHER_TWOFISH = hex("ad68f29f576f4bb9a36ad47af965346c")
    val KDF_AES = hex("c9d9f39a628a4460bf740d08c18a4fea")
    val KDF_AES_KDBX3_LEGACY = hex("7c02bb8279a74ac0927d114a00648238")
    val KDF_ARGON2D = hex("ef636ddf8c29444b91f7a9a403e30a0c")
    val KDF_ARGON2ID = hex("9e298b1956db4773b23dfc3ec6f0a1e6")
    val SALSA20_NONCE = hex("e830094b97205d2a")
    const val BLOCK_SIZE = 1024 * 1024

    fun hex(s: String) = ByteArray(s.length / 2) { s.substring(2 * it, 2 * it + 2).toInt(16).toByte() }
}

/** Cheap check used to route an imported file; does not validate anything beyond the signature. */
object KdbxDetect {
    fun isKdbx(file: ByteArray): Boolean {
        if (file.size < 12) return false
        val b = ByteBuffer.wrap(file).order(ByteOrder.LITTLE_ENDIAN)
        return b.getInt(0) == KdbxFormat.SIG1 && (b.getInt(4) == KdbxFormat.SIG2 || b.getInt(4) == KdbxFormat.SIG2_KDB)
    }
}

object KdbxReader {

    fun read(file: ByteArray, compositeKey: ByteArray, limits: KdbxLimits = KdbxLimits()): KdbxPayload {
        if (file.size > limits.maxFileSize) throw KdbxException.ResourceLimit("file size")
        if (file.size < 12) throw KdbxException.NotKdbx()
        val b = ByteBuffer.wrap(file).order(ByteOrder.LITTLE_ENDIAN)
        if (b.getInt(0) != KdbxFormat.SIG1) throw KdbxException.NotKdbx()
        when (b.getInt(4)) {
            KdbxFormat.SIG2 -> Unit
            KdbxFormat.SIG2_KDB -> throw KdbxException.LegacyKdb()
            else -> throw KdbxException.NotKdbx()
        }
        val minor = b.getShort(8).toInt() and 0xFFFF
        val major = b.getShort(10).toInt() and 0xFFFF
        return when (major) {
            3 -> readV3(file, b, minor, compositeKey, limits)
            4 -> readV4(file, b, minor, compositeKey, limits)
            else -> throw KdbxException.UnsupportedVersion("$major.$minor")
        }
    }

    private class Header(val fields: Map<Int, ByteArray>, val end: Int)

    private fun readHeader(b: ByteBuffer, wideSizes: Boolean): Header {
        val fields = HashMap<Int, ByteArray>()
        var pos = 12
        while (true) {
            if (pos + (if (wideSizes) 5 else 3) > b.limit()) throw KdbxException.Malformed("truncated header")
            val id = b.get(pos).toInt() and 0xFF
            val size = if (wideSizes) b.getInt(pos + 1) else b.getShort(pos + 1).toInt() and 0xFFFF
            pos += if (wideSizes) 5 else 3
            if (size < 0 || size > 1024 * 1024 || pos + size > b.limit()) throw KdbxException.Malformed("header field length")
            val value = ByteArray(size)
            b.position(pos); b.get(value)
            pos += size
            if (id == 0) return Header(fields, pos)
            if (fields.put(id, value) != null) throw KdbxException.Malformed("duplicate header field $id")
            if (fields.size > 64) throw KdbxException.Malformed("too many header fields")
        }
    }

    private fun field(h: Header, id: Int, name: String, size: Int? = null): ByteArray {
        val v = h.fields[id] ?: throw KdbxException.Malformed("missing $name")
        if (size != null && v.size != size) throw KdbxException.Malformed("$name has wrong length")
        return v
    }

    private fun cipherName(id: ByteArray) = when {
        id.contentEquals(KdbxFormat.CIPHER_AES256) -> "AES-256"
        id.contentEquals(KdbxFormat.CIPHER_CHACHA20) -> "ChaCha20"
        id.contentEquals(KdbxFormat.CIPHER_TWOFISH) -> throw KdbxException.UnsupportedCipher("Twofish")
        else -> throw KdbxException.UnsupportedCipher("unknown")
    }

    private fun decrypt(cipherId: ByteArray, key: ByteArray, iv: ByteArray, data: ByteArray): ByteArray =
        if (cipherName(cipherId) == "AES-256") {
            if (iv.size != 16) throw KdbxException.Malformed("AES IV length")
            try {
                KdbxCrypto.aesCbcDecrypt(key, iv, data)
            } catch (e: AuthenticationFailedException) {
                throw KdbxException.WrongCredentials()
            }
        } else {
            if (iv.size != 12) throw KdbxException.Malformed("ChaCha20 nonce length")
            KdbxCrypto.chaCha20(key, iv).xor(data)
        }

    private fun gunzip(data: ByteArray, limit: Int): ByteArray {
        val out = ByteArrayOutputStream()
        try {
            GZIPInputStream(ByteArrayInputStream(data)).use { input ->
                val buf = ByteArray(64 * 1024)
                while (true) {
                    val n = input.read(buf)
                    if (n < 0) break
                    if (out.size() + n > limit) throw KdbxException.ResourceLimit("decompressed size")
                    out.write(buf, 0, n)
                }
            }
        } catch (e: java.io.IOException) {
            throw KdbxException.Corrupt("compressed data is invalid")
        }
        return out.toByteArray()
    }

    private fun u64(v: Long) = ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN).putLong(v).array()
    private fun i32(v: Int) = ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN).putInt(v).array()

    // ------------------------------------------------------------------ KDBX 4.x

    private fun readV4(file: ByteArray, b: ByteBuffer, minor: Int, compositeKey: ByteArray, limits: KdbxLimits): KdbxPayload {
        if (minor > 1) throw KdbxException.UnsupportedVersion("4.$minor")
        val h = readHeader(b, wideSizes = true)
        // Checksum first, so a modified header is reported as damage rather than as whatever the change produced.
        if (file.size < h.end + 64) throw KdbxException.Malformed("truncated after header")
        val headerBytes = file.copyOfRange(0, h.end)
        val storedHash = file.copyOfRange(h.end, h.end + 32)
        val storedHmac = file.copyOfRange(h.end + 32, h.end + 64)
        if (!KdbxCrypto.sha256(headerBytes).contentEquals(storedHash)) throw KdbxException.Corrupt("header checksum mismatch")
        val cipherId = field(h, 2, "cipher", 16)
        cipherName(cipherId)
        val compression = ByteBuffer.wrap(field(h, 3, "compression flags", 4)).order(ByteOrder.LITTLE_ENDIAN).int
        if (compression != 0 && compression != 1) throw KdbxException.Malformed("compression flags")
        val masterSeed = field(h, 4, "master seed", 32)
        val iv = field(h, 7, "encryption IV")
        val kdf = VariantDictionary.read(field(h, 11, "KDF parameters"))

        val transformed = transformKeyV4(kdf, compositeKey, limits)
        val hmacBase = KdbxCrypto.sha512(masterSeed, transformed, byteArrayOf(1))
        val encKey = KdbxCrypto.sha256(masterSeed, transformed)
        transformed.wipe()
        try {
            val headerKey = KdbxCrypto.sha512(u64(-1L), hmacBase)
            if (!java.security.MessageDigest.isEqual(KdbxCrypto.hmacSha256(headerKey, headerBytes), storedHmac)) {
                throw KdbxException.WrongCredentials()
            }
            // HMAC block stream
            val ciphertext = ByteArrayOutputStream()
            var pos = h.end + 64
            var index = 0L
            while (true) {
                if (pos + 36 > file.size) throw KdbxException.Corrupt("truncated block")
                val mac = file.copyOfRange(pos, pos + 32)
                val size = ByteBuffer.wrap(file, pos + 32, 4).order(ByteOrder.LITTLE_ENDIAN).int
                if (size < 0 || pos + 36 + size > file.size) throw KdbxException.Corrupt("block length")
                val data = file.copyOfRange(pos + 36, pos + 36 + size)
                val blockKey = KdbxCrypto.sha512(u64(index), hmacBase)
                if (!java.security.MessageDigest.isEqual(KdbxCrypto.hmacSha256(blockKey, u64(index), i32(size), data), mac)) {
                    throw KdbxException.Corrupt("block $index failed authentication")
                }
                pos += 36 + size
                index++
                if (size == 0) break
                ciphertext.write(data)
            }
            if (pos != file.size) throw KdbxException.Malformed("data after the final block")
            var plain = decrypt(cipherId, encKey, iv, ciphertext.toByteArray())
            if (compression == 1) plain = gunzip(plain, limits.maxXmlSize)

            // Inner header
            val ib = ByteBuffer.wrap(plain).order(ByteOrder.LITTLE_ENDIAN)
            var p = 0
            var streamId = -1
            var streamKey: ByteArray? = null
            val binaries = ArrayList<ByteArray>()
            while (true) {
                if (p + 5 > plain.size) throw KdbxException.Malformed("truncated inner header")
                val id = plain[p].toInt() and 0xFF
                val size = ib.getInt(p + 1)
                p += 5
                if (size < 0 || p + size > plain.size) throw KdbxException.Malformed("inner header length")
                val value = plain.copyOfRange(p, p + size)
                p += size
                when (id) {
                    0 -> break
                    1 -> streamId = ByteBuffer.wrap(value).order(ByteOrder.LITTLE_ENDIAN).int
                    2 -> streamKey = value
                    3 -> { if (value.isEmpty()) throw KdbxException.Malformed("empty binary"); binaries.add(value.copyOfRange(1, value.size)) }
                    else -> Unit
                }
            }
            val stream = innerStream(streamId)
            return KdbxPayload(4, minor, plain.copyOfRange(p, plain.size), binaries, stream, streamKey ?: ByteArray(0))
        } finally {
            encKey.wipe()
            hmacBase.wipe()
        }
    }

    private fun innerStream(id: Int) = when (id) {
        0 -> KdbxInnerStream.NONE
        2 -> KdbxInnerStream.SALSA20
        3 -> KdbxInnerStream.CHACHA20
        else -> throw KdbxException.Malformed("unsupported protected-value stream $id")
    }

    private fun transformKeyV4(kdf: Map<String, VariantDictionary.Value>, compositeKey: ByteArray, limits: KdbxLimits): ByteArray {
        val uuid = (kdf["\$UUID"] as? VariantDictionary.Value.Bytes)?.v ?: throw KdbxException.Malformed("KDF has no identifier")
        fun bytes(k: String) = (kdf[k] as? VariantDictionary.Value.Bytes)?.v ?: throw KdbxException.Malformed("KDF parameter $k")
        fun num(k: String): Long = when (val v = kdf[k]) {
            is VariantDictionary.Value.U32 -> v.v
            is VariantDictionary.Value.U64 -> v.v
            else -> throw KdbxException.Malformed("KDF parameter $k")
        }
        return when {
            uuid.contentEquals(KdbxFormat.KDF_AES) || uuid.contentEquals(KdbxFormat.KDF_AES_KDBX3_LEGACY) -> {
                val rounds = num("R")
                if (rounds < 0 || rounds > limits.maxAesKdfRounds) throw KdbxException.ResourceLimit("AES-KDF rounds")
                KdbxCrypto.aesKdf(compositeKey, bytes("S"), rounds)
            }
            uuid.contentEquals(KdbxFormat.KDF_ARGON2D) || uuid.contentEquals(KdbxFormat.KDF_ARGON2ID) -> {
                val memoryBytes = num("M")
                val iterations = num("I")
                val parallelism = num("P")
                val version = if (kdf.containsKey("V")) num("V") else 0x13L
                val memoryKiB = memoryBytes / 1024
                if (memoryKiB < 8 || memoryKiB > limits.maxArgon2MemoryKiB) throw KdbxException.ResourceLimit("Argon2 memory")
                if (iterations < 1 || iterations > limits.maxArgon2Iterations) throw KdbxException.ResourceLimit("Argon2 iterations")
                if (parallelism < 1 || parallelism > 64) throw KdbxException.ResourceLimit("Argon2 parallelism")
                if (version != 0x10L && version != 0x13L) throw KdbxException.UnsupportedKdf("Argon2 version $version")
                if (kdf.containsKey("K") || kdf.containsKey("A")) throw KdbxException.UnsupportedKdf("Argon2 with secret key or associated data")
                val type = if (uuid.contentEquals(KdbxFormat.KDF_ARGON2D)) KdbxCrypto.Argon2Type.D else KdbxCrypto.Argon2Type.ID
                KdbxCrypto.argon2(type, compositeKey, bytes("S"), memoryKiB.toInt(), iterations.toInt(), parallelism.toInt(), version.toInt())
            }
            else -> throw KdbxException.UnsupportedKdf("unknown")
        }
    }

    // ------------------------------------------------------------------ KDBX 3.1

    private fun readV3(file: ByteArray, b: ByteBuffer, minor: Int, compositeKey: ByteArray, limits: KdbxLimits): KdbxPayload {
        val h = readHeader(b, wideSizes = false)
        val cipherId = field(h, 2, "cipher", 16)
        cipherName(cipherId)
        val compression = ByteBuffer.wrap(field(h, 3, "compression flags", 4)).order(ByteOrder.LITTLE_ENDIAN).int
        if (compression != 0 && compression != 1) throw KdbxException.Malformed("compression flags")
        val masterSeed = field(h, 4, "master seed", 32)
        val transformSeed = field(h, 5, "transform seed", 32)
        val rounds = ByteBuffer.wrap(field(h, 6, "transform rounds", 8)).order(ByteOrder.LITTLE_ENDIAN).long
        val iv = field(h, 7, "encryption IV")
        val protectedStreamKey = field(h, 8, "protected stream key")
        val startBytes = field(h, 9, "stream start bytes", 32)
        val streamId = ByteBuffer.wrap(field(h, 10, "inner random stream", 4)).order(ByteOrder.LITTLE_ENDIAN).int
        if (rounds < 0 || rounds > limits.maxAesKdfRounds) throw KdbxException.ResourceLimit("AES-KDF rounds")

        val transformed = KdbxCrypto.aesKdf(compositeKey, transformSeed, rounds)
        val key = KdbxCrypto.sha256(masterSeed, transformed)
        transformed.wipe()
        val plain = try {
            decrypt(cipherId, key, iv, file.copyOfRange(h.end, file.size))
        } finally {
            key.wipe()
        }
        if (plain.size < 32 || !plain.copyOfRange(0, 32).contentEquals(startBytes)) throw KdbxException.WrongCredentials()
        // Hashed block stream
        val out = ByteArrayOutputStream()
        val pb = ByteBuffer.wrap(plain).order(ByteOrder.LITTLE_ENDIAN)
        var pos = 32
        var expectedIndex = 0
        while (true) {
            if (pos + 40 > plain.size) throw KdbxException.Corrupt("truncated block")
            val index = pb.getInt(pos)
            val hash = plain.copyOfRange(pos + 4, pos + 36)
            val size = pb.getInt(pos + 36)
            pos += 40
            if (index != expectedIndex++) throw KdbxException.Corrupt("block order")
            if (size == 0) {
                if (!hash.all { it == 0.toByte() }) throw KdbxException.Corrupt("final block")
                break
            }
            if (size < 0 || pos + size > plain.size) throw KdbxException.Corrupt("block length")
            val data = plain.copyOfRange(pos, pos + size)
            if (!KdbxCrypto.sha256(data).contentEquals(hash)) throw KdbxException.Corrupt("block $index checksum mismatch")
            if (out.size() + size > limits.maxXmlSize) throw KdbxException.ResourceLimit("payload size")
            out.write(data)
            pos += size
        }
        var xml = out.toByteArray()
        if (compression == 1) xml = gunzip(xml, limits.maxXmlSize)
        return KdbxPayload(3, minor, xml, emptyList(), innerStream(streamId), protectedStreamKey)
    }
}

object KdbxWriter {

    /**
     * Writes a KDBX 4.0 database: AES-256-CBC, Argon2id, gzip, ChaCha20 protected-value stream.
     * [buildXml] receives the keystream it must apply to protected values in document order.
     */
    fun write(
        compositeKey: ByteArray,
        kdf: KdbxArgon2,
        binaries: List<ByteArray>,
        random: RandomSource = SystemRandom,
        buildXml: (KdbxCrypto.StreamXor) -> ByteArray,
    ): ByteArray {
        val masterSeed = random.bytes(32)
        val iv = random.bytes(16)
        val kdfSalt = random.bytes(32)
        val streamKey = random.bytes(64)

        val kdfParams = VariantDictionary.write(
            listOf(
                "\$UUID" to VariantDictionary.Value.Bytes(KdbxFormat.KDF_ARGON2ID),
                "S" to VariantDictionary.Value.Bytes(kdfSalt),
                "P" to VariantDictionary.Value.U32(kdf.parallelism.toLong()),
                "M" to VariantDictionary.Value.U64(kdf.memoryKiB.toLong() * 1024),
                "I" to VariantDictionary.Value.U64(kdf.iterations.toLong()),
                "V" to VariantDictionary.Value.U32(0x13),
            ),
        )
        val header = ByteArrayOutputStream()
        fun le32(v: Int) = ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN).putInt(v).array()
        header.write(le32(KdbxFormat.SIG1)); header.write(le32(KdbxFormat.SIG2)); header.write(le32(0x00040000))
        fun field(id: Int, value: ByteArray) { header.write(id); header.write(le32(value.size)); header.write(value) }
        field(2, KdbxFormat.CIPHER_AES256)
        field(3, le32(1))
        field(4, masterSeed)
        field(7, iv)
        field(11, kdfParams)
        field(0, byteArrayOf(0x0D, 0x0A, 0x0D, 0x0A))
        val headerBytes = header.toByteArray()

        val transformed = KdbxCrypto.argon2(KdbxCrypto.Argon2Type.ID, compositeKey, kdfSalt, kdf.memoryKiB, kdf.iterations, kdf.parallelism, 0x13)
        val encKey = KdbxCrypto.sha256(masterSeed, transformed)
        val hmacBase = KdbxCrypto.sha512(masterSeed, transformed, byteArrayOf(1))
        transformed.wipe()
        try {
            // Inner header + XML, compressed, encrypted.
            val inner = ByteArrayOutputStream()
            fun innerField(id: Int, value: ByteArray) { inner.write(id); inner.write(le32(value.size)); inner.write(value) }
            innerField(1, le32(KdbxInnerStream.CHACHA20.id))
            innerField(2, streamKey)
            for (bin in binaries) innerField(3, byteArrayOf(0) + bin)
            innerField(0, ByteArray(0))
            val h = KdbxCrypto.sha512(streamKey)
            inner.write(buildXml(KdbxCrypto.chaCha20(h.copyOfRange(0, 32), h.copyOfRange(32, 44))))
            val compressed = ByteArrayOutputStream().also { o -> GZIPOutputStream(o).use { it.write(inner.toByteArray()) } }.toByteArray()
            val ciphertext = KdbxCrypto.aesCbcEncrypt(encKey, iv, compressed)

            val out = ByteArrayOutputStream()
            out.write(headerBytes)
            out.write(KdbxCrypto.sha256(headerBytes))
            out.write(KdbxCrypto.hmacSha256(KdbxCrypto.sha512(u64(-1L), hmacBase), headerBytes))
            var index = 0L
            var pos = 0
            while (true) {
                val size = minOf(KdbxFormat.BLOCK_SIZE, ciphertext.size - pos)
                val data = ciphertext.copyOfRange(pos, pos + size)
                out.write(KdbxCrypto.hmacSha256(KdbxCrypto.sha512(u64(index), hmacBase), u64(index), le32(size), data))
                out.write(le32(size))
                out.write(data)
                pos += size
                index++
                if (size == 0) break
            }
            return out.toByteArray()
        } finally {
            encKey.wipe()
            hmacBase.wipe()
            streamKey.wipe()
        }
    }

    private fun u64(v: Long) = ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN).putLong(v).array()
}

/** KDBX 4 "VariantDictionary" (KDF and custom parameters). */
object VariantDictionary {
    sealed class Value {
        data class U32(val v: Long) : Value()
        data class U64(val v: Long) : Value()
        data class Bool(val v: Boolean) : Value()
        data class I32(val v: Int) : Value()
        data class I64(val v: Long) : Value()
        data class Str(val v: String) : Value()
        class Bytes(val v: ByteArray) : Value()
    }

    fun read(data: ByteArray): Map<String, Value> {
        val b = ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN)
        if (data.size < 2 || (b.getShort(0).toInt() and 0xFF00) != 0x0100) throw KdbxException.Malformed("variant dictionary version")
        var pos = 2
        val out = LinkedHashMap<String, Value>()
        while (true) {
            if (pos >= data.size) throw KdbxException.Malformed("variant dictionary truncated")
            val type = data[pos].toInt() and 0xFF
            pos++
            if (type == 0) return out
            if (pos + 4 > data.size) throw KdbxException.Malformed("variant dictionary truncated")
            val keyLen = b.getInt(pos); pos += 4
            if (keyLen < 0 || pos + keyLen + 4 > data.size) throw KdbxException.Malformed("variant dictionary key")
            val key = String(data, pos, keyLen, Charsets.UTF_8); pos += keyLen
            val valLen = b.getInt(pos); pos += 4
            if (valLen < 0 || pos + valLen > data.size) throw KdbxException.Malformed("variant dictionary value")
            val v = data.copyOfRange(pos, pos + valLen); pos += valLen
            val vb = ByteBuffer.wrap(v).order(ByteOrder.LITTLE_ENDIAN)
            fun need(n: Int) { if (v.size != n) throw KdbxException.Malformed("variant dictionary value size") }
            out[key] = when (type) {
                0x04 -> { need(4); Value.U32(vb.int.toLong() and 0xFFFFFFFFL) }
                0x05 -> { need(8); Value.U64(vb.long) }
                0x08 -> { need(1); Value.Bool(v[0] != 0.toByte()) }
                0x0C -> { need(4); Value.I32(vb.int) }
                0x0D -> { need(8); Value.I64(vb.long) }
                0x18 -> Value.Str(String(v, Charsets.UTF_8))
                0x42 -> Value.Bytes(v)
                else -> throw KdbxException.Malformed("variant dictionary type $type")
            }
        }
    }

    fun write(entries: List<Pair<String, Value>>): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(byteArrayOf(0x00, 0x01))
        fun le(v: Int) = ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN).putInt(v).array()
        for ((k, v) in entries) {
            val (type, bytes) = when (v) {
                is Value.U32 -> 0x04 to le(v.v.toInt())
                is Value.U64 -> 0x05 to ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN).putLong(v.v).array()
                is Value.Bool -> 0x08 to byteArrayOf(if (v.v) 1 else 0)
                is Value.I32 -> 0x0C to le(v.v)
                is Value.I64 -> 0x0D to ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN).putLong(v.v).array()
                is Value.Str -> 0x18 to v.v.toByteArray(Charsets.UTF_8)
                is Value.Bytes -> 0x42 to v.v
            }
            val key = k.toByteArray(Charsets.UTF_8)
            out.write(type); out.write(le(key.size)); out.write(key); out.write(le(bytes.size)); out.write(bytes)
        }
        out.write(0)
        return out.toByteArray()
    }
}
