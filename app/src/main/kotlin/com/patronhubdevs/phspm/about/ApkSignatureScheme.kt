package com.patronhubdevs.phspm.about

import java.io.File
import java.io.RandomAccessFile
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.zip.ZipFile

/**
 * Detects which APK signature schemes are present by reading the APK file itself (pure JVM, no Android types).
 * Presence only: cryptographic verification is done by Android at install time and by apksigner in tools/verify_apk.py.
 */
object ApkSignatureScheme {
    private const val V2_ID = 0x7109871A
    private const val V3_ID = 0xF05368C0.toInt()
    private const val V31_ID = 0x1B93AD61
    private val MAGIC = "APK Sig Block 42".toByteArray(Charsets.US_ASCII)

    /** Subset of "v1", "v2", "v3", "v3.1". */
    fun detect(apk: File): Set<String> {
        val found = linkedSetOf<String>()
        try {
            for (id in signingBlockIds(apk)) when (id) { V2_ID -> found += "v2"; V3_ID -> found += "v3"; V31_ID -> found += "v3.1" }
        } catch (_: Exception) {
        }
        try {
            ZipFile(apk).use { z ->
                val names = z.entries().asSequence().map { it.name.uppercase() }.toList()
                if (names.any { it.startsWith("META-INF/") && it.endsWith(".SF") } &&
                    names.any { it.startsWith("META-INF/") && (it.endsWith(".RSA") || it.endsWith(".DSA") || it.endsWith(".EC")) }) found += "v1"
            }
        } catch (_: Exception) {
        }
        return found
    }

    /** Most advanced scheme present, or null when the APK is unsigned/unreadable. */
    fun best(schemes: Set<String>): String? = listOf("v3.1", "v3", "v2", "v1").firstOrNull { it in schemes }

    private fun signingBlockIds(apk: File): List<Int> = RandomAccessFile(apk, "r").use { f ->
        val size = f.length()
        val tail = minOf(size, 65535L + 22).toInt()
        val data = ByteArray(tail)
        f.seek(size - tail); f.readFully(data)
        var eocd = -1
        for (i in tail - 22 downTo 0) {
            if (data[i] == 0x50.toByte() && data[i + 1] == 0x4B.toByte() && data[i + 2] == 5.toByte() && data[i + 3] == 6.toByte()) { eocd = i; break }
        }
        if (eocd < 0) return emptyList()
        val cdOffset = ByteBuffer.wrap(data, eocd + 16, 4).order(ByteOrder.LITTLE_ENDIAN).int.toLong() and 0xFFFFFFFFL
        if (cdOffset < 24) return emptyList()
        val footer = ByteArray(24)
        f.seek(cdOffset - 24); f.readFully(footer)
        if (!footer.copyOfRange(8, 24).contentEquals(MAGIC)) return emptyList()
        val blockSize = ByteBuffer.wrap(footer, 0, 8).order(ByteOrder.LITTLE_ENDIAN).long
        val start = cdOffset - blockSize - 8
        if (blockSize < 24 || blockSize > 64L * 1024 * 1024 || start < 0) return emptyList()
        val pairs = ByteArray((blockSize - 24 + 8).toInt())
        f.seek(start); f.readFully(pairs)
        val buf = ByteBuffer.wrap(pairs).order(ByteOrder.LITTLE_ENDIAN)
        val ids = mutableListOf<Int>()
        var pos = 8
        while (pos + 12 <= pairs.size) {
            val len = buf.getLong(pos)
            if (len < 4 || pos + 8 + len > pairs.size) break
            ids += buf.getInt(pos + 8)
            pos += (8 + len).toInt()
        }
        ids
    }
}
