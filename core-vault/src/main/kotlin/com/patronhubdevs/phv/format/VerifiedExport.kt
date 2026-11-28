package com.patronhubdevs.phv.format

import java.io.ByteArrayOutputStream
import java.io.FileOutputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream

/**
 * Where an export goes. The three operations are supplied by the platform layer (Storage Access Framework on
 * Android, plain files in tests) so the write-verify-clean-up logic can be tested without a device.
 */
class ExportTarget(
    val openOutput: () -> OutputStream,
    val openInput: () -> InputStream,
    /** Removes whatever exists at the destination. Returns true when nothing is left behind. */
    val discard: () -> Boolean,
)

/**
 * An export did not complete. [incompleteFileRemains] tells the caller whether a partial or empty file may still
 * exist at the destination (the clean-up itself failed), so the user can be told not to trust it.
 */
class ExportFailedException(val reason: String, cause: Throwable?, val incompleteFileRemains: Boolean) :
    IOException("export failed: $reason", cause)

/**
 * Writes an encrypted vault file to a destination and proves the copy is complete before reporting success.
 * 1. Refuse anything that is not a structurally valid PHV file: only ciphertext ever leaves the app.
 * 2. Write, flush, close.
 * 3. Read the destination back, compare it byte for byte, then run [verifyContent] on the bytes read back.
 * 4. On any failure, remove the partial file and throw [ExportFailedException]. Success is never reported for
 *    a destination that was not read back identical.
 */
object VerifiedExport {

    @Throws(ExportFailedException::class)
    fun write(
        encryptedVault: ByteArray,
        target: ExportTarget,
        /** Structural check that the bytes are an encrypted vault (PHV by default, KDBX for KeePass exports). */
        isEncryptedVault: (ByteArray) -> Boolean = { try { PhvReader.parseHeader(it); true } catch (e: PhvException) { false } },
        verifyContent: (ByteArray) -> Unit = {},
    ) {
        if (!isEncryptedVault(encryptedVault)) {
            val e = IllegalArgumentException("not an encrypted vault")
            // Nothing has been written yet, but the picker may already have created an empty document.
            throw failed("the data to export is not a valid encrypted vault", e, target)
        }
        try {
            target.openOutput().use { out ->
                out.write(encryptedVault)
                out.flush()
                if (out is FileOutputStream) {
                    try {
                        out.fd.sync()
                    } catch (e: IOException) {
                        // Pipe-backed provider streams cannot be synced; the read-back below is the real check.
                    }
                }
            }
            val readBack = target.openInput().use { readAtMost(it, encryptedVault.size) }
            if (readBack == null || !readBack.contentEquals(encryptedVault)) {
                throw IOException("the exported file does not match the vault")
            }
            // Independent check of what is now at the destination, e.g. decrypt it and compare the credentials.
            verifyContent(readBack)
        } catch (e: Exception) {
            throw failed(e.message ?: e.javaClass.simpleName, e, target)
        }
    }

    private fun failed(reason: String, cause: Throwable, target: ExportTarget): ExportFailedException {
        val removed = try {
            target.discard()
        } catch (e: Exception) {
            false
        }
        return ExportFailedException(reason, cause, incompleteFileRemains = !removed)
    }

    /** Reads the whole stream, or returns null as soon as it turns out to be longer than [limit]. */
    private fun readAtMost(input: InputStream, limit: Int): ByteArray? {
        val out = ByteArrayOutputStream(limit.coerceAtLeast(16))
        val buffer = ByteArray(64 * 1024)
        while (true) {
            val n = input.read(buffer)
            if (n < 0) return out.toByteArray()
            if (out.size() + n > limit) return null
            out.write(buffer, 0, n)
        }
    }
}
