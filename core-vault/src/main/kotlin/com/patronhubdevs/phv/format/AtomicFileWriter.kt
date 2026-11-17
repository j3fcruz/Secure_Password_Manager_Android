package com.patronhubdevs.phv.format

import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.nio.file.Files
import java.nio.file.StandardCopyOption

/**
 * Replaces a vault file without ever leaving the target path without a valid vault:
 * 1. write the new bytes to "<name>.tmp" and fsync;
 * 2. read the temporary file back, compare it byte for byte and run [verify] on what was read;
 * 3. copy the current file to "<name>.bak" (fsync);
 * 4. atomically rename the temporary file over the target.
 * Any failure before step 4 leaves the target untouched and removes the temporary file.
 */
object AtomicFileWriter {

    /** Test hook: called with the step number (1..4) just before that step runs. */
    @Volatile
    internal var faultInjector: ((step: Int) -> Unit)? = null

    fun tempFile(target: File) = File(target.parentFile, target.name + ".tmp")
    fun backupFile(target: File) = File(target.parentFile, target.name + ".bak")

    @Throws(IOException::class)
    fun replace(target: File, bytes: ByteArray, verify: (ByteArray) -> Unit) {
        val parent = target.parentFile ?: throw IOException("target has no parent directory")
        if (!parent.isDirectory && !parent.mkdirs()) throw IOException("cannot create vault directory")
        val tmp = tempFile(target)
        try {
            faultInjector?.invoke(1)
            FileOutputStream(tmp).use { out ->
                out.write(bytes)
                out.flush()
                out.fd.sync()
            }
            faultInjector?.invoke(2)
            val written = tmp.readBytes()
            if (!written.contentEquals(bytes)) throw IOException("read-back of new vault file does not match")
            try {
                verify(written)
            } catch (e: Exception) {
                throw IOException("new vault file failed verification", e)
            }
            faultInjector?.invoke(3)
            if (target.exists()) {
                val bak = backupFile(target)
                FileOutputStream(bak).use { out ->
                    out.write(target.readBytes())
                    out.flush()
                    out.fd.sync()
                }
            }
            faultInjector?.invoke(4)
            try {
                Files.move(tmp.toPath(), target.toPath(), StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
            } catch (e: java.nio.file.AtomicMoveNotSupportedException) {
                throw IOException("file system does not support atomic replace", e)
            }
        } finally {
            if (tmp.exists()) tmp.delete()
        }
    }
}
