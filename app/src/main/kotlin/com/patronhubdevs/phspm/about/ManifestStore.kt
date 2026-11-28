package com.patronhubdevs.phspm.about

import java.io.File
import java.net.URLDecoder
import java.net.URLEncoder
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.security.MessageDigest

/**
 * Keeps the one imported release manifest in app-private storage (pure java.io, JVM-tested).
 *
 * Single envelope file so replacement is atomic:  line1 magic, line2 URL-encoded file name, line3 import time (epoch ms),
 * line4 SHA-256 of the JSON, then the original JSON bytes untouched. Only manifests that pass schema validation are
 * written; a failed or invalid replacement leaves the previous manifest in place. A damaged file is reported as
 * [State.Corrupted] (never trusted) and can be removed.
 */
class ManifestStore(private val dir: File) {
    private val file get() = File(dir, "release-manifest.envelope")

    class Stored(val json: String, val fileName: String, val importedAtMillis: Long, val manifest: ReleaseManifestCheck.Manifest)

    sealed interface State {
        object None : State
        class Present(val stored: Stored) : State
        class Corrupted(val reason: String) : State
    }

    sealed interface SaveResult {
        class Saved(val stored: Stored) : SaveResult
        class Rejected(val reason: String) : SaveResult
    }

    fun load(): State {
        if (!file.isFile) return State.None
        return try {
            val bytes = file.readBytes()
            val headerEnd = headerEnd(bytes) ?: return State.Corrupted("Stored manifest header is damaged.")
            val header = String(bytes, 0, headerEnd, Charsets.UTF_8).split("\n")
            if (header.size < 4 || header[0] != MAGIC) return State.Corrupted("Stored manifest is not recognised.")
            val body = bytes.copyOfRange(headerEnd + 1, bytes.size)
            if (sha256(body) != header[3]) return State.Corrupted("Stored manifest failed its integrity check.")
            val json = String(body, Charsets.UTF_8)
            when (val parsed = ReleaseManifestCheck.parse(json)) {
                is ReleaseManifestCheck.Parsed.Ok -> State.Present(Stored(json, URLDecoder.decode(header[1], "UTF-8"), header[2].toLong(), parsed.manifest))
                is ReleaseManifestCheck.Parsed.Invalid -> State.Corrupted("Stored manifest is no longer valid: ${parsed.reason}")
            }
        } catch (e: Exception) {
            State.Corrupted("Stored manifest could not be read.")
        }
    }

    /** Validates [json] and replaces the stored manifest atomically. Nothing changes unless it is valid and written. */
    fun save(json: String, fileName: String, nowMillis: Long = System.currentTimeMillis()): SaveResult {
        val parsed = ReleaseManifestCheck.parse(json)
        if (parsed is ReleaseManifestCheck.Parsed.Invalid) return SaveResult.Rejected(parsed.reason)
        val manifest = (parsed as ReleaseManifestCheck.Parsed.Ok).manifest
        return try {
            dir.mkdirs()
            val body = json.toByteArray(Charsets.UTF_8)
            val header = listOf(MAGIC, URLEncoder.encode(fileName.take(200), "UTF-8"), nowMillis.toString(), sha256(body)).joinToString("\n") + "\n"
            val tmp = File(dir, "release-manifest.envelope.tmp")
            tmp.writeBytes(header.toByteArray(Charsets.UTF_8) + body)
            try {
                Files.move(tmp.toPath(), file.toPath(), StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE)
            } catch (e: AtomicMoveNotSupportedException) {
                Files.move(tmp.toPath(), file.toPath(), StandardCopyOption.REPLACE_EXISTING)
            }
            SaveResult.Saved(Stored(json, fileName, nowMillis, manifest))
        } catch (e: Exception) {
            File(dir, "release-manifest.envelope.tmp").delete()
            SaveResult.Rejected("The manifest could not be saved.")
        }
    }

    /** Removes only the app's private copy; the user's original file is never touched. */
    fun remove(): Boolean = !file.exists() || file.delete()

    private fun headerEnd(bytes: ByteArray): Int? {
        var newlines = 0
        for (i in bytes.indices) if (bytes[i] == '\n'.code.toByte() && ++newlines == 4) return i
        return null
    }

    private fun sha256(bytes: ByteArray) = MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }

    private companion object {
        const val MAGIC = "PHSPM-RELEASE-MANIFEST-1"
    }
}
