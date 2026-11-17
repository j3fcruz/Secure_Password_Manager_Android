package com.patronhubdevs.phspm.security

import java.security.MessageDigest

/**
 * Structured diagnostic events for vault lifecycle operations (create, save, unlock, export, import).
 *
 * Allowed fields: operation, stage, local vault id, vault UUID, file display name, byte count, a fingerprint of the
 * ENCRYPTED file, entry and group counts, result, error type. Never logged: passwords, keys, credential fields,
 * vault or entry names, or any decrypted content. The fingerprint is a truncated SHA-256 of ciphertext only, so two
 * log lines with the same fingerprint refer to the same file bytes.
 *
 * Read on a device with:  adb logcat -s PHSPM.Diag
 */
object Diag {
    const val TAG = "PHSPM.Diag"

    /** Set by the Application to android.util.Log; tests install a collector. Default discards. */
    @Volatile
    var sink: (String) -> Unit = {}

    fun event(op: String, stage: String, vararg fields: Pair<String, Any?>) {
        val line = buildString {
            append("op=").append(op).append(" stage=").append(stage)
            for ((k, v) in fields) if (v != null) append(' ').append(k).append('=').append(clean(v.toString()))
        }
        try {
            sink(line)
        } catch (e: Exception) {
            // Logging must never break a vault operation.
        }
    }

    /** First 16 hex digits of SHA-256 over encrypted bytes. Never pass plaintext here. */
    fun fingerprint(ciphertext: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(ciphertext).take(8).joinToString("") { "%02x".format(it) }

    fun error(e: Throwable): String = e.javaClass.simpleName

    private fun clean(value: String): String {
        val oneLine = value.replace(Regex("\\s+"), "_")
        return if (oneLine.length > 120) oneLine.take(120) + "…" else oneLine
    }
}
