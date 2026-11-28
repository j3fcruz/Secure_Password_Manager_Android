package com.patronhubdevs.phspm.security

import com.patronhubdevs.phv.crypto.AesGcm
import com.patronhubdevs.phv.crypto.AuthenticationFailedException
import com.patronhubdevs.phv.crypto.HkdfSha256
import com.patronhubdevs.phv.crypto.RandomSource
import com.patronhubdevs.phv.crypto.SystemRandom
import com.patronhubdevs.phv.crypto.wipe
import java.io.File
import java.security.GeneralSecurityException

class RecoveryCodeInvalidException : GeneralSecurityException("That backup code is not valid for this vault.")
class RecoveryNotSetUpException : GeneralSecurityException("No backup codes exist for this vault on this device.")

/**
 * Ten one-per-slot backup codes for "Forgot master password". Each code is 80 random bits (16 Crockford base32
 * characters), so a fast HKDF is enough to derive a slot key: there is nothing to brute-force. Slot i holds the vault
 * DEK sealed under HKDF(code, salt_i). The slots live in app-private storage next to the vault, never in the portable
 * .phvault file or its exports, so the codes recover the copy of the vault on THIS device. After a recovery the master
 * password is reset (new DEK), which invalidates every slot; the caller then generates a fresh set.
 */
class RecoveryCodes(private val dir: File, private val random: RandomSource = SystemRandom) {
    private fun file(id: String) = File(dir, "$id.rec")
    private fun aad(id: String, vaultUuid: String, slot: Int) = "PHSPM recovery v1|$id|$vaultUuid|$slot".toByteArray(Charsets.UTF_8)
    private fun info() = "PHSPM recovery slot key v1".toByteArray(Charsets.UTF_8)

    fun remaining(localId: String): Int {
        val f = file(localId)
        if (!f.exists()) return 0
        val d = f.readBytes()
        return if (d.size >= 2 && d[0] == VERSION) (d.size - 2) / SLOT_SIZE else 0
    }

    /** Replaces any existing set. Returns the [COUNT] codes, formatted XXXX-XXXX-XXXX-XXXX; they are not stored. */
    @Synchronized
    fun generate(localId: String, vaultUuid: String, dek: ByteArray): List<String> {
        if (!dir.isDirectory && !dir.mkdirs()) throw java.io.IOException("cannot create recovery storage")
        val codes = ArrayList<String>(COUNT)
        val out = java.io.ByteArrayOutputStream().apply { write(VERSION.toInt()); write(COUNT) }
        repeat(COUNT) { slot ->
            val raw = String(CharArray(CODE_LENGTH) { ALPHABET[random.bytes(1)[0].toInt() and 31] })
            codes += format(raw)
            val salt = random.bytes(SALT)
            val nonce = random.bytes(AesGcm.NONCE_LENGTH)
            val key = HkdfSha256.derive(raw.toByteArray(Charsets.US_ASCII), salt, info(), AesGcm.KEY_LENGTH)
            try {
                out.write(salt); out.write(nonce)
                out.write(AesGcm.seal(key, nonce, aad(localId, vaultUuid, slot), dek))
            } finally {
                key.wipe()
            }
        }
        val tmp = File(dir, "$localId.rec.tmp")
        tmp.writeBytes(out.toByteArray())
        try {
            replaceFile(tmp, file(localId))
        } catch (e: java.io.IOException) {
            tmp.delete(); throw e
        }
        return codes
    }

    /**
     * Returns the DEK if [input] matches an unused slot (otherwise [RecoveryCodeInvalidException]). Does not consume
     * the slot: a successful recovery changes the DEK, which retires every slot anyway; a failed one must not burn a code.
     * The caller wipes the returned DEK.
     */
    @Synchronized
    fun recover(localId: String, vaultUuid: String, input: String): ByteArray {
        val f = file(localId)
        if (!f.exists()) throw RecoveryNotSetUpException()
        val code = normalize(input) ?: throw RecoveryCodeInvalidException()
        val data = f.readBytes()
        if (data.size < 2 || data[0] != VERSION) throw RecoveryNotSetUpException()
        val n = (data.size - 2) / SLOT_SIZE
        val codeBytes = code.toByteArray(Charsets.US_ASCII)
        for (slot in 0 until n) {
            val base = 2 + slot * SLOT_SIZE
            val salt = data.copyOfRange(base, base + SALT)
            val nonce = data.copyOfRange(base + SALT, base + SALT + AesGcm.NONCE_LENGTH)
            val sealed = data.copyOfRange(base + SALT + AesGcm.NONCE_LENGTH, base + SLOT_SIZE)
            val key = HkdfSha256.derive(codeBytes, salt, info(), AesGcm.KEY_LENGTH)
            try {
                return AesGcm.open(key, nonce, aad(localId, vaultUuid, slot), sealed)
            } catch (e: AuthenticationFailedException) {
                // not this slot
            } finally {
                key.wipe()
            }
        }
        throw RecoveryCodeInvalidException()
    }

    /** Portable replace: File.renameTo does not overwrite on Windows. */
    private fun replaceFile(from: File, to: File) {
        try {
            java.nio.file.Files.move(from.toPath(), to.toPath(), java.nio.file.StandardCopyOption.REPLACE_EXISTING, java.nio.file.StandardCopyOption.ATOMIC_MOVE)
        } catch (e: java.nio.file.AtomicMoveNotSupportedException) {
            java.nio.file.Files.move(from.toPath(), to.toPath(), java.nio.file.StandardCopyOption.REPLACE_EXISTING)
        }
    }

    @Synchronized fun remove(localId: String) { file(localId).delete(); File(dir, "$localId.rec.tmp").delete() }

    companion object {
        const val COUNT = 10
        const val CODE_LENGTH = 16
        private const val VERSION: Byte = 1
        private const val SALT = 16
        private const val SLOT_SIZE = SALT + AesGcm.NONCE_LENGTH + 32 + AesGcm.TAG_LENGTH
        /** Crockford base32: no I, L, O, U. */
        private const val ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

        fun format(raw: String) = raw.chunked(4).joinToString("-")

        /** Upper-cases, drops spaces/dashes, maps O->0 and I/L->1; null unless exactly 16 valid characters remain. */
        fun normalize(input: String): String? {
            val s = input.uppercase().filter { it != '-' && !it.isWhitespace() }
                .map { when (it) { 'O' -> '0'; 'I', 'L' -> '1'; else -> it } }.joinToString("")
            return if (s.length == CODE_LENGTH && s.all { it in ALPHABET }) s else null
        }
    }
}
