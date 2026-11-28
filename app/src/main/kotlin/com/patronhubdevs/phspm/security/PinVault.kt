package com.patronhubdevs.phspm.security

import com.patronhubdevs.phv.crypto.AesGcm
import com.patronhubdevs.phv.crypto.Argon2Params
import com.patronhubdevs.phv.crypto.Argon2id
import com.patronhubdevs.phv.crypto.AuthenticationFailedException
import com.patronhubdevs.phv.crypto.PasswordEncoding
import com.patronhubdevs.phv.crypto.RandomSource
import com.patronhubdevs.phv.crypto.SystemRandom
import com.patronhubdevs.phv.crypto.wipe
import java.io.File
import java.security.GeneralSecurityException

/** Rules for the quick-unlock PIN and for when the master password must be used again. Pure, unit-tested. */
object PinPolicy {
    const val LENGTH = 6
    const val MAX_FAILURES = 5
    const val MASTER_PASSWORD_MAX_AGE_MS = 14L * 24 * 60 * 60 * 1000

    /** Null when the PIN is acceptable, otherwise a message for the user. */
    fun validate(pin: CharArray): String? {
        if (pin.size != LENGTH || !pin.all { it in '0'..'9' }) return "The PIN must be exactly $LENGTH digits."
        val s = String(pin)
        val d = s.map { it - '0' }
        if (d.all { it == d[0] }) return "Choose a PIN that is not one repeated digit."
        val steps = d.zipWithNext { a, b -> b - a }
        if (steps.all { it == 1 } || steps.all { it == -1 }) return "Choose a PIN that is not a straight sequence."
        if (s.substring(0, 3) == s.substring(3) || (s[0] == s[2] && s[2] == s[4] && s[1] == s[3] && s[3] == s[5])) {
            return "Choose a PIN without an obvious repeating pattern."
        }
        return null
    }

    /** Delay imposed after [failures] consecutive wrong PINs. The final failure wipes the PIN instead of delaying. */
    fun lockoutMillis(failures: Int): Long = when {
        failures < 3 -> 0L
        failures == 3 -> 30_000L
        else -> 60_000L
    }

    fun remainingLockMs(failures: Int, lastFailureAt: Long, now: Long): Long {
        val lock = lockoutMillis(failures)
        if (lock == 0L) return 0L
        val elapsed = now - lastFailureAt
        if (elapsed < 0) return lock        // clock moved backwards: do not shorten the delay
        return (lock - elapsed).coerceAtLeast(0L)
    }

    fun masterPasswordRequired(lastAuthAt: Long, bootCountAtAuth: Int, now: Long, bootCountNow: Int): Boolean {
        if (now < lastAuthAt) return true
        if (now - lastAuthAt > MASTER_PASSWORD_MAX_AGE_MS) return true
        if (bootCountAtAuth >= 0 && bootCountNow >= 0 && bootCountAtAuth != bootCountNow) return true
        return false
    }
}

class PinInvalidException(val attemptsLeft: Int) : GeneralSecurityException("Wrong PIN.")
class PinLockedException(val remainingMs: Long) : GeneralSecurityException("PIN entry is temporarily locked.")
class PinWipedException(reason: String = "PIN unlock was turned off.") : GeneralSecurityException(reason)

/** Hardware-backed (Android Keystore) wrapping key that never leaves the device. Test doubles use software keys. */
interface DeviceKeyWrapper {
    /** Creates the device key if needed and returns iv || ciphertext. */
    fun wrap(localId: String, plaintext: ByteArray, aad: ByteArray): ByteArray
    /** @throws GeneralSecurityException when the key is gone/invalid or the data does not authenticate. */
    fun unwrap(localId: String, blob: ByteArray, aad: ByteArray): ByteArray
    fun delete(localId: String)
}

/**
 * Device-bound PIN unlock. The vault's DEK is sealed twice: first under Argon2id(PIN, salt), then under a
 * non-exportable device key. A copied file is useless without this device; on the device, guesses are counted
 * (persisted BEFORE each check), delayed after the 3rd miss and the wrapped copy is destroyed on the 5th, after
 * which only the master password works. A root attacker who can edit app files can reset the counter, but still
 * cannot read the device key out of the Keystore. The master password stays the real encryption root.
 */
class PinVault(
    private val dir: File,
    private val wrapper: DeviceKeyWrapper,
    private val clock: () -> Long = System::currentTimeMillis,
    private val random: RandomSource = SystemRandom,
    private val argon: Argon2Params = PIN_ARGON,
) {
    private fun blob(id: String) = File(dir, "$id.pin")
    private fun state(id: String) = File(dir, "$id.cnt")
    private fun aad(id: String, vaultUuid: String) = "PHSPM pin DEK v1|$id|$vaultUuid".toByteArray(Charsets.UTF_8)

    fun isEnrolled(localId: String): Boolean = blob(localId).exists()

    @Synchronized
    fun enroll(localId: String, vaultUuid: String, pin: CharArray, dek: ByteArray) {
        PinPolicy.validate(pin)?.let { throw IllegalArgumentException(it) }
        remove(localId)
        if (!dir.isDirectory && !dir.mkdirs()) throw java.io.IOException("cannot create PIN storage")
        val salt = random.bytes(SALT_LENGTH)
        val nonce = random.bytes(AesGcm.NONCE_LENGTH)
        val pinBytes = PasswordEncoding.encode(pin)
        val key = try { Argon2id.derive(pinBytes, salt, argon) } finally { pinBytes.wipe() }
        val inner = try { nonce + AesGcm.seal(key, nonce, aad(localId, vaultUuid), dek) } finally { key.wipe() }
        val outer = wrapper.wrap(localId, inner, aad(localId, vaultUuid))
        val tmp = File(dir, "$localId.pin.tmp")
        tmp.writeBytes(byteArrayOf(VERSION) + salt + outer)
        try {
            try {
                java.nio.file.Files.move(tmp.toPath(), blob(localId).toPath(), java.nio.file.StandardCopyOption.REPLACE_EXISTING, java.nio.file.StandardCopyOption.ATOMIC_MOVE)
            } catch (e: java.nio.file.AtomicMoveNotSupportedException) {
                java.nio.file.Files.move(tmp.toPath(), blob(localId).toPath(), java.nio.file.StandardCopyOption.REPLACE_EXISTING)
            }
        } catch (e: java.io.IOException) {
            tmp.delete(); remove(localId); throw e
        }
    }

    /** Returns the DEK; the caller wipes it. The PIN array is NOT wiped here. */
    @Synchronized
    fun unlock(localId: String, vaultUuid: String, pin: CharArray): ByteArray {
        val file = blob(localId)
        if (!file.exists()) throw PinWipedException("PIN unlock is not set up.")
        val (failuresBefore, lastAt) = readState(localId)
        val remaining = PinPolicy.remainingLockMs(failuresBefore, lastAt, clock())
        if (remaining > 0) throw PinLockedException(remaining)
        val failures = failuresBefore + 1
        writeState(localId, failures, clock())        // counted before verification: killing the process does not help
        val data = file.readBytes()
        if (data.size < 1 + SALT_LENGTH + AesGcm.NONCE_LENGTH + AesGcm.TAG_LENGTH || data[0] != VERSION) {
            remove(localId); throw PinWipedException("PIN data was unreadable and was removed.")
        }
        val salt = data.copyOfRange(1, 1 + SALT_LENGTH)
        val inner = try {
            wrapper.unwrap(localId, data.copyOfRange(1 + SALT_LENGTH, data.size), aad(localId, vaultUuid))
        } catch (e: GeneralSecurityException) {
            remove(localId); throw PinWipedException("The device key for PIN unlock is no longer valid.")
        }
        val pinBytes = PasswordEncoding.encode(pin)
        try {
            val key = Argon2id.derive(pinBytes, salt, argon)
            try {
                val dek = AesGcm.open(key, inner.copyOfRange(0, AesGcm.NONCE_LENGTH), aad(localId, vaultUuid),
                    inner.copyOfRange(AesGcm.NONCE_LENGTH, inner.size))
                state(localId).delete()
                return dek
            } catch (e: AuthenticationFailedException) {
                if (failures >= PinPolicy.MAX_FAILURES) {
                    remove(localId)
                    throw PinWipedException("Too many wrong PINs. PIN unlock was turned off: use your master password.")
                }
                throw PinInvalidException(PinPolicy.MAX_FAILURES - failures)
            } finally {
                key.wipe()
            }
        } finally {
            pinBytes.wipe(); inner.wipe()
        }
    }

    @Synchronized
    fun remove(localId: String) {
        try { wrapper.delete(localId) } catch (_: GeneralSecurityException) { /* alias may not exist */ }
        blob(localId).delete(); state(localId).delete(); File(dir, "$localId.pin.tmp").delete()
    }

    /** Seconds the user must still wait, 0 when entry is open. */
    fun remainingLockMs(localId: String): Long {
        val (f, at) = readState(localId)
        return PinPolicy.remainingLockMs(f, at, clock())
    }

    private fun readState(id: String): Pair<Int, Long> {
        val f = state(id)
        if (!f.exists()) return 0 to 0L
        return try {
            val (a, b) = f.readText().trim().split(',')
            a.toInt().coerceAtLeast(0) to b.toLong()
        } catch (e: Exception) {
            (PinPolicy.MAX_FAILURES - 1) to clock()      // corrupt counter: assume the worst, never reset
        }
    }

    private fun writeState(id: String, failures: Int, at: Long) { state(id).writeText("$failures,$at") }

    companion object {
        private const val VERSION: Byte = 1
        private const val SALT_LENGTH = 32
        /** Defence in depth only; the device key and the attempt limit are the primary barriers. */
        val PIN_ARGON = Argon2Params(memoryKiB = 19_456, iterations = 3, parallelism = 1)
    }
}

/** Remembers when/under which boot the master password was last typed, to force it again after reboot or 14 days. */
class QuickUnlockGate(
    private val dir: File,
    private val clock: () -> Long = System::currentTimeMillis,
    private val bootCount: () -> Int = { -1 },
) {
    private fun file(id: String) = File(dir, "$id.meta")

    @Synchronized fun recordMasterAuth(localId: String) {
        if (!dir.isDirectory) dir.mkdirs()
        file(localId).writeText("${clock()},${bootCount()}")
    }

    /** Starts the clock for a vault that has quick unlock but no record yet (e.g. enrolled by an earlier version). */
    @Synchronized fun ensure(localId: String) { if (!file(localId).exists()) recordMasterAuth(localId) }

    @Synchronized fun masterPasswordRequired(localId: String): Boolean {
        val f = file(localId)
        if (!f.exists()) { recordMasterAuth(localId); return false }
        return try {
            val (t, b) = f.readText().trim().split(',')
            PinPolicy.masterPasswordRequired(t.toLong(), b.toInt(), clock(), bootCount())
        } catch (e: Exception) {
            true
        }
    }

    @Synchronized fun remove(localId: String) { file(localId).delete() }
}
