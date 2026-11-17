package com.patronhubdevs.phspm.security

import android.app.ActivityManager
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.PersistableBundle
import android.os.SystemClock
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import com.patronhubdevs.phspm.storage.SettingsStore
import com.patronhubdevs.phv.crypto.Argon2Params
import com.patronhubdevs.phv.format.PhvFormat
import com.patronhubdevs.phv.format.PhvLimits
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.io.File
import java.security.GeneralSecurityException
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** Resource limits for this device: Argon2 memory is capped at half of the large-heap budget. */
fun deviceLimits(context: Context): PhvLimits {
    val manager = context.getSystemService(Context.ACTIVITY_SERVICE) as ActivityManager
    val heapKiB = manager.largeMemoryClass.toLong() * 1024
    val argonCap = (heapKiB / 2).coerceIn(Argon2Params.MIN_MEMORY_KIB.toLong(), 262_144L).toInt()
    return PhvLimits(maxFileSize = PhvFormat.MAX_FILE_SIZE, maxArgon2MemoryKiB = argonCap)
}

/** Copies secrets to the clipboard marked as sensitive and clears them after the configured delay. */
class ClipboardHelper(context: Context, private val settings: SettingsStore) {
    private val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
    private val handler = Handler(Looper.getMainLooper())
    private val clearTask = Runnable { clearNow() }
    private var pending = false

    fun copySensitive(text: String) {
        val clip = ClipData.newPlainText("PHSPM", text)
        clip.description.extras = PersistableBundle().apply { putBoolean("android.content.extra.IS_SENSITIVE", true) }
        clipboard.setPrimaryClip(clip)
        pending = true
        handler.removeCallbacks(clearTask)
        handler.postDelayed(clearTask, settings.settings.value.clipboardClearSeconds * 1000L)
    }

    /** Clears the clipboard if PHSPM put something there. Other apps' clips are left alone. */
    fun clearNow() {
        if (!pending) return
        pending = false
        handler.removeCallbacks(clearTask)
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) clipboard.clearPrimaryClip()
            else clipboard.setPrimaryClip(ClipData.newPlainText("", ""))
        } catch (e: RuntimeException) {
            // Some vendors throw when the app is not focused; nothing more can be done from here.
        }
    }
}

/** Locks the vault after inactivity, when the app leaves the foreground (if configured) and on screen-off. */
class AutoLockManager(
    private val session: VaultSession,
    private val settings: SettingsStore,
    private val clipboard: ClipboardHelper,
    scope: CoroutineScope,
) {
    @Volatile private var lastInteraction = SystemClock.elapsedRealtime()
    private var startedActivities = 0

    init {
        scope.launch {
            while (isActive) {
                delay(2_000)
                checkInactivity()
            }
        }
    }

    fun onUserInteraction() {
        lastInteraction = SystemClock.elapsedRealtime()
    }

    fun onActivityStarted() {
        startedActivities++
        checkInactivity()      // the timer does not run while the process is frozen in the background
        onUserInteraction()
    }

    fun onActivityStopped() {
        startedActivities = (startedActivities - 1).coerceAtLeast(0)
        if (startedActivities == 0 && settings.settings.value.autoLockSeconds == 0) lockNow()
    }

    fun onScreenOff() = lockNow()

    private fun checkInactivity() {
        if (!session.isUnlocked) return
        val timeout = settings.settings.value.autoLockSeconds
        val idle = SystemClock.elapsedRealtime() - lastInteraction
        if (timeout > 0 && idle >= timeout * 1000L) lockNow()
        if (timeout == 0 && startedActivities == 0) lockNow()
    }

    fun lockNow() {
        session.lock()
        clipboard.clearNow()
    }
}

class BiometricKeyInvalidatedException : GeneralSecurityException("The biometric key is no longer valid.")

/**
 * Device-bound convenience unlock. A hardware-backed AES key that can only be used after a strong biometric
 * authentication encrypts a copy of the vault's DEK. The encrypted copy lives in app-private storage, never in
 * the portable .phvault file, and the master password keeps working without it.
 */
class BiometricKeyStore(private val context: Context) {
    private val directory = File(context.filesDir, "biometric")
    private fun alias(localId: String) = "phspm.bio.$localId"
    private fun blob(localId: String) = File(directory, "$localId.bin")
    private fun keyStore() = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
    private fun aad(localId: String, vaultUuid: String) = "PHSPM biometric DEK v1|$localId|$vaultUuid".toByteArray(Charsets.UTF_8)

    fun isAvailable(): Boolean =
        BiometricManager.from(context).canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG) ==
            BiometricManager.BIOMETRIC_SUCCESS

    fun isEnrolled(localId: String): Boolean = blob(localId).exists()

    /** Creates a fresh key and returns a cipher for BiometricPrompt. @throws GeneralSecurityException */
    fun beginEnrollment(localId: String): Cipher {
        remove(localId)
        val builder = KeyGenParameterSpec.Builder(alias(localId), KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setUserAuthenticationRequired(true)
            .setInvalidatedByBiometricEnrollment(true)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            builder.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
        }
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        generator.init(builder.build())
        val key = generator.generateKey()
        return Cipher.getInstance(TRANSFORMATION).apply { init(Cipher.ENCRYPT_MODE, key) }
    }

    /** Call with the cipher returned by a successful BiometricPrompt. */
    fun finishEnrollment(localId: String, vaultUuid: String, authorizedCipher: Cipher, dek: ByteArray) {
        authorizedCipher.updateAAD(aad(localId, vaultUuid))
        val ciphertext = authorizedCipher.doFinal(dek)
        val iv = authorizedCipher.iv
        check(iv.size == IV_LENGTH) { "unexpected IV length" }
        if (!directory.isDirectory && !directory.mkdirs()) throw GeneralSecurityException("cannot create biometric storage")
        blob(localId).writeBytes(byteArrayOf(BLOB_VERSION) + iv + ciphertext)
    }

    /**
     * @throws BiometricKeyInvalidatedException when biometrics were re-enrolled, the key is gone or the stored
     * copy is unreadable. The enrollment is removed; the master password must be used.
     */
    fun beginUnlock(localId: String): Cipher {
        val data = try {
            blob(localId).readBytes()
        } catch (e: java.io.IOException) {
            throw BiometricKeyInvalidatedException()
        }
        if (data.size <= 1 + IV_LENGTH || data[0] != BLOB_VERSION) {
            remove(localId)
            throw BiometricKeyInvalidatedException()
        }
        try {
            val key = keyStore().getKey(alias(localId), null) as? SecretKey ?: throw KeyPermanentlyInvalidatedException()
            return Cipher.getInstance(TRANSFORMATION).apply {
                init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, data.copyOfRange(1, 1 + IV_LENGTH)))
            }
        } catch (e: KeyPermanentlyInvalidatedException) {
            remove(localId)
            throw BiometricKeyInvalidatedException()
        } catch (e: java.security.UnrecoverableKeyException) {
            remove(localId)
            throw BiometricKeyInvalidatedException()
        }
    }

    /** Returns the DEK; the caller wipes it. */
    fun finishUnlock(localId: String, vaultUuid: String, authorizedCipher: Cipher): ByteArray {
        val data = blob(localId).readBytes()
        try {
            authorizedCipher.updateAAD(aad(localId, vaultUuid))
            return authorizedCipher.doFinal(data, 1 + IV_LENGTH, data.size - 1 - IV_LENGTH)
        } catch (e: GeneralSecurityException) {
            remove(localId)
            throw BiometricKeyInvalidatedException()
        }
    }

    fun remove(localId: String) {
        try {
            keyStore().deleteEntry(alias(localId))
        } catch (e: GeneralSecurityException) {
            // The alias may not exist; the blob is deleted regardless.
        }
        blob(localId).delete()
    }

    companion object {
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val TRANSFORMATION = "AES/GCM/NoPadding"
        private const val IV_LENGTH = 12
        private const val BLOB_VERSION: Byte = 1
    }
}

object BiometricAuth {
    /** Shows the system biometric prompt bound to [cipher]. [onFailure] gets null when the user simply cancelled. */
    fun authenticate(
        activity: FragmentActivity,
        title: String,
        subtitle: String,
        cipher: Cipher,
        onSuccess: (Cipher) -> Unit,
        onFailure: (String?) -> Unit,
    ) {
        val callback = object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                val authorized = result.cryptoObject?.cipher
                if (authorized != null) onSuccess(authorized) else onFailure("Biometric authentication returned no key.")
            }

            override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                val cancelled = errorCode == BiometricPrompt.ERROR_USER_CANCELED ||
                    errorCode == BiometricPrompt.ERROR_NEGATIVE_BUTTON || errorCode == BiometricPrompt.ERROR_CANCELED
                onFailure(if (cancelled) null else errString.toString())
            }
        }
        val info = BiometricPrompt.PromptInfo.Builder()
            .setTitle(title)
            .setSubtitle(subtitle)
            .setNegativeButtonText("Use master password")
            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
            .setConfirmationRequired(false)
            .build()
        BiometricPrompt(activity, ContextCompat.getMainExecutor(activity), callback)
            .authenticate(info, BiometricPrompt.CryptoObject(cipher))
    }
}
