package com.patronhubdevs.phspm.security

import android.content.Context
import android.provider.Settings
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.io.File
import java.security.GeneralSecurityException
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** Android Keystore AES-256-GCM key per vault; no user authentication (the PIN is checked by [PinVault]). */
class AndroidDeviceKeyWrapper : DeviceKeyWrapper {
    private fun alias(id: String) = "phspm.pin.$id"
    private fun ks() = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    override fun wrap(localId: String, plaintext: ByteArray, aad: ByteArray): ByteArray {
        val key = (ks().getKey(alias(localId), null) as? SecretKey) ?: generate(localId)
        val cipher = Cipher.getInstance(TRANSFORMATION).apply { init(Cipher.ENCRYPT_MODE, key); updateAAD(aad) }
        return cipher.iv + cipher.doFinal(plaintext)
    }

    override fun unwrap(localId: String, blob: ByteArray, aad: ByteArray): ByteArray {
        if (blob.size <= IV_LENGTH) throw GeneralSecurityException("short blob")
        val key = ks().getKey(alias(localId), null) as? SecretKey ?: throw GeneralSecurityException("device key missing")
        val cipher = Cipher.getInstance(TRANSFORMATION).apply {
            init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, blob.copyOfRange(0, IV_LENGTH))); updateAAD(aad)
        }
        return cipher.doFinal(blob, IV_LENGTH, blob.size - IV_LENGTH)
    }

    override fun delete(localId: String) { ks().deleteEntry(alias(localId)) }

    private fun generate(id: String): SecretKey {
        val spec = KeyGenParameterSpec.Builder(alias(id), KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .build()
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").apply { init(spec) }.generateKey()
    }

    private companion object {
        const val TRANSFORMATION = "AES/GCM/NoPadding"
        const val IV_LENGTH = 12
    }
}

fun createPinVault(context: Context) = PinVault(File(context.filesDir, "pin"), AndroidDeviceKeyWrapper())

fun createQuickUnlockGate(context: Context) = QuickUnlockGate(
    File(context.filesDir, "quickunlock"),
    bootCount = { try { Settings.Global.getInt(context.contentResolver, Settings.Global.BOOT_COUNT, -1) } catch (e: Exception) { -1 } },
)
