package com.patronhubdevs.phspm

import android.content.ClipboardManager
import android.content.Context
import android.content.pm.PackageManager
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import androidx.room.Room
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.patronhubdevs.phspm.data.Entry
import com.patronhubdevs.phspm.data.VaultOps
import com.patronhubdevs.phspm.security.BiometricKeyInvalidatedException
import com.patronhubdevs.phspm.security.BiometricKeyStore
import com.patronhubdevs.phspm.security.SessionState
import com.patronhubdevs.phspm.security.VaultLockedException
import com.patronhubdevs.phspm.security.VaultSession
import com.patronhubdevs.phspm.storage.MetadataDatabase
import com.patronhubdevs.phspm.storage.VaultFileStore
import com.patronhubdevs.phv.crypto.Argon2Params
import com.patronhubdevs.phv.format.PhvException
import com.patronhubdevs.phv.format.PhvLimits
import kotlinx.coroutines.test.runTest
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.security.KeyStore
import java.util.UUID
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.spec.GCMParameterSpec

/**
 * On-device tests. They need a device or emulator: ./gradlew :app:connectedDebugAndroidTest
 * Biometric prompts cannot be driven from instrumentation; those paths are covered by the manual checklist in
 * docs/VERIFICATION_REPORT.md.
 */
@RunWith(AndroidJUnit4::class)
class DeviceTests {
    private val context: Context = InstrumentationRegistry.getInstrumentation().targetContext
    private val kdf = Argon2Params(19_456, 2, 1)
    private lateinit var dir: File
    private lateinit var db: MetadataDatabase
    private lateinit var session: VaultSession
    private val password get() = "TEST-ONLY device password".toCharArray()

    @Before fun setUp() {
        dir = File(context.cacheDir, "test-vaults-" + UUID.randomUUID()).apply { mkdirs() }
        db = Room.inMemoryDatabaseBuilder(context, MetadataDatabase::class.java).build()
        session = VaultSession(VaultFileStore(dir, PhvLimits()), db.vaultDao(), PhvLimits())
    }

    @After fun tearDown() {
        session.lock()
        db.close()
        dir.deleteRecursively()
    }

    private fun entry(title: String, secret: String) =
        Entry(id = UUID.randomUUID(), title = title, username = "user", password = secret, createdAt = 0, modifiedAt = 0)

    @Test fun vaultSurvivesLockAndReopenWithAndroidCryptoProvider() = runTest {
        val record = session.createVault("Device vault", password, kdf)
        session.mutate { VaultOps.upsertEntry(it, entry("Mail", "s3cret-TEST"), 1L) }
        session.lock()
        assertTrue(session.state.value is SessionState.Locked)
        session.unlockWithPassword(db.vaultDao().get(record.localId)!!, password)
        val doc = (session.state.value as SessionState.Unlocked).document
        assertEquals("s3cret-TEST", doc.entries.single().password)
        val onDisk = File(dir, record.localId + ".phvault").readBytes()
        assertFalse(String(onDisk, Charsets.ISO_8859_1).contains("s3cret-TEST"))
    }

    @Test fun wrongPasswordAndTamperedFileAreRejected() = runTest {
        val record = session.createVault("Device vault", password, kdf)
        session.lock()
        try {
            session.unlockWithPassword(record, "wrong".toCharArray()); fail("wrong password accepted")
        } catch (e: PhvException.WrongPasswordOrCorruptKeySlot) { }
        val file = File(dir, record.localId + ".phvault")
        val bytes = file.readBytes(); bytes[bytes.size - 1] = (bytes[bytes.size - 1].toInt() xor 1).toByte(); file.writeBytes(bytes)
        try {
            session.unlockWithPassword(record, password); fail("tampered file accepted")
        } catch (e: PhvException.PayloadAuthenticationFailed) { }
        assertTrue(session.state.value is SessionState.Locked)
    }

    @Test fun mutationsAreRefusedWhileLocked() = runTest {
        session.createVault("Device vault", password, kdf)
        session.lock()
        try {
            session.mutate { it }; fail("mutation on locked vault")
        } catch (e: VaultLockedException) { }
    }

    @Test fun masterPasswordChangeKeepsContentsAndRetiresOldPassword() = runTest {
        val record = session.createVault("Device vault", password, kdf)
        session.mutate { VaultOps.upsertEntry(it, entry("Mail", "keep-me"), 1L) }
        val newPassword = "TEST-ONLY second password"
        session.changeMasterPassword(password, newPassword.toCharArray(), kdf)
        session.lock()
        try {
            session.unlockWithPassword(record, password); fail("old password still works")
        } catch (e: PhvException.WrongPasswordOrCorruptKeySlot) { }
        session.unlockWithPassword(record, newPassword.toCharArray())
        assertEquals("keep-me", (session.state.value as SessionState.Unlocked).document.entries.single().password)
    }

    @Test fun importCreatesASeparateVaultAndNeverOverwrites() = runTest {
        val record = session.createVault("Original", password, kdf)
        val exported = session.encryptedBytes(record.localId)
        val imported = session.importVault(exported, password)
        assertFalse(imported.localId == record.localId)
        assertEquals(2, db.vaultDao().all().size)
        assertTrue(File(dir, record.localId + ".phvault").exists())
    }

    /** The export crash: FragmentActivity from androidx.fragment < 1.3.0 rejects Activity Result request codes. */
    @Test fun fragmentActivityAcceptsActivityResultRequestCodes() {
        val legacy = androidx.fragment.app.FragmentActivity::class.java.declaredMethods.any { it.name == "checkForValidRequestCode" }
        assertFalse("androidx.fragment older than 1.3.0 is on the classpath; export/import launchers will crash", legacy)
    }

    @Test fun exportWritesVerifiedEncryptedCopyThatImportsAndDecrypts() = runTest {
        val record = session.createVault("Original", password, kdf)
        session.mutate { VaultOps.upsertEntry(it, entry("Mail", "exported-TEST-secret"), 1L) }
        val target = File(context.cacheDir, "export-" + UUID.randomUUID() + ".phvault")
        try {
            com.patronhubdevs.phspm.storage.SafIo.writeAndVerify(context, android.net.Uri.fromFile(target), session.encryptedBytes(record.localId))
            assertFalse(String(target.readBytes(), Charsets.ISO_8859_1).contains("exported-TEST-secret"))
            session.lock()
            session.importVault(target.readBytes(), password)
            assertEquals("exported-TEST-secret", (session.state.value as SessionState.Unlocked).document.entries.single().password)
        } finally {
            target.delete()
        }
    }

    @Test fun exportStillWorksAfterTheVaultLocked() = runTest {
        val record = session.createVault("Original", password, kdf)
        session.lock()                                   // e.g. auto-lock while the system file picker is open
        val target = File(context.cacheDir, "export-" + UUID.randomUUID() + ".phvault")
        try {
            com.patronhubdevs.phspm.storage.SafIo.writeAndVerify(context, android.net.Uri.fromFile(target), session.encryptedBytes(record.localId))
            assertTrue(target.length() > 160)
        } finally {
            target.delete()
        }
    }

    @Test fun failedExportLeavesNoFileBehind() {
        val target = File(context.cacheDir, "export-" + UUID.randomUUID() + ".phvault").apply { writeBytes(ByteArray(0)) }
        try {
            com.patronhubdevs.phspm.storage.SafIo.writeAndVerify(context, android.net.Uri.fromFile(target), "not a vault".toByteArray())
            fail("non-vault data was exported")
        } catch (e: com.patronhubdevs.phv.format.ExportFailedException) {
            assertFalse(e.incompleteFileRemains)
        }
        assertFalse(target.exists())
    }

    /**
     * The reported defect path on real Android: export through ContentResolver streams (the same code the SAF picker
     * result uses), import those bytes, reopen after a simulated restart, and count credentials at every step.
     */
    @Test fun contentResolverExportThenImportKeepsEveryCredential() = runTest {
        val record = session.createVault("Device vault", password, kdf)
        for (i in 1..3) session.mutate { VaultOps.upsertEntry(it, entry("Entry $i", "TEST-secret-$i"), i.toLong()) }
        val target = File(context.cacheDir, "export-" + UUID.randomUUID() + ".phvault").apply { writeBytes(ByteArray(0)) }
        try {
            val uri = android.net.Uri.fromFile(target)
            val report = session.exportVault(record.localId, com.patronhubdevs.phspm.storage.SafIo.target(context, uri), target.name)
            assertEquals(3, report.entries)
            val exported = com.patronhubdevs.phspm.storage.SafIo.read(context, uri, PhvLimits().maxFileSize)
            session.lock()
            val imported = session.importVault(exported, password, target.name)
            assertEquals(3, (session.state.value as SessionState.Unlocked).document.entries.size)
            val restarted = VaultSession(VaultFileStore(dir, PhvLimits()), db.vaultDao(), PhvLimits())
            restarted.unlockWithPassword(db.vaultDao().get(imported.localId)!!, password)
            assertEquals(setOf("TEST-secret-1", "TEST-secret-2", "TEST-secret-3"),
                (restarted.state.value as SessionState.Unlocked).document.entries.map { it.password }.toSet())
            restarted.lock()
        } finally {
            target.delete()
        }
    }

    @Test fun androidKeystoreAesGcmRoundTrip() {
        val alias = "phspm.test." + UUID.randomUUID()
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        generator.init(
            KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM).setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256).build(),
        )
        val key = generator.generateKey()
        try {
            val enc = Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, key) }
            val sealed = enc.doFinal(ByteArray(32) { 5 })
            val dec = Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, enc.iv)) }
            assertTrue(ByteArray(32) { 5 }.contentEquals(dec.doFinal(sealed)))
        } finally {
            KeyStore.getInstance("AndroidKeyStore").apply { load(null) }.deleteEntry(alias)
        }
    }

    @Test fun missingBiometricEnrollmentIsReportedAsInvalidated() {
        val store = BiometricKeyStore(context)
        val id = UUID.randomUUID().toString()
        assertFalse(store.isEnrolled(id))
        try {
            store.beginUnlock(id); fail("unlock without enrollment")
        } catch (e: BiometricKeyInvalidatedException) { }
    }

    @Test fun manifestHasNoInternetPermissionAndBackupIsDisabled() {
        val info = context.packageManager.getPackageInfo(context.packageName, PackageManager.GET_PERMISSIONS)
        val permissions = info.requestedPermissions?.toList() ?: emptyList()
        assertFalse(permissions.contains("android.permission.INTERNET"))
        assertEquals(0, context.applicationInfo.flags and android.content.pm.ApplicationInfo.FLAG_ALLOW_BACKUP)
        assertTrue(context.getSystemService(Context.CLIPBOARD_SERVICE) is ClipboardManager)
    }
}
