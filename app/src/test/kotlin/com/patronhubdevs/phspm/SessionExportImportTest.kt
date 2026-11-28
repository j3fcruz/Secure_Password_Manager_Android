package com.patronhubdevs.phspm

import com.patronhubdevs.phspm.data.Entry
import com.patronhubdevs.phspm.data.VaultOps
import com.patronhubdevs.phspm.security.Diag
import com.patronhubdevs.phspm.security.SessionState
import com.patronhubdevs.phspm.security.VaultSession
import com.patronhubdevs.phspm.storage.VaultDao
import com.patronhubdevs.phspm.storage.VaultFileStore
import com.patronhubdevs.phspm.storage.VaultRecord
import com.patronhubdevs.phv.crypto.Argon2Params
import com.patronhubdevs.phv.format.ExportFailedException
import com.patronhubdevs.phv.format.ExportTarget
import com.patronhubdevs.phv.format.PhvException
import com.patronhubdevs.phv.format.PhvLimits
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.nio.file.Files
import java.util.UUID

private class FakeDao : VaultDao {
    val rows = LinkedHashMap<String, VaultRecord>()
    var failNextUpsert = false
    override fun observeAll(): Flow<List<VaultRecord>> = flowOf(rows.values.toList())
    override suspend fun all(): List<VaultRecord> = rows.values.toList()
    override suspend fun get(localId: String): VaultRecord? = rows[localId]
    override suspend fun upsert(record: VaultRecord) {
        if (failNextUpsert) { failNextUpsert = false; throw IllegalStateException("database is full (TEST)") }
        rows[record.localId] = record
    }
    override suspend fun delete(localId: String) { rows.remove(localId) }
}

private inline fun <reified T : Throwable> expect(block: () -> Unit): T {
    try { block() } catch (e: Throwable) { if (e is T) return e; throw AssertionError("expected ${T::class.java.simpleName} but got $e") }
    throw AssertionError("expected ${T::class.java.simpleName} but nothing was thrown")
}

/**
 * Export -> import through the real VaultSession (the code the Android UI calls), with file-backed export targets
 * that behave like a Storage Access Framework document: the destination exists (empty) before the write.
 */
class SessionExportImportTest {
    private val password get() = "TEST-ONLY session password".toCharArray()
    private val kdf = Argon2Params(19_456, 2, 1)

    private class Env {
        val dir: File = Files.createTempDirectory("phspm-session").toFile()
        val vaults = File(dir, "vaults")
        val dao = FakeDao()
        fun session() = VaultSession(VaultFileStore(vaults, PhvLimits()), dao, PhvLimits())
        fun destination(name: String) = File(dir, name).apply { writeBytes(ByteArray(0)) }   // picker creates it empty
        fun target(f: File) = ExportTarget({ FileOutputStream(f) }, { FileInputStream(f) }, { !f.exists() || f.delete() })
        fun vaultFiles() = (vaults.list() ?: emptyArray()).filter { it.endsWith(".phvault") }.sorted()
    }

    private fun withEnv(block: suspend (Env) -> Unit) = runTest {
        val env = Env()
        try { block(env) } finally { env.dir.deleteRecursively(); Diag.sink = {} }
    }

    private fun entries(s: VaultSession) = (s.state.value as SessionState.Unlocked).document.entries
    private fun cred(i: Int) = Entry(id = UUID.randomUUID(), title = "Entry $i", username = "user$i", password = "TEST-pw-$i", createdAt = 0, modifiedAt = 0)
    private suspend fun addCredentials(s: VaultSession, n: Int) { for (i in 1..n) s.mutate { VaultOps.upsertEntry(it, cred(i), 1_000L + i) } }

    @Test fun credentialsSurviveExportThenImportAndAppRestart() = withEnv { env ->
        val s = env.session()
        val original = s.createVault("My vault", password, kdf)
        addCredentials(s, 3)
        val expected = entries(s).map { Triple(it.title, it.username, it.password) }.toSet()

        val out = env.destination("My vault.phvault")
        val report = s.exportVault(original.localId, env.target(out), out.name)
        assertEquals(3, report.entries)
        s.lock()

        val imported = s.importVault(out.readBytes(), password, out.name)
        assertEquals(expected, entries(s).map { Triple(it.title, it.username, it.password) }.toSet())

        // "Process restart": a new session over the same files and registry.
        val restarted = env.session()
        restarted.unlockWithPassword(env.dao.rows.getValue(imported.localId), password)
        assertEquals(expected, entries(restarted).map { Triple(it.title, it.username, it.password) }.toSet())
        restarted.lock()
        restarted.unlockWithPassword(env.dao.rows.getValue(original.localId), password)
        assertEquals(3, entries(restarted).size)
    }

    /** The defect class "backup contains less than the screen": export must refuse instead of writing it. */
    @Test fun exportRefusesWhenTheStoredFileDoesNotMatchTheVaultOnScreen() = withEnv { env ->
        val s = env.session()
        val record = s.createVault("My vault", password, kdf)
        val emptyFile = File(env.vaults, record.localId + ".phvault").readBytes()
        addCredentials(s, 3)
        File(env.vaults, record.localId + ".phvault").writeBytes(emptyFile)    // stored file is stale, screen shows 3

        val out = env.destination("My vault.phvault")
        val e = expect<ExportFailedException> { s.exportVault(record.localId, env.target(out), out.name) }
        assertTrue(e.reason.contains("file: 0 credentials, screen: 3"))
        assertFalse("no stale backup may be left at the destination", out.exists())
    }

    @Test fun exportWhileLockedIsStillByteVerifiedAndImportable() = withEnv { env ->
        val s = env.session()
        val record = s.createVault("My vault", password, kdf)
        addCredentials(s, 2)
        s.lock()                                       // auto-lock while the system picker is open
        val out = env.destination("export.phvault")
        assertNull(s.exportVault(record.localId, env.target(out), out.name).entries)
        s.importVault(out.readBytes(), password, out.name)
        assertEquals(2, entries(s).size)
    }

    @Test fun secondExportContainsCredentialsAddedAfterTheFirst() = withEnv { env ->
        val s = env.session()
        val record = s.createVault("My vault", password, kdf)
        val first = env.destination("My vault.phvault")
        assertEquals(0, s.exportVault(record.localId, env.target(first), first.name).entries)
        addCredentials(s, 4)
        val second = env.destination("My vault (1).phvault")
        assertEquals(4, s.exportVault(record.localId, env.target(second), second.name).entries)
        s.lock(); s.importVault(second.readBytes(), password, second.name); assertEquals(4, entries(s).size)
    }

    @Test fun importingTheSameFileTwiceGivesDistinctVaultsThatBothOpen() = withEnv { env ->
        val s = env.session()
        val original = s.createVault("My vault", password, kdf)
        addCredentials(s, 2)
        val out = env.destination("v.phvault")
        s.exportVault(original.localId, env.target(out), out.name)
        val a = s.importVault(out.readBytes(), password, out.name)
        val b = s.importVault(out.readBytes(), password, out.name)
        assertEquals(3, setOf(original.localId, a.localId, b.localId).size)
        assertEquals(3, env.dao.rows.size)
        assertEquals(3, env.vaultFiles().size)
        for (r in listOf(a, b, original)) { s.lock(); s.unlockWithPassword(r, password); assertEquals(2, entries(s).size) }
    }

    @Test fun failedRegistrationLeavesNoFileAndNoRecord() = withEnv { env ->
        val s = env.session()
        val original = s.createVault("My vault", password, kdf)
        addCredentials(s, 1)
        val out = env.destination("v.phvault")
        s.exportVault(original.localId, env.target(out), out.name)
        val filesBefore = env.vaultFiles(); val rowsBefore = env.dao.rows.keys.toSet()
        env.dao.failNextUpsert = true
        expect<IllegalStateException> { s.importVault(out.readBytes(), password, out.name) }
        assertEquals(filesBefore, env.vaultFiles())
        assertEquals(rowsBefore, env.dao.rows.keys)
    }

    @Test fun wrongPasswordOrDamagedFileRegistersNothing() = withEnv { env ->
        val s = env.session()
        val original = s.createVault("My vault", password, kdf)
        addCredentials(s, 1)
        val out = env.destination("v.phvault")
        s.exportVault(original.localId, env.target(out), out.name)
        val filesBefore = env.vaultFiles()
        expect<PhvException.WrongPasswordOrCorruptKeySlot> { s.importVault(out.readBytes(), "wrong".toCharArray(), out.name) }
        val damaged = out.readBytes().also { it[it.size - 3] = (it[it.size - 3].toInt() xor 1).toByte() }
        expect<PhvException.PayloadAuthenticationFailed> { s.importVault(damaged, password, out.name) }
        assertEquals(filesBefore, env.vaultFiles()); assertEquals(1, env.dao.rows.size)
    }

    @Test fun failedExportWriteLeavesNoBackupAndKeepsTheVault() = withEnv { env ->
        val s = env.session()
        val record = s.createVault("My vault", password, kdf)
        addCredentials(s, 2)
        val out = env.destination("v.phvault")
        val failing = ExportTarget(
            { object : FileOutputStream(out) { override fun write(b: ByteArray) { super.write(b, 0, 20); throw IOException("ENOSPC (TEST)") } } },
            { FileInputStream(out) }, { out.delete() },
        )
        expect<ExportFailedException> { s.exportVault(record.localId, failing, out.name) }
        assertFalse(out.exists())
        assertEquals(2, entries(s).size)
    }

    @Test fun diagnosticsTraceTheFlowWithoutSecrets() = withEnv { env ->
        val lines = ArrayList<String>()
        Diag.sink = { lines.add(it) }
        val s = env.session()
        val record = s.createVault("Secret Vault Name", password, kdf)
        addCredentials(s, 3)
        val out = env.destination("backup.phvault")
        s.exportVault(record.localId, env.target(out), out.name)
        s.lock()
        val imported = s.importVault(out.readBytes(), password, out.name)

        val log = lines.joinToString("\n")
        for (secret in listOf("TEST-ONLY session password", "TEST-pw-1", "user1", "Entry 1", "Secret Vault Name")) {
            assertFalse("diagnostics leaked '$secret'", log.contains(secret))
        }
        assertTrue(log.contains("op=save stage=done localId=${record.localId}"))
        assertTrue(log.contains("op=export stage=stored-file localId=${record.localId}"))
        assertTrue(log.contains("fileEntries=3 screenEntries=3"))
        assertTrue(log.contains("op=export stage=done") && log.contains("entries=3 result=ok"))
        assertTrue(log.contains("op=import stage=done localId=${imported.localId}"))
        // The exported and the imported file are the same bytes: same fingerprint in both lines.
        val fp = Regex("op=export stage=done .*fp=([0-9a-f]+)").find(log)!!.groupValues[1]
        assertTrue(Regex("op=import stage=done .*fp=$fp").containsMatchIn(log))
    }

    /** Settings › Vault management: import while another, populated vault is open. Nothing is merged or replaced. */
    @Test fun importWhileAPopulatedVaultIsOpenAddsASeparateVault() = withEnv { env ->
        val s = env.session()
        val other = s.createVault("Backup source", password, kdf)
        addCredentials(s, 3)
        val out = env.destination("source.phvault")
        s.exportVault(other.localId, env.target(out), out.name)
        s.lock()
        val open = s.createVault("Daily", password, kdf)
        addCredentials(s, 2)

        val imported = s.importVault(out.readBytes(), password, out.name)      // "Daily" is open at this moment
        assertEquals(3, entries(s).size)
        assertEquals(setOf(other.localId, open.localId, imported.localId), env.dao.rows.keys)
        s.lock(); s.unlockWithPassword(open, password); assertEquals(2, entries(s).size)
        s.lock(); s.unlockWithPassword(other, password); assertEquals(3, entries(s).size)
    }

    /** First-run import: no vault registered on this device yet. */
    @Test fun firstRunImportWithNoRegisteredVault() = withEnv { env ->
        val source = Env()
        try {
            val s0 = source.session()
            val r = s0.createVault("From old phone", password, kdf)
            addCredentials(s0, 5)
            val out = env.destination("old-phone.phvault")
            s0.exportVault(r.localId, env.target(out), out.name)

            assertTrue(env.dao.rows.isEmpty())
            val s = env.session()
            val imported = s.importVault(out.readBytes(), password, out.name)
            assertEquals(5, entries(s).size)
            val restarted = env.session()
            restarted.unlockWithPassword(env.dao.rows.getValue(imported.localId), password)
            assertEquals(5, entries(restarted).size)
        } finally { source.dir.deleteRecursively() }
    }

    /** Two vaults with the same name stay separately identifiable and separately removable. */
    @Test fun sameNameVaultsAreIndependentlyIdentifiable() = withEnv { env ->
        val s = env.session()
        val a = s.createVault("My vault", password, kdf); addCredentials(s, 1)
        s.lock()
        val b = s.createVault("My vault", password, kdf); addCredentials(s, 4)
        assertFalse(a.localId == b.localId); assertFalse(a.vaultUuid == b.vaultUuid)
        s.lock(); s.unlockWithPassword(env.dao.rows.getValue(a.localId), password); assertEquals(1, entries(s).size)
        s.removeVault(env.dao.rows.getValue(a.localId))
        assertEquals(setOf(b.localId), env.dao.rows.keys)
        s.unlockWithPassword(env.dao.rows.getValue(b.localId), password); assertEquals(4, entries(s).size)
    }

    /**
     * Documents the ordering behind the first-run redirect: the new vault is in the registry (so the vault list is
     * no longer empty) while the session is still locked. UI must not decide visibility from these two facts.
     */
    @Test fun registrationIsVisibleBeforeTheImportedVaultIsOpen() = withEnv { env ->
        val src = env.session()
        val r = src.createVault("Source", password, kdf); addCredentials(src, 1)
        val out = env.destination("s.phvault"); src.exportVault(r.localId, env.target(out), out.name)
        val fresh = Env()
        try {
            var stateAtRegistration: SessionState? = null
            var watchedSession: VaultSession? = null
            val dao = object : VaultDao by fresh.dao {
                override suspend fun upsert(record: VaultRecord) { stateAtRegistration = watchedSession?.state?.value; fresh.dao.upsert(record) }
            }
            val watched = VaultSession(VaultFileStore(fresh.vaults, PhvLimits()), dao, PhvLimits())
            watchedSession = watched
            watched.importVault(out.readBytes(), password, out.name)
            assertTrue("the vault list changes while the session is still locked", stateAtRegistration is SessionState.Locked)
            assertTrue(watched.state.value is SessionState.Unlocked)
        } finally { fresh.dir.deleteRecursively() }
    }

    // ---------------------------------------------------------------- key files and KeePass

    private val keyFile = com.patronhubdevs.phv.crypto.KeePassKeyFile.generate()
    private val kf get() = com.patronhubdevs.phv.crypto.KeePassKeyFile.key(keyFile)

    @Test fun keyFileVaultNeedsBothPasswordAndKeyFileEverywhere() = withEnv { env ->
        val s = env.session()
        val record = s.createVault("Keyed", password, kdf, kf, "content://test/keyed.keyx")
        assertTrue(record.requiresKeyFile)
        addCredentials(s, 2)
        s.lock()
        expect<PhvException.KeyFileRequired> { s.unlockWithPassword(env.dao.rows.getValue(record.localId), password) }
        val wrongKey = com.patronhubdevs.phv.crypto.KeePassKeyFile.key(com.patronhubdevs.phv.crypto.KeePassKeyFile.generate())
        expect<PhvException.WrongPasswordOrCorruptKeySlot> { s.unlockWithPassword(env.dao.rows.getValue(record.localId), password, wrongKey) }
        s.unlockWithPassword(env.dao.rows.getValue(record.localId), password, kf)
        assertEquals(2, entries(s).size)

        val out = env.destination("keyed.phvault")
        assertEquals(2, s.exportVault(record.localId, env.target(out), out.name).entries)
        s.lock()
        expect<PhvException.KeyFileRequired> { s.importVault(out.readBytes(), password, out.name) }
        assertEquals(1, env.dao.rows.size)                               // failed import registered nothing
        val imported = s.importVault(out.readBytes(), password, out.name, kf, "content://test/keyed.keyx")
        assertTrue(imported.requiresKeyFile)
        assertEquals(2, entries(s).size)

        // Password change keeps the key-file requirement.
        s.changeMasterPassword(password, "TEST-ONLY new password".toCharArray(), kdf, kf)
        s.lock()
        expect<PhvException.KeyFileRequired> { s.unlockWithPassword(env.dao.rows.getValue(imported.localId), "TEST-ONLY new password".toCharArray()) }
        s.unlockWithPassword(env.dao.rows.getValue(imported.localId), "TEST-ONLY new password".toCharArray(), kf)
        assertEquals(2, entries(s).size)
    }

    @Test fun keePassDatabaseImportsAsANewVaultWithTheSameCredentials() = withEnv { env ->
        var doc = com.patronhubdevs.phspm.data.VaultOps.newVault("From KeePass", 1, 1_000L)
        for (i in 1..4) doc = com.patronhubdevs.phspm.data.VaultOps.upsertEntry(doc, cred(i), 2_000L + i)
        val composite = com.patronhubdevs.phv.crypto.KeePassKeyFile.kdbxCompositeKey(password, kf)
        val kdbx = com.patronhubdevs.phspm.data.KdbxConverter.write(doc, composite, com.patronhubdevs.phv.kdbx.KdbxArgon2(19_456, 2, 1))

        val s = env.session()
        expect<com.patronhubdevs.phv.kdbx.KdbxException.WrongCredentials> { s.importKdbx(kdbx, password, null, kdf, "db.kdbx", null) }
        assertTrue(env.dao.rows.isEmpty())
        val report = s.importKdbx(kdbx, password, kf, kdf, "db.kdbx", "content://test/db.keyx")
        assertEquals("KDBX 4.0", report.sourceFormat)
        assertTrue(report.record.requiresKeyFile)
        assertEquals(doc.entries.map { it.password }.toSet(), entries(s).map { it.password }.toSet())

        val restarted = env.session()
        restarted.unlockWithPassword(env.dao.rows.getValue(report.record.localId), password, kf)
        assertEquals(4, entries(restarted).size)
    }

    @Test fun keePassExportOpensWithTheSamePasswordAndKeyFile() = withEnv { env ->
        val s = env.session()
        val record = s.createVault("Keyed", password, kdf, kf)
        addCredentials(s, 3)
        val out = env.destination("Keyed.kdbx")
        val report = s.exportKdbx(record.localId, password, kf, kdf, env.target(out), out.name)
        assertEquals(3, report.entries)
        val composite = com.patronhubdevs.phv.crypto.KeePassKeyFile.kdbxCompositeKey(password, kf)
        val back = com.patronhubdevs.phspm.data.KdbxConverter.read(out.readBytes(), composite).document
        assertEquals(entries(s).map { it.password }.toSet(), back.entries.map { it.password }.toSet())
        assertFalse(String(out.readBytes(), Charsets.ISO_8859_1).contains("TEST-pw-1"))

        val wrong = env.destination("wrong.kdbx")
        expect<ExportFailedException> { s.exportKdbx(record.localId, "wrong".toCharArray(), kf, kdf, env.target(wrong), wrong.name) }
        assertFalse("no unusable file left behind", wrong.exists())
        val noKey = env.destination("nokey.kdbx")
        expect<ExportFailedException> { s.exportKdbx(record.localId, password, null, kdf, env.target(noKey), noKey.name) }
        assertFalse(noKey.exists())
    }
}
