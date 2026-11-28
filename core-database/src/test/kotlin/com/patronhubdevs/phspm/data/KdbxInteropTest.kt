package com.patronhubdevs.phspm.data

import com.patronhubdevs.phv.crypto.KeePassKeyFile
import com.patronhubdevs.phv.kdbx.KdbxArgon2
import com.patronhubdevs.phv.kdbx.KdbxDetect
import com.patronhubdevs.phv.kdbx.KdbxException
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Base64

/**
 * KeePass interoperability against real KeePass databases (from the pykeepass test suite, GPL-3.0, used only as
 * test fixtures) and expectations produced by pykeepass, an independent KDBX implementation.
 */
class KdbxInteropTest {
    private fun res(name: String): ByteArray = KdbxInteropTest::class.java.getResourceAsStream("/kdbx/$name")!!.use { it.readBytes() }
    private fun text(name: String) = String(res(name), Charsets.UTF_8)
    private class Case(val file: String, val keyFile: String?, val version: String, val entries: Int, val groups: Int)
    private val cases = text("index.tsv").lines().filter { it.isNotBlank() }.map {
        val c = it.split('\t'); Case(c[0], c[1].ifEmpty { null }, c[2], c[3].toInt(), c[5].toInt())
    }
    private fun key(c: Case, password: String = "password") =
        KeePassKeyFile.kdbxCompositeKey(password.toCharArray(), c.keyFile?.let { KeePassKeyFile.key(res(it)) })

    private fun b64(s: String) = Base64.getEncoder().encodeToString(s.toByteArray(Charsets.UTF_8))
    private fun path(doc: VaultDocument, g: java.util.UUID?): String {
        val names = ArrayList<String>(); var cur = g
        while (cur != null) { val grp = doc.groups.first { it.id == cur }; names.add(0, grp.name); cur = grp.parentId }
        return names.joinToString("/")
    }
    /** Same line format as tools-generated .expected files. */
    private fun lines(doc: VaultDocument): List<String> = doc.entries.map { e ->
        val strings = e.customFields.map { "${it.name}=${it.value}" } +
            (if (e.email.isNotEmpty()) listOf("Email=${e.email}") else emptyList()) +
            e.androidPackages.mapIndexed { i, a -> (if (i == 0) "AndroidApp" else "AndroidApp_${i + 1}") + "=" + a }
        listOf(b64(path(doc, e.groupId)), b64(e.title), b64(e.username), b64(e.password), b64(e.url), b64(e.notes),
            b64(e.tags.joinToString(";")), b64(strings.sorted().joinToString("\n")), e.history.size.toString(),
            b64(e.attachments.map { "${it.name}:${it.data.size}" }.sorted().joinToString(",")), if (e.expiresAt != null) "1" else "0",
        ).joinToString("\t")
    }.sorted()

    @Test fun importsEveryRealKeePassSampleExactlyAsPykeepassReadsIt() {
        assertEquals(8, cases.size)
        for (c in cases) {
            val imported = KdbxConverter.read(res(c.file), key(c))
            assertEquals("${c.file} version", "KDBX ${c.version}", imported.sourceFormat)
            val expected = text(c.file + ".expected").lines().filter { it.isNotBlank() }.sorted()
            assertEquals("${c.file} entries", expected, lines(imported.document))
            assertEquals("${c.file} groups", c.groups - 1, imported.document.groups.size)    // pykeepass counts the root group
        }
    }

    @Test fun wrongPasswordOrMissingKeyFileIsRejected() {
        for (c in cases) {
            expectThrows<KdbxException.WrongCredentials>(c.file) { KdbxConverter.read(res(c.file), key(c, "wrong")) }
            if (c.keyFile != null) {
                expectThrows<KdbxException.WrongCredentials>(c.file) { KdbxConverter.read(res(c.file), KeePassKeyFile.kdbxCompositeKey("password".toCharArray(), null)) }
            }
        }
    }

    @Test fun modifiedDatabasesAreRejected() {
        val c = cases.first { it.file == "test4_aes.kdbx" }
        val file = res(c.file)
        val headerByte = file.copyOf().also { it[20] = (it[20].toInt() xor 1).toByte() }
        expectThrows<KdbxException.Corrupt>("header") { KdbxConverter.read(headerByte, key(c)) }
        val bodyByte = file.copyOf().also { it[it.size - 10] = (it[it.size - 10].toInt() xor 1).toByte() }
        expectThrows<KdbxException.Corrupt>("block") { KdbxConverter.read(bodyByte, key(c)) }
        expectThrows<KdbxException>("truncated") { KdbxConverter.read(file.copyOf(file.size - 40), key(c)) }
        val v3 = cases.first { it.file == "test3.kdbx" }
        val v3Body = res(v3.file).also { it[it.size - 5] = (it[it.size - 5].toInt() xor 1).toByte() }
        expectThrows<KdbxException>("v3 body") { KdbxConverter.read(v3Body, key(v3)) }
    }

    @Test fun twofishAndNonKdbxAreReportedClearly() {
        expectThrows<KdbxException.UnsupportedCipher>("twofish") {
            KdbxConverter.read(res("test4_twofish.kdbx"), KeePassKeyFile.kdbxCompositeKey("password".toCharArray(), KeePassKeyFile.key(res("test4.key"))))
        }
        assertTrue(KdbxDetect.isKdbx(res("test3.kdbx")))
        assertFalse(KdbxDetect.isKdbx("not a database".toByteArray()))
    }

    @Test fun exportThenImportPreservesTheWholeVault() {
        var doc = VaultOps.newVault("Round trip", 1, 1_700_000_000_000L)
        doc = VaultOps.addGroup(doc, "Work", null, 1_700_000_000_000L, java.util.UUID(1, 1))
        doc = VaultOps.addGroup(doc, "Servers", java.util.UUID(1, 1), 1_700_000_000_000L, java.util.UUID(1, 2))
        val entry = Entry(
            id = java.util.UUID(2, 1), title = "Mail <&> \"quotes\"", username = "alice", password = "TEST-ONLY pässwörd 🔒",
            url = "https://mail.example", email = "alice@example.com", notes = "line 1\nline 2", category = "Web",
            groupId = java.util.UUID(1, 2), tags = listOf("a", "b"),
            customFields = listOf(CustomField("PIN", "0000", true), CustomField("Branch", "Makati", false)),
            createdAt = 0, modifiedAt = 0, expiresAt = 1_900_000_000_000L, favorite = true,
            attachments = listOf(Attachment("note.txt", "application/octet-stream", "hello".toByteArray())),
            androidPackages = listOf("com.example.mail", "com.example.mail2"),
        )
        doc = VaultOps.upsertEntry(doc, entry, 1_700_000_001_000L)
        doc = VaultOps.upsertEntry(doc, doc.entries[0].copy(password = "TEST-ONLY newer"), 1_700_000_002_000L)
        doc = VaultOps.upsertEntry(doc, Entry(id = java.util.UUID(2, 2), title = "Top level", createdAt = 0, modifiedAt = 0), 1_700_000_003_000L)

        val keyFile = KeePassKeyFile.generate()
        val composite = KeePassKeyFile.kdbxCompositeKey("TEST-ONLY export".toCharArray(), KeePassKeyFile.key(keyFile))
        val kdbx = KdbxConverter.write(doc, composite, KdbxArgon2(19_456, 2, 1))
        assertFalse(String(kdbx, Charsets.ISO_8859_1).contains("TEST-ONLY newer"))
        val back = KdbxConverter.read(kdbx, composite).document

        assertEquals(doc.name, back.name)
        assertEquals(doc.groups.map { it.id to it.name to it.parentId }.toSet(), back.groups.map { it.id to it.name to it.parentId }.toSet())
        fun norm(e: Entry) = e.copy(attachments = e.attachments.map { Attachment(it.name, "application/octet-stream", it.data) })
        val original = doc.entries.associateBy { it.id }
        for (e in back.entries) {
            val o = norm(original.getValue(e.id))
            assertEquals(o.copy(createdAt = (o.createdAt / 1000) * 1000), e)
        }
        assertEquals(doc.entries.size, back.entries.size)
        expectThrows<KdbxException.WrongCredentials>("no key file") {
            KdbxConverter.read(kdbx, KeePassKeyFile.kdbxCompositeKey("TEST-ONLY export".toCharArray(), null))
        }
    }

    private inline fun <reified T : Throwable> expectThrows(what: String, block: () -> Unit) {
        try { block() } catch (e: Throwable) { if (e is T) return; throw AssertionError("$what: expected ${T::class.java.simpleName} but got $e") }
        throw AssertionError("$what: expected ${T::class.java.simpleName} but nothing was thrown")
    }
}
