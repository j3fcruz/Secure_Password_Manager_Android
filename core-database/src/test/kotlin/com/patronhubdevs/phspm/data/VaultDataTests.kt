package com.patronhubdevs.phspm.data

import com.patronhubdevs.phv.cbor.Cbor
import com.patronhubdevs.phv.cbor.CborDecoder
import com.patronhubdevs.phv.cbor.CborEncoder
import com.patronhubdevs.phv.crypto.Argon2Params
import com.patronhubdevs.phv.format.PhvFormat
import com.patronhubdevs.phv.format.PhvReader
import com.patronhubdevs.phv.format.PhvWriter
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Properties
import java.util.UUID

internal fun hex(s: String): ByteArray = ByteArray(s.length / 2) { s.substring(2 * it, 2 * it + 2).toInt(16).toByte() }
internal inline fun <reified T : Throwable> assertThrows(block: () -> Unit): T {
    try {
        block()
    } catch (e: Throwable) {
        if (e is T) return e
        throw AssertionError("expected ${T::class.java.simpleName} but got $e")
    }
    throw AssertionError("expected ${T::class.java.simpleName} but nothing was thrown")
}

private const val T0 = 1_700_000_000_000L
private fun id(n: Int) = UUID(0L, n.toLong())
private fun entry(n: Int, title: String, user: String = "user$n", password: String = "pw$n", url: String = "", group: UUID? = null) =
    Entry(id = id(n), title = title, username = user, password = password, url = url, groupId = group, createdAt = 0, modifiedAt = 0)
private fun vault() = VaultOps.newVault("Test", 1, T0, id(999))

class VaultCodecTest {
    private val vector: ByteArray = Properties().apply {
        VaultCodecTest::class.java.getResourceAsStream("/schema_v1_vector.properties")!!.use { load(it) }
    }.getProperty("cbor").let(::hex)

    @Test fun decodesIndependentlyEncodedDocument() {
        val doc = VaultCodec.decode(vector)
        assertEquals(1, doc.schemaVersion)
        assertEquals(UUID.fromString("00112233-4455-6677-8899-aabbccddeeff"), doc.id)
        assertEquals("Test vault \u00e9", doc.name)
        assertEquals(2, doc.groups.size)
        assertEquals(doc.groups[0].id, doc.groups[1].parentId)
        val e = doc.entries.single()
        assertEquals("Example", e.title); assertEquals("alice", e.username); assertEquals("TEST-ONLY-password-1", e.password)
        assertEquals("line1\nline2", e.notes); assertEquals(listOf("a", "b"), e.tags); assertTrue(e.favorite)
        assertEquals(CustomField("PIN", "0000", true), e.customFields.single())
        assertEquals(1_900_000_000_000L, e.expiresAt); assertEquals(doc.groups[1].id, e.groupId)
        assertEquals("old-TEST-password", e.history.single().password); assertNull(e.history.single().expiresAt)
        assertArrayEquals("hello".toByteArray(), e.attachments.single().data)
        assertEquals(listOf("com.example.app"), e.androidPackages)
        assertEquals(mapOf("k" to "v", "color" to "blue"), doc.metadata)
    }

    @Test fun encodesByteIdenticallyToIndependentEncoder() {
        assertArrayEquals(vector, VaultCodec.encode(VaultCodec.decode(vector)))
    }

    @Test fun roundTripsThroughAnEncryptedPhvFile() {
        val doc = VaultCodec.decode(vector)
        val pw = "TEST-ONLY".toCharArray()
        val sealed = PhvWriter.create(pw, Argon2Params(19_456, 2, 1), PhvFormat.CONTENT_TYPE_PHSPM, ByteArray(16) { 1 }, VaultCodec.encode(doc))
        assertEquals(doc, VaultCodec.decode(PhvReader.open(sealed.bytes, pw).payload))
        assertFalse(String(sealed.bytes, Charsets.ISO_8859_1).contains("TEST-ONLY-password-1"))
    }

    private fun mutate(change: (MutableList<Pair<Cbor, Cbor>>) -> Unit): ByteArray {
        val root = (CborDecoder.decode(vector) as Cbor.Map).entries.toMutableList()
        change(root)
        return CborEncoder.encode(Cbor.Map(root))
    }
    private fun MutableList<Pair<Cbor, Cbor>>.set(key: Long, value: Cbor) {
        removeAll { (it.first as? Cbor.Int)?.value == key }; add(Cbor.Int(key) to value)
    }

    @Test fun malformedPayloadsAreRejected() {
        val bad = listOf(
            ByteArray(0), hex("00"), hex("a0"), vector + byteArrayOf(0), vector.copyOf(vector.size - 1),
            mutate { it.set(0, Cbor.Int(2)) },                       // newer schema
            mutate { it.set(0, Cbor.Int(0)) },
            mutate { it.set(0, Cbor.Text("1")) },
            mutate { it.set(9, Cbor.Null) },                         // unknown field
            mutate { it.removeAll { p -> (p.first as Cbor.Int).value == 8L } },   // missing field
            mutate { it.set(1, Cbor.Bytes(ByteArray(15))) },         // bad UUID
            mutate { it.set(2, Cbor.Int(5)) },                       // wrong type
            mutate { it.set(7, Cbor.Arr(listOf(Cbor.Map(emptyList())))) },
            mutate { it.set(6, Cbor.Arr(emptyList())) },             // entry now refers to a missing group
        )
        for (b in bad) assertThrows<VaultSchemaException> { VaultCodec.decode(b) }
    }

    @Test fun referenceIntegrityIsValidated() {
        val v = vault()
        val g1 = Group(id(1), "a", id(2), 0, 0); val g2 = Group(id(2), "b", id(1), 0, 0)
        assertThrows<VaultSchemaException> { VaultCodec.decode(VaultCodec.encode(v.copy(groups = listOf(g1, g2)))) }          // cycle
        assertThrows<VaultSchemaException> { VaultCodec.decode(VaultCodec.encode(v.copy(groups = listOf(g1.copy(parentId = null), g1.copy(parentId = null))))) }
        assertThrows<VaultSchemaException> { VaultCodec.decode(VaultCodec.encode(v.copy(entries = listOf(entry(1, "a"), entry(1, "b"))))) }
        assertThrows<VaultSchemaException> { VaultCodec.decode(VaultCodec.encode(v.copy(entries = listOf(entry(1, "a", group = id(7)))))) }
    }

    @Test fun schemaMigrationPipelineRunsRegisteredStepsInOrder() {
        // TEST-ONLY migration to a hypothetical schema 2; exercises the mechanism, since schema 1 is the first schema.
        val step = SchemaMigration(1) { root ->
            Cbor.Map(root.entries.map { (k, v) ->
                when ((k as Cbor.Int).value) {
                    0L -> k to Cbor.Int(2)
                    2L -> k to Cbor.Text((v as Cbor.Text).value + " (migrated)")
                    else -> k to v
                }
            })
        }
        val doc = VaultCodec.decode(vector, listOf(step), targetVersion = 2)
        assertEquals(2, doc.schemaVersion); assertEquals("Test vault \u00e9 (migrated)", doc.name)
        assertThrows<VaultSchemaException> { VaultCodec.decode(vector, emptyList(), targetVersion = 2) }                  // no path
        assertThrows<VaultSchemaException> { VaultCodec.decode(vector, listOf(SchemaMigration(1) { it }), targetVersion = 2) } // did not advance
        assertThrows<VaultSchemaException> { VaultCodec.encode(doc) }                                                     // never writes foreign schema
    }
}

class VaultOpsTest {
    @Test fun createReadUpdateDelete() {
        var v = VaultOps.upsertEntry(vault(), entry(1, "Mail", password = "first"), T0 + 1)
        assertEquals("first", v.entries.single().password); assertEquals(T0 + 1, v.entries.single().createdAt)
        v = VaultOps.upsertEntry(v, v.entries.single().copy(password = "second"), T0 + 2)
        val e = v.entries.single()
        assertEquals("second", e.password); assertEquals(T0 + 1, e.createdAt); assertEquals(T0 + 2, e.modifiedAt); assertEquals(T0 + 2, v.modifiedAt)
        v = VaultOps.deleteEntry(v, id(1), T0 + 3)
        assertTrue(v.entries.isEmpty())
        assertFalse(String(VaultCodec.encode(v), Charsets.ISO_8859_1).contains("second"))   // gone from the logical vault
    }

    @Test fun historyRecordsPreviousContentOnlyWhenContentChanges() {
        var v = VaultOps.upsertEntry(vault(), entry(1, "Mail", password = "p1"), T0)
        v = VaultOps.upsertEntry(v, v.entries[0].copy(password = "p2"), T0 + 1)
        v = VaultOps.upsertEntry(v, v.entries[0].copy(favorite = true), T0 + 2)        // not a content change
        v = VaultOps.upsertEntry(v, v.entries[0].copy(title = "Mail 2"), T0 + 3)
        assertEquals(listOf("p1", "p2"), v.entries[0].history.map { it.password })
        assertEquals(listOf("Mail", "Mail"), v.entries[0].history.map { it.title })
        v = VaultOps.restoreFromHistory(v, id(1), 0, T0 + 4)
        assertEquals("p1", v.entries[0].password); assertEquals("Mail", v.entries[0].title); assertEquals(3, v.entries[0].history.size)
        assertTrue(v.entries[0].favorite)
    }

    @Test fun historyIsCapped() {
        var v = VaultOps.upsertEntry(vault(), entry(1, "x"), T0)
        repeat(30) { i -> v = VaultOps.upsertEntry(v, v.entries[0].copy(password = "n$i"), T0 + i) }
        assertEquals(VaultCodec.MAX_HISTORY, v.entries[0].history.size)
        assertEquals("n28", v.entries[0].history.last().password)
        VaultCodec.decode(VaultCodec.encode(v))
    }

    @Test fun groupsNestAndDeleteReparents() {
        var v = VaultOps.addGroup(vault(), "Work", null, T0, id(10))
        v = VaultOps.addGroup(v, "Servers", id(10), T0, id(11))
        v = VaultOps.addGroup(v, "Prod", id(11), T0, id(12))
        v = VaultOps.upsertEntry(v, entry(1, "db", group = id(11)), T0)
        assertEquals("Work / Servers / Prod", VaultOps.groupPath(v, id(12)))
        assertEquals(setOf(id(11), id(12)), VaultOps.descendants(v, id(10)))
        assertThrows<IllegalArgumentException> { VaultOps.moveGroup(v, id(10), id(12), T0) }
        assertThrows<IllegalArgumentException> { VaultOps.moveGroup(v, id(10), id(10), T0) }
        assertThrows<IllegalArgumentException> { VaultOps.addGroup(v, " ", null, T0) }
        assertThrows<IllegalArgumentException> { VaultOps.upsertEntry(v, entry(2, "x", group = id(77)), T0) }
        v = VaultOps.deleteGroup(v, id(11), T0)
        assertEquals(id(10), v.groups.first { it.id == id(12) }.parentId)
        assertEquals(id(10), v.entries.single().groupId)
        v = VaultOps.renameGroup(v, id(10), "Office", T0)
        assertEquals("Office / Prod", VaultOps.groupPath(v, id(12)))
        VaultCodec.validateReferences(v)
    }

    @Test fun searchFiltersAndNeverMatchesSecrets() {
        var v = VaultOps.addGroup(vault(), "Work", null, T0, id(10))
        v = VaultOps.addGroup(v, "Sub", id(10), T0, id(11))
        v = VaultOps.upsertEntry(v, entry(1, "GitHub", user = "octo", password = "hunter2secret", url = "https://github.com", group = id(11)).copy(tags = listOf("Dev"), favorite = true), T0)
        v = VaultOps.upsertEntry(v, entry(2, "Bank", user = "me", password = "zzz").copy(expiresAt = T0 - 1, customFields = listOf(CustomField("pin", "4321", true), CustomField("branch", "Makati", false))), T0)
        v = VaultOps.upsertEntry(v, entry(3, "amazon", user = "me"), T0)
        fun titles(f: SearchFilter) = VaultOps.search(v, f, T0).map { it.title }
        assertEquals(listOf("amazon", "Bank", "GitHub"), titles(SearchFilter()))
        assertEquals(listOf("GitHub"), titles(SearchFilter("git OCTO")))
        assertEquals(listOf("GitHub"), titles(SearchFilter(favoritesOnly = true)))
        assertEquals(listOf("GitHub"), titles(SearchFilter(groupId = id(10))))
        assertEquals(listOf("GitHub"), titles(SearchFilter(tag = "dev")))
        assertEquals(listOf("Bank"), titles(SearchFilter(expiredOnly = true)))
        assertEquals(listOf("Bank"), titles(SearchFilter("makati")))
        assertEquals(emptyList<String>(), titles(SearchFilter("hunter2")))   // password
        assertEquals(emptyList<String>(), titles(SearchFilter("4321")))      // protected field
        assertEquals(listOf("Dev"), VaultOps.allTags(v))
    }

    @Test fun duplicateDetection() {
        var v = vault()
        v = VaultOps.upsertEntry(v, entry(1, "A", user = "Me", password = "same", url = "https://Example.com/a"), T0)
        v = VaultOps.upsertEntry(v, entry(2, "B", user = "me", password = "other", url = "example.com/login"), T0)
        v = VaultOps.upsertEntry(v, entry(3, "C", user = "x", password = "same", url = "https://c.test"), T0)
        v = VaultOps.upsertEntry(v, entry(4, "D", user = "y", password = "", url = ""), T0)
        val report = VaultOps.findDuplicates(v)
        assertEquals(listOf(setOf("A", "B")), report.sameAccount.map { g -> g.map { it.title }.toSet() })
        assertEquals(listOf(setOf("A", "C")), report.reusedPassword.map { g -> g.map { it.title }.toSet() })
    }

    @Test fun multipleVaultsAreIndependent() {
        val a = VaultOps.upsertEntry(VaultOps.newVault("A", 1, T0), entry(1, "in A"), T0)
        val b = VaultOps.upsertEntry(VaultOps.newVault("B", 1, T0), entry(1, "in B"), T0)
        assertFalse(a.id == b.id)
        assertEquals("in A", VaultCodec.decode(VaultCodec.encode(a)).entries.single().title)
        assertEquals("in B", VaultCodec.decode(VaultCodec.encode(b)).entries.single().title)
    }
}

class AutofillMatcherTest {
    private val v = listOf(
        entry(1, "Example", url = "https://example.com/login"),
        entry(2, "Sub", url = "accounts.example.com"),
        entry(3, "Tld", url = "https://com"),
        entry(4, "App").copy(androidPackages = listOf("com.example.app")),
        entry(5, "NoUrl"),
    ).fold(vault()) { acc, e -> VaultOps.upsertEntry(acc, e, T0) }
    private fun titles(domain: String?, pkg: String) = AutofillMatcher.match(v, domain, pkg).map { it.title }

    @Test fun webDomainMatching() {
        assertEquals(listOf("Example"), titles("example.com", "com.browser"))
        assertEquals(listOf("Example"), titles("WWW.Example.com.", "com.browser"))
        assertEquals(listOf("Example"), titles("login.example.com", "com.browser"))
        assertEquals(listOf("Example", "Sub"), titles("accounts.example.com", "com.browser"))
        assertEquals(emptyList<String>(), titles("evilexample.com", "com.browser"))
        assertEquals(emptyList<String>(), titles("example.com.evil.test", "com.browser"))
        assertEquals(emptyList<String>(), titles("other.com", "com.browser"))      // bare TLD entry never matches subdomains
        assertEquals(emptyList<String>(), titles("example.com", "com.example.app").filter { it == "App" })
    }

    @Test fun packageMatchingOnlyWithoutWebDomain() {
        assertEquals(listOf("App"), titles(null, "com.example.app"))
        assertEquals(emptyList<String>(), titles(null, "com.example.app2"))
        assertEquals(emptyList<String>(), titles("", "com.unknown"))
    }

    @Test fun urlHelpers() {
        assertEquals("example.com", UrlUtil.host("HTTPS://Example.COM:8443/path?q=1"))
        assertEquals("example.com", UrlUtil.host("example.com/x"))
        assertNull(UrlUtil.host("")); assertNull(UrlUtil.host("not a url"))
        assertEquals("https://example.com", UrlUtil.openableUrl("example.com"))
        assertEquals("http://example.com/a", UrlUtil.openableUrl("http://example.com/a"))
        assertNull(UrlUtil.openableUrl("javascript:alert(1)")); assertNull(UrlUtil.openableUrl("file:///etc/passwd"))
        assertNull(UrlUtil.openableUrl("intent://x#Intent;end"))
    }
}

class ExportImportRoundTripTest {
    /** Export to a file, read that file as an import would, decrypt with the password, compare the whole vault. */
    @Test fun exportThenImportRestoresEveryCredential() {
        var doc = VaultOps.addGroup(vault(), "Work", null, T0, id(10))
        doc = VaultOps.upsertEntry(doc, entry(1, "Mail", password = "TEST-ONLY-s3cret", url = "https://mail.example", group = id(10)), T0)
        doc = VaultOps.upsertEntry(doc, doc.entries[0].copy(password = "TEST-ONLY-newer"), T0 + 1)
        val pw = "TEST-ONLY export password".toCharArray()
        val sealed = PhvWriter.create(pw, Argon2Params(19_456, 2, 1), PhvFormat.CONTENT_TYPE_PHSPM, ByteArray(16) { 9 }, VaultCodec.encode(doc))
        val dir = java.nio.file.Files.createTempDirectory("phspm-export").toFile()
        try {
            val out = java.io.File(dir, "Test.phvault")
            com.patronhubdevs.phv.format.VerifiedExport.write(
                sealed.bytes,
                com.patronhubdevs.phv.format.ExportTarget({ java.io.FileOutputStream(out) }, { java.io.FileInputStream(out) }, { out.delete() }),
            )
            val imported = VaultCodec.decode(PhvReader.open(out.readBytes(), pw).payload)
            assertEquals(doc, imported)
            assertEquals("TEST-ONLY-newer", imported.entries.single().password)
            assertEquals("TEST-ONLY-s3cret", imported.entries.single().history.single().password)
            assertFalse(String(out.readBytes(), Charsets.ISO_8859_1).contains("TEST-ONLY-newer"))
        } finally { dir.deleteRecursively() }
    }
}

class AutofillRulesTest {
    @Test fun nonWebFormsAreMatchedByAppId() {
        assertEquals(AutofillRules.WebTrust.NOT_WEB, AutofillRules.classify("com.example.app", null, null))
        assertEquals(AutofillRules.WebTrust.NOT_WEB, AutofillRules.classify("com.android.chrome", "  ", "https"))
    }

    @Test fun trustedBrowserOverHttpsIsTrusted() {
        assertEquals(AutofillRules.WebTrust.TRUSTED_SECURE, AutofillRules.classify("com.android.chrome", "bank.com", "https"))
        assertEquals(AutofillRules.WebTrust.TRUSTED_SECURE, AutofillRules.classify("org.mozilla.firefox", "bank.com", null)) // scheme unknown
    }

    @Test fun plainHttpPagesAreNeverTrustedForAutomaticSuggestions() {
        assertEquals(AutofillRules.WebTrust.TRUSTED_INSECURE, AutofillRules.classify("com.android.chrome", "bank.com", "http"))
        assertEquals(AutofillRules.WebTrust.TRUSTED_INSECURE, AutofillRules.classify("com.android.chrome", "bank.com", " HTTP "))
    }

    @Test fun otherAppsCannotVouchForADomain() {
        assertEquals(AutofillRules.WebTrust.UNVERIFIED, AutofillRules.classify("com.evil.app", "bank.com", "https"))
        assertEquals(AutofillRules.WebTrust.UNVERIFIED, AutofillRules.classify("com.evil.app", "bank.com", "http"))
    }

    @Test fun trustedListHasNoLookAlikes() {
        assertTrue("com.android.chrome" in AutofillRules.TRUSTED_BROWSERS)
        assertTrue("com.android.chrome.evil" !in AutofillRules.TRUSTED_BROWSERS)
        assertTrue(AutofillRules.TRUSTED_BROWSERS.all { it == it.lowercase() && !it.contains(' ') })
    }
}
