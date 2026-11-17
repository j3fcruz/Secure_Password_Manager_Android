package com.patronhubdevs.phspm.data

import com.patronhubdevs.phv.cbor.Cbor
import com.patronhubdevs.phv.cbor.CborDecoder
import com.patronhubdevs.phv.cbor.CborEncoder
import com.patronhubdevs.phv.cbor.CborException
import java.nio.ByteBuffer
import java.util.UUID

class VaultSchemaException(message: String) : Exception(message)

/** A schema migration step: transforms a decoded CBOR tree from [fromVersion] to [fromVersion] + 1. */
class SchemaMigration(val fromVersion: Int, val migrate: (Cbor.Map) -> Cbor.Map)

/** Serialises a [VaultDocument] to the deterministic CBOR payload that PHV encrypts, and back, strictly. */
object VaultCodec {
    const val SCHEMA_VERSION = 1
    const val MAX_ENTRIES = 100_000
    const val MAX_GROUPS = 10_000
    const val MAX_HISTORY = 20
    const val MAX_TEXT_CHARS = 1_000_000
    const val MAX_ATTACHMENT_BYTES = 8 * 1024 * 1024

    /** Registered migrations for older schema versions. Version 1 is the first schema, so this is empty. */
    val MIGRATIONS: List<SchemaMigration> = emptyList()

    fun encode(doc: VaultDocument): ByteArray {
        if (doc.schemaVersion != SCHEMA_VERSION) throw VaultSchemaException("can only write schema $SCHEMA_VERSION")
        return CborEncoder.encode(
            map(
                0 to int(doc.schemaVersion), 1 to uuid(doc.id), 2 to Cbor.Text(doc.name),
                3 to Cbor.Int(doc.createdAt), 4 to Cbor.Int(doc.modifiedAt), 5 to int(doc.formatVersion),
                6 to Cbor.Arr(doc.groups.map(::group)), 7 to Cbor.Arr(doc.entries.map(::entry)),
                8 to Cbor.Map(doc.metadata.map { (k, v) -> Cbor.Text(k) to Cbor.Text(v) }),
            ),
        )
    }

    /**
     * @throws VaultSchemaException for anything that is not a valid schema-1 document after migration,
     * including documents written by a newer schema.
     */
    fun decode(
        bytes: ByteArray,
        migrations: List<SchemaMigration> = MIGRATIONS,
        targetVersion: Int = SCHEMA_VERSION,
    ): VaultDocument {
        try {
            var root = CborDecoder.decode(bytes) as? Cbor.Map ?: throw VaultSchemaException("payload is not a map")
            var version = (root[0] as? Cbor.Int)?.value ?: throw VaultSchemaException("missing schema version")
            if (version < 1) throw VaultSchemaException("invalid schema version")
            if (version > targetVersion) throw VaultSchemaException("vault uses newer schema $version")
            while (version < targetVersion) {
                val step = migrations.firstOrNull { it.fromVersion.toLong() == version }
                    ?: throw VaultSchemaException("no migration from schema $version")
                root = step.migrate(root)
                val next = (root[0] as? Cbor.Int)?.value
                if (next != version + 1) throw VaultSchemaException("migration did not advance schema version")
                version = next
            }
            return document(root)
        } catch (e: CborException) {
            throw VaultSchemaException("malformed payload: ${e.message}")
        }
    }

    // ---- encoding ----

    private fun map(vararg pairs: Pair<Int, Cbor>) = Cbor.Map(pairs.map { (k, v) -> Cbor.Int(k.toLong()) to v })
    private fun int(v: Int) = Cbor.Int(v.toLong())
    private fun uuid(u: UUID) = Cbor.Bytes(
        ByteBuffer.allocate(16).putLong(u.mostSignificantBits).putLong(u.leastSignificantBits).array(),
    )
    private fun uuidOrNull(u: UUID?) = if (u == null) Cbor.Null else uuid(u)
    private fun longOrNull(v: Long?) = if (v == null) Cbor.Null else Cbor.Int(v)
    private fun texts(list: List<String>) = Cbor.Arr(list.map { Cbor.Text(it) })
    private fun fields(list: List<CustomField>) = Cbor.Arr(
        list.map { map(0 to Cbor.Text(it.name), 1 to Cbor.Text(it.value), 2 to Cbor.Bool(it.protected)) },
    )

    private fun group(g: Group) = map(
        0 to uuid(g.id), 1 to Cbor.Text(g.name), 2 to uuidOrNull(g.parentId),
        3 to Cbor.Int(g.createdAt), 4 to Cbor.Int(g.modifiedAt),
    )

    private fun snapshot(s: EntrySnapshot) = map(
        0 to Cbor.Text(s.title), 1 to Cbor.Text(s.username), 2 to Cbor.Text(s.password), 3 to Cbor.Text(s.url),
        4 to Cbor.Text(s.email), 5 to Cbor.Text(s.notes), 6 to Cbor.Text(s.category), 7 to texts(s.tags),
        8 to fields(s.customFields), 9 to longOrNull(s.expiresAt), 10 to Cbor.Int(s.modifiedAt),
    )

    private fun entry(e: Entry) = map(
        0 to uuid(e.id), 1 to Cbor.Text(e.title), 2 to Cbor.Text(e.username), 3 to Cbor.Text(e.password),
        4 to Cbor.Text(e.url), 5 to Cbor.Text(e.email), 6 to Cbor.Text(e.notes), 7 to Cbor.Text(e.category),
        8 to uuidOrNull(e.groupId), 9 to texts(e.tags), 10 to fields(e.customFields),
        11 to Cbor.Int(e.createdAt), 12 to Cbor.Int(e.modifiedAt), 13 to longOrNull(e.expiresAt),
        14 to Cbor.Bool(e.favorite), 15 to Cbor.Arr(e.history.map(::snapshot)),
        16 to Cbor.Arr(e.attachments.map { map(0 to Cbor.Text(it.name), 1 to Cbor.Text(it.mimeType), 2 to Cbor.Bytes(it.data)) }),
        17 to texts(e.androidPackages),
    )

    // ---- strict decoding ----

    /** Wraps a map and insists on exactly the keys 0..[keyCount]-1: unknown or missing keys are errors. */
    private class Fields(value: Cbor, keyCount: Int, private val what: String) {
        private val map = value as? Cbor.Map ?: throw VaultSchemaException("$what is not a map")
        init {
            if (map.entries.size != keyCount) throw VaultSchemaException("$what has unexpected field count")
            for ((k, _) in map.entries) {
                if (k !is Cbor.Int || k.value !in 0 until keyCount) throw VaultSchemaException("$what has unknown field")
            }
        }
        private fun raw(key: Int): Cbor = map[key.toLong()] ?: throw VaultSchemaException("$what missing field $key")
        fun text(key: Int): String {
            val t = (raw(key) as? Cbor.Text)?.value ?: throw VaultSchemaException("$what field $key is not text")
            if (t.length > MAX_TEXT_CHARS) throw VaultSchemaException("$what field $key too long")
            return t
        }
        fun long(key: Int): Long = (raw(key) as? Cbor.Int)?.value ?: throw VaultSchemaException("$what field $key is not an integer")
        fun longOrNull(key: Int): Long? = if (raw(key) is Cbor.Null) null else long(key)
        fun int(key: Int): Int {
            val v = long(key)
            if (v < 0 || v > Int.MAX_VALUE) throw VaultSchemaException("$what field $key out of range")
            return v.toInt()
        }
        fun bool(key: Int): Boolean = (raw(key) as? Cbor.Bool)?.value ?: throw VaultSchemaException("$what field $key is not a boolean")
        fun bytes(key: Int): ByteArray = (raw(key) as? Cbor.Bytes)?.value ?: throw VaultSchemaException("$what field $key is not bytes")
        fun uuid(key: Int): UUID {
            val b = bytes(key)
            if (b.size != 16) throw VaultSchemaException("$what field $key is not a UUID")
            val buffer = ByteBuffer.wrap(b)
            return UUID(buffer.getLong(), buffer.getLong())
        }
        fun uuidOrNull(key: Int): UUID? = if (raw(key) is Cbor.Null) null else uuid(key)
        fun array(key: Int, max: Int): List<Cbor> {
            val items = (raw(key) as? Cbor.Arr)?.items ?: throw VaultSchemaException("$what field $key is not an array")
            if (items.size > max) throw VaultSchemaException("$what field $key has too many items")
            return items
        }
        fun texts(key: Int, max: Int): List<String> = array(key, max).map {
            (it as? Cbor.Text)?.value?.takeIf { s -> s.length <= MAX_TEXT_CHARS }
                ?: throw VaultSchemaException("$what field $key contains invalid text")
        }
        fun textMap(key: Int): Map<String, String> {
            val m = raw(key) as? Cbor.Map ?: throw VaultSchemaException("$what field $key is not a map")
            return m.entries.associate { (k, v) ->
                val name = (k as? Cbor.Text)?.value ?: throw VaultSchemaException("$what field $key has a non-text key")
                val value = (v as? Cbor.Text)?.value ?: throw VaultSchemaException("$what field $key has a non-text value")
                name to value
            }
        }
    }

    private fun customFields(items: List<Cbor>): List<CustomField> = items.map {
        val f = Fields(it, 3, "custom field")
        CustomField(f.text(0), f.text(1), f.bool(2))
    }

    private fun document(root: Cbor.Map): VaultDocument {
        val f = Fields(root, 9, "vault")
        val groups = f.array(6, MAX_GROUPS).map {
            val g = Fields(it, 5, "group")
            Group(g.uuid(0), g.text(1), g.uuidOrNull(2), g.long(3), g.long(4))
        }
        val entries = f.array(7, MAX_ENTRIES).map(::decodeEntry)
        val doc = VaultDocument(
            f.int(0), f.uuid(1), f.text(2), f.long(3), f.long(4), f.int(5), groups, entries, f.textMap(8),
        )
        validateReferences(doc)
        return doc
    }

    private fun decodeEntry(value: Cbor): Entry {
        val e = Fields(value, 18, "entry")
        val history = e.array(15, MAX_HISTORY).map {
            val s = Fields(it, 11, "history item")
            EntrySnapshot(
                s.text(0), s.text(1), s.text(2), s.text(3), s.text(4), s.text(5), s.text(6), s.texts(7, 1000),
                customFields(s.array(8, 1000)), s.longOrNull(9), s.long(10),
            )
        }
        val attachments = e.array(16, 100).map {
            val a = Fields(it, 3, "attachment")
            val data = a.bytes(2)
            if (data.size > MAX_ATTACHMENT_BYTES) throw VaultSchemaException("attachment too large")
            Attachment(a.text(0), a.text(1), data)
        }
        return Entry(
            id = e.uuid(0), title = e.text(1), username = e.text(2), password = e.text(3), url = e.text(4),
            email = e.text(5), notes = e.text(6), category = e.text(7), groupId = e.uuidOrNull(8),
            tags = e.texts(9, 1000), customFields = customFields(e.array(10, 1000)), createdAt = e.long(11),
            modifiedAt = e.long(12), expiresAt = e.longOrNull(13), favorite = e.bool(14), history = history,
            attachments = attachments, androidPackages = e.texts(17, 1000),
        )
    }

    /** Unique ids, existing parents, no group cycles, entries only in existing groups. */
    fun validateReferences(doc: VaultDocument) {
        val groupIds = HashSet<UUID>()
        for (g in doc.groups) if (!groupIds.add(g.id)) throw VaultSchemaException("duplicate group id")
        val parents = doc.groups.associate { it.id to it.parentId }
        for (g in doc.groups) {
            var cursor = g.parentId
            var steps = 0
            while (cursor != null) {
                if (cursor !in groupIds) throw VaultSchemaException("group refers to a missing parent")
                if (++steps > doc.groups.size) throw VaultSchemaException("group hierarchy contains a cycle")
                cursor = parents[cursor]
            }
        }
        val entryIds = HashSet<UUID>()
        for (e in doc.entries) {
            if (!entryIds.add(e.id)) throw VaultSchemaException("duplicate entry id")
            if (e.groupId != null && e.groupId !in groupIds) throw VaultSchemaException("entry refers to a missing group")
        }
    }
}
