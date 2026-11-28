package com.patronhubdevs.phspm.data

import com.patronhubdevs.phv.crypto.KdbxCrypto
import com.patronhubdevs.phv.crypto.RandomSource
import com.patronhubdevs.phv.crypto.SystemRandom
import com.patronhubdevs.phv.crypto.wipe
import com.patronhubdevs.phv.kdbx.KdbxArgon2
import com.patronhubdevs.phv.kdbx.KdbxException
import com.patronhubdevs.phv.kdbx.KdbxLimits
import com.patronhubdevs.phv.kdbx.KdbxReader
import com.patronhubdevs.phv.kdbx.KdbxWriter
import org.w3c.dom.Element
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.time.Instant
import java.util.Base64
import java.util.UUID
import java.util.zip.GZIPInputStream
import javax.xml.parsers.DocumentBuilderFactory

/** What a KeePass import produced, for the result dialog. */
class KdbxImport(
    val document: VaultDocument,
    val sourceFormat: String,
    /** Entries in KeePass's recycle bin, which are not imported. */
    val skippedRecycleBinEntries: Int,
    val historyTrimmed: Int,
)

/**
 * Converts between a PHSPM vault and a KeePass KDBX database.
 *
 * Mapping (both directions):
 *  - KeePass root group  ⇄ the vault's top level; subgroups ⇄ groups;
 *  - Title, UserName, Password, URL, Notes ⇄ the standard fields;
 *  - string "Email" ⇄ email; strings "AndroidApp", "AndroidApp_2"… (KeePassDX convention) ⇄ Android app ids;
 *  - entry custom data "PHSPM.Category" / "PHSPM.Favorite" ⇄ category / favorite (KeePass keeps unknown custom data);
 *  - other strings ⇄ custom fields (Protected ⇄ protected); tags, expiry, times, history, attachments as KeePass.
 * The recycle bin and its contents are not imported. Nothing in this class writes plaintext anywhere.
 */
object KdbxConverter {
    private const val EMAIL = "Email"
    private const val CATEGORY = "PHSPM.Category"
    private const val FAVORITE = "PHSPM.Favorite"
    private val ANDROID_APP = Regex("^AndroidApp(_\\d+)?$")
    private val STANDARD = setOf("Title", "UserName", "Password", "URL", "Notes")
    /** Seconds from 0001-01-01T00:00:00Z (KDBX 4 time origin) to the Unix epoch. */
    private const val EPOCH_OFFSET = 62_135_596_800L

    // ================================================================= import

    fun read(file: ByteArray, compositeKey: ByteArray, limits: KdbxLimits = KdbxLimits(), now: Long = System.currentTimeMillis()): KdbxImport {
        val payload = KdbxReader.read(file, compositeKey, limits)
        val xmlText = String(payload.xml, Charsets.ISO_8859_1)
        if (xmlText.contains("<!DOCTYPE", ignoreCase = true) || xmlText.contains("<!ENTITY", ignoreCase = true)) {
            throw KdbxException.Malformed("document type declarations are not accepted")
        }
        val root = try {
            parse(payload.xml)
        } catch (e: KdbxException) {
            throw e
        } catch (e: Exception) {
            throw KdbxException.Malformed("XML could not be parsed")
        }
        if (root.tagName != "KeePassFile") throw KdbxException.Malformed("not a KeePass document")

        // Protected values are decrypted strictly in document order with one running keystream.
        val stream = payload.newProtectedValueStream()
        val all = root.getElementsByTagName("*")
        for (i in 0 until all.length) {
            val el = all.item(i) as Element
            if (el.getAttribute("Protected").equals("True", ignoreCase = true)) {
                val cipher = try {
                    Base64.getDecoder().decode(el.textContent.trim())
                } catch (e: IllegalArgumentException) {
                    throw KdbxException.Malformed("protected value is not base64")
                }
                val plain = stream.xor(cipher)
                el.textContent = String(plain, Charsets.UTF_8)
                plain.wipe()
                el.removeAttribute("Protected")
                el.setAttribute("WasProtected", "True")
            }
        }

        val meta = child(root, "Meta")
        val binaries: List<ByteArray> = if (payload.majorVersion >= 4) payload.binaries else metaBinaries(meta, payload.majorVersion)
        val recycleBinEnabled = text(meta, "RecycleBinEnabled")?.equals("True", ignoreCase = true) ?: false
        val recycleBin = if (recycleBinEnabled) text(meta, "RecycleBinUUID")?.let { uuidOrNull(it) } else null
        val dbName = text(meta, "DatabaseName")?.trim().orEmpty()

        val rootGroup = child(child(root, "Root"), "Group") ?: throw KdbxException.Malformed("no root group")
        val groups = ArrayList<Group>()
        val entries = ArrayList<Entry>()
        val usedGroupIds = HashSet<UUID>()
        val usedEntryIds = HashSet<UUID>()
        var skipped = 0
        var trimmed = 0

        fun uniqueId(raw: UUID?, used: MutableSet<UUID>): UUID {
            var id = raw ?: UUID.randomUUID()
            while (!used.add(id)) id = UUID.randomUUID()
            return id
        }

        fun countEntries(group: Element): Int =
            children(group, "Entry").size + children(group, "Group").sumOf { countEntries(it) }

        fun walk(group: Element, parent: UUID?, depth: Int) {
            if (depth > 64) throw KdbxException.Malformed("groups nested too deeply")
            for (e in children(group, "Entry")) {
                val (entry, cut) = entry(e, parent, binaries, usedEntryIds, now)
                entries.add(entry); trimmed += cut
                if (entries.size > VaultCodec.MAX_ENTRIES) throw KdbxException.ResourceLimit("number of entries")
            }
            for (g in children(group, "Group")) {
                val raw = text(g, "UUID")?.let { uuidOrNull(it) }
                if (raw != null && raw == recycleBin) { skipped += countEntries(g); continue }
                val id = uniqueId(raw, usedGroupIds)
                val times = child(g, "Times")
                groups.add(Group(id, text(g, "Name")?.ifBlank { null } ?: "Group", parent,
                    time(text(times, "CreationTime")) ?: now, time(text(times, "LastModificationTime")) ?: now))
                if (groups.size > VaultCodec.MAX_GROUPS) throw KdbxException.ResourceLimit("number of groups")
                walk(g, id, depth + 1)
            }
        }
        walk(rootGroup, null, 0)

        val doc = VaultDocument(
            id = UUID.randomUUID(),
            name = dbName.ifEmpty { text(rootGroup, "Name")?.trim()?.ifEmpty { null } ?: "Imported KeePass database" },
            createdAt = now, modifiedAt = now, formatVersion = 1, groups = groups, entries = entries,
        )
        try {
            VaultCodec.validateReferences(doc)
        } catch (e: VaultSchemaException) {
            throw KdbxException.Malformed(e.message ?: "invalid structure")
        }
        return KdbxImport(doc, payload.versionLabel, skipped, trimmed)
    }

    private fun entry(e: Element, groupId: UUID?, binaries: List<ByteArray>, used: MutableSet<UUID>, now: Long): Pair<Entry, Int> {
        var id = text(e, "UUID")?.let { uuidOrNull(it) } ?: UUID.randomUUID()
        while (!used.add(id)) id = UUID.randomUUID()
        val current = content(e, binaries, now)
        val historyEls = child(e, "History")?.let { children(it, "Entry") } ?: emptyList()
        val history = historyEls.map { content(it, binaries, now).snapshot }
        val kept = history.takeLast(VaultCodec.MAX_HISTORY)
        val times = child(e, "Times")
        val entry = Entry(
            id = id, title = current.snapshot.title, username = current.snapshot.username, password = current.snapshot.password,
            url = current.snapshot.url, email = current.snapshot.email, notes = current.snapshot.notes,
            category = current.snapshot.category, groupId = groupId, tags = current.snapshot.tags,
            customFields = current.snapshot.customFields,
            createdAt = time(text(times, "CreationTime")) ?: now, modifiedAt = current.snapshot.modifiedAt,
            expiresAt = current.snapshot.expiresAt, favorite = current.favorite, history = kept,
            attachments = current.attachments, androidPackages = current.androidPackages,
        )
        return entry to (history.size - kept.size)
    }

    private class Content(val snapshot: EntrySnapshot, val favorite: Boolean, val attachments: List<Attachment>, val androidPackages: List<String>)

    private fun content(e: Element, binaries: List<ByteArray>, now: Long): Content {
        val strings = LinkedHashMap<String, Pair<String, Boolean>>()
        for (s in children(e, "String")) {
            val key = text(s, "Key") ?: continue
            val valueEl = child(s, "Value")
            strings[key] = (valueEl?.textContent ?: "") to (valueEl?.getAttribute("WasProtected") == "True")
        }
        val custom = HashMap<String, String>()
        child(e, "CustomData")?.let { cd -> for (item in children(cd, "Item")) custom[text(item, "Key") ?: continue] = text(item, "Value") ?: "" }
        fun std(k: String) = strings[k]?.first ?: ""
        val email = strings.entries.firstOrNull { it.key.equals(EMAIL, ignoreCase = true) }
        val apps = strings.filterKeys { ANDROID_APP.matches(it) }.toSortedMap(compareBy({ it.length }, { it })).values.map { it.first.trim() }.filter { it.isNotEmpty() }
        val fields = strings.filter { (k, _) -> k !in STANDARD && k != email?.key && !ANDROID_APP.matches(k) }
            .map { (k, v) -> CustomField(k, v.first, v.second) }
        val tags = (text(e, "Tags") ?: "").split(';', ',').map { it.trim() }.filter { it.isNotEmpty() }.distinct()
        val times = child(e, "Times")
        val expires = text(times, "Expires")?.equals("True", ignoreCase = true) == true
        val attachments = children(e, "Binary").mapNotNull { b ->
            val name = text(b, "Key") ?: return@mapNotNull null
            val valueEl = child(b, "Value") ?: return@mapNotNull null
            val data = valueEl.getAttribute("Ref").takeIf { it.isNotEmpty() }?.toIntOrNull()?.let { binaries.getOrNull(it) }
                ?: return@mapNotNull null
            if (data.size > VaultCodec.MAX_ATTACHMENT_BYTES) throw KdbxException.ResourceLimit("attachment \"$name\" is larger than 8 MiB")
            Attachment(name, "application/octet-stream", data)
        }
        val snapshot = EntrySnapshot(
            title = std("Title"), username = std("UserName"), password = std("Password"), url = std("URL"),
            email = email?.value?.first ?: "", notes = std("Notes"), category = custom[CATEGORY] ?: "", tags = tags,
            customFields = fields, expiresAt = if (expires) time(text(times, "ExpiryTime")) else null,
            modifiedAt = time(text(times, "LastModificationTime")) ?: now,
        )
        return Content(snapshot, custom[FAVORITE].equals("true", ignoreCase = true), attachments, apps)
    }

    private fun metaBinaries(meta: Element?, major: Int): List<ByteArray> {
        val holder = child(meta, "Binaries") ?: return emptyList()
        val byId = HashMap<Int, ByteArray>()
        for (b in children(holder, "Binary")) {
            val id = b.getAttribute("ID").toIntOrNull() ?: continue
            var data = try { Base64.getDecoder().decode(b.textContent.trim()) } catch (e: IllegalArgumentException) { throw KdbxException.Malformed("attachment data") }
            if (data.isNotEmpty() && b.getAttribute("Compressed").equals("True", ignoreCase = true)) {
                data = try {
                    ByteArrayOutputStream().also { out -> GZIPInputStream(ByteArrayInputStream(data)).use { it.copyTo(out) } }.toByteArray()
                } catch (e: java.io.IOException) {
                    throw KdbxException.Malformed("attachment data is not valid compressed data")
                }
            }
            byId[id] = data
        }
        return if (byId.isEmpty()) emptyList() else (0..byId.keys.max()).map { byId[it] ?: ByteArray(0) }
    }

    // ================================================================= export

    /** Builds a KDBX 4.0 database (AES-256, Argon2id) with the same content as [doc]. */
    fun write(doc: VaultDocument, compositeKey: ByteArray, kdf: KdbxArgon2, random: RandomSource = SystemRandom): ByteArray {
        val binaries = ArrayList<ByteArray>()
        val refs = HashMap<Attachment, Int>()
        fun ref(a: Attachment): Int = refs.getOrPut(a) { binaries.add(a.data); binaries.size - 1 }
        doc.entries.forEach { e -> e.attachments.forEach { ref(it) } }
        return KdbxWriter.write(compositeKey, kdf, binaries, random) { stream -> xml(doc, stream, ::ref, random).toByteArray(Charsets.UTF_8) }
    }

    private fun xml(doc: VaultDocument, stream: KdbxCrypto.StreamXor, ref: (Attachment) -> Int, random: RandomSource): String {
        val sb = StringBuilder(64 * 1024)
        fun esc(s: String) = buildString {
            for (c in s) when {
                c == '&' -> append("&amp;"); c == '<' -> append("&lt;"); c == '>' -> append("&gt;"); c == '"' -> append("&quot;")
                c == '\t' || c == '\n' || c == '\r' -> append(c)
                c.code < 0x20 || c == '\uFFFE' || c == '\uFFFF' -> Unit      // not allowed in XML 1.0; KeePass drops them too
                else -> append(c)
            }
        }
        fun el(name: String, value: String) { sb.append('<').append(name).append('>').append(esc(value)).append("</").append(name).append('>') }
        fun uuid(u: UUID) = Base64.getEncoder().encodeToString(ByteBuffer.allocate(16).putLong(u.mostSignificantBits).putLong(u.leastSignificantBits).array())
        fun t(millis: Long): String {
            val seconds = Math.floorDiv(millis, 1000L) + EPOCH_OFFSET
            return Base64.getEncoder().encodeToString(ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN).putLong(seconds).array())
        }
        fun times(created: Long, modified: Long, expires: Long?) {
            sb.append("<Times>")
            el("CreationTime", t(created)); el("LastModificationTime", t(modified)); el("LastAccessTime", t(modified))
            el("ExpiryTime", t(expires ?: modified)); el("Expires", if (expires != null) "True" else "False")
            el("UsageCount", "0"); el("LocationChanged", t(modified))
            sb.append("</Times>")
        }
        fun str(key: String, value: String, protect: Boolean) {
            sb.append("<String>"); el("Key", key)
            if (protect) {
                val plain = value.toByteArray(Charsets.UTF_8)
                val enc = stream.xor(plain); plain.wipe()
                sb.append("<Value Protected=\"True\">").append(Base64.getEncoder().encodeToString(enc)).append("</Value>")
            } else el("Value", value)
            sb.append("</String>")
        }
        fun entryBody(id: UUID, s: EntrySnapshot, created: Long, favorite: Boolean, attachments: List<Attachment>, apps: List<String>) {
            el("UUID", uuid(id))
            el("IconID", "0"); el("ForegroundColor", ""); el("BackgroundColor", ""); el("OverrideURL", "")
            el("Tags", s.tags.joinToString(";"))
            times(created, s.modifiedAt, s.expiresAt)
            str("Notes", s.notes, false); str("Password", s.password, true); str("Title", s.title, false)
            str("URL", s.url, false); str("UserName", s.username, false)
            if (s.email.isNotEmpty()) str(EMAIL, s.email, false)
            apps.forEachIndexed { i, app -> str(if (i == 0) "AndroidApp" else "AndroidApp_${i + 1}", app, false) }
            val usedKeys = HashSet(STANDARD + EMAIL)
            for (f in s.customFields) {
                var key = f.name.ifBlank { "Field" }
                var n = 2
                while (!usedKeys.add(key)) key = "${f.name} ($n)".also { n++ }
                str(key, f.value, f.protected)
            }
            for (a in attachments) { sb.append("<Binary>"); el("Key", a.name); sb.append("<Value Ref=\"").append(ref(a)).append("\"/></Binary>") }
            sb.append("<AutoType><Enabled>True</Enabled><DataTransferObfuscation>0</DataTransferObfuscation></AutoType>")
            if (s.category.isNotEmpty() || favorite) {
                sb.append("<CustomData>")
                if (s.category.isNotEmpty()) { sb.append("<Item>"); el("Key", CATEGORY); el("Value", s.category); sb.append("</Item>") }
                if (favorite) { sb.append("<Item>"); el("Key", FAVORITE); el("Value", "true"); sb.append("</Item>") }
                sb.append("</CustomData>")
            }
        }
        fun entry(e: Entry) {
            sb.append("<Entry>")
            entryBody(e.id, e.snapshot().copy(modifiedAt = e.modifiedAt), e.createdAt, e.favorite, e.attachments, e.androidPackages)
            sb.append("<History>")
            for (h in e.history) { sb.append("<Entry>"); entryBody(e.id, h, e.createdAt, e.favorite, emptyList(), e.androidPackages); sb.append("</Entry>") }
            sb.append("</History></Entry>")
        }
        fun group(id: UUID, name: String, created: Long, modified: Long) {
            el("UUID", uuid(id)); el("Name", name); el("Notes", ""); el("IconID", "48")
            times(created, modified, null)
            el("IsExpanded", "True"); el("DefaultAutoTypeSequence", ""); el("EnableAutoType", "null"); el("EnableSearching", "null")
            el("LastTopVisibleEntry", "AAAAAAAAAAAAAAAAAAAAAA==")
        }
        fun subtree(parent: UUID?, depth: Int) {
            if (depth > 64) return
            doc.entries.filter { it.groupId == parent }.forEach(::entry)
            for (g in doc.groups.filter { it.parentId == parent }) {
                sb.append("<Group>"); group(g.id, g.name, g.createdAt, g.modifiedAt); subtree(g.id, depth + 1); sb.append("</Group>")
            }
        }
        val rootId = UUID.nameUUIDFromBytes(random.bytes(16))
        sb.append("<?xml version=\"1.0\" encoding=\"utf-8\" standalone=\"yes\"?><KeePassFile><Meta>")
        el("Generator", "PatronHubDevs Secured Password Manager")
        el("DatabaseName", doc.name); el("DatabaseNameChanged", t(doc.modifiedAt)); el("DatabaseDescription", "")
        el("DefaultUserName", ""); el("MaintenanceHistoryDays", "365"); el("Color", "")
        el("MasterKeyChanged", t(doc.modifiedAt)); el("MasterKeyChangeRec", "-1"); el("MasterKeyChangeForce", "-1")
        sb.append("<MemoryProtection><ProtectTitle>False</ProtectTitle><ProtectUserName>False</ProtectUserName><ProtectPassword>True</ProtectPassword><ProtectURL>False</ProtectURL><ProtectNotes>False</ProtectNotes></MemoryProtection>")
        el("RecycleBinEnabled", "False"); el("RecycleBinUUID", "AAAAAAAAAAAAAAAAAAAAAA=="); el("RecycleBinChanged", t(doc.modifiedAt))
        el("EntryTemplatesGroup", "AAAAAAAAAAAAAAAAAAAAAA=="); el("EntryTemplatesGroupChanged", t(doc.modifiedAt))
        el("HistoryMaxItems", VaultCodec.MAX_HISTORY.toString()); el("HistoryMaxSize", "6291456")
        el("LastSelectedGroup", "AAAAAAAAAAAAAAAAAAAAAA=="); el("LastTopVisibleGroup", "AAAAAAAAAAAAAAAAAAAAAA==")
        sb.append("</Meta><Root><Group>")
        group(rootId, doc.name, doc.createdAt, doc.modifiedAt)
        subtree(null, 0)
        sb.append("</Group><DeletedObjects/></Root></KeePassFile>")
        return sb.toString()
    }

    // ================================================================= helpers

    private fun parse(bytes: ByteArray): Element {
        val factory = DocumentBuilderFactory.newInstance()
        factory.isNamespaceAware = false
        factory.isExpandEntityReferences = false
        try { factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true) } catch (e: Exception) { }
        return factory.newDocumentBuilder().parse(ByteArrayInputStream(bytes)).documentElement
    }

    private fun children(parent: Element?, name: String): List<Element> {
        if (parent == null) return emptyList()
        val nodes = parent.childNodes
        return (0 until nodes.length).mapNotNull { nodes.item(it) as? Element }.filter { it.tagName == name }
    }

    private fun child(parent: Element?, name: String): Element? = children(parent, name).firstOrNull()
    private fun text(parent: Element?, name: String): String? = child(parent, name)?.textContent

    private fun uuidOrNull(b64: String): UUID? = try {
        val b = Base64.getDecoder().decode(b64.trim())
        if (b.size != 16) null else ByteBuffer.wrap(b).let { UUID(it.long, it.long) }
    } catch (e: IllegalArgumentException) {
        null
    }

    /** KDBX 4: base64 of little-endian seconds since 0001-01-01; KDBX 3: ISO 8601. Null when absent or unreadable. */
    private fun time(value: String?): Long? {
        val v = value?.trim().orEmpty()
        if (v.isEmpty()) return null
        return try {
            if (v.contains('-') && v.contains(':')) Instant.parse(v).toEpochMilli()
            else {
                val b = Base64.getDecoder().decode(v)
                if (b.size != 8) null else (ByteBuffer.wrap(b).order(ByteOrder.LITTLE_ENDIAN).long - EPOCH_OFFSET) * 1000
            }
        } catch (e: Exception) {
            null
        }
    }
}
