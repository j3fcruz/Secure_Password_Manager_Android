package com.patronhubdevs.phspm.data

import java.util.Locale
import java.util.UUID

data class SearchFilter(
    val query: String = "",
    val favoritesOnly: Boolean = false,
    /** Entries in this group or any of its subgroups. */
    val groupId: UUID? = null,
    val tag: String? = null,
    val expiredOnly: Boolean = false,
)

data class DuplicateReport(
    /** Entries that share the same site host and username. */
    val sameAccount: List<List<Entry>>,
    /** Entries that share the same non-empty password. */
    val reusedPassword: List<List<Entry>>,
)

/** Pure, side-effect-free operations on a [VaultDocument]. Every function returns a new document. */
object VaultOps {

    fun newVault(name: String, formatVersion: Int, now: Long, id: UUID = UUID.randomUUID()) =
        VaultDocument(id = id, name = name, createdAt = now, modifiedAt = now, formatVersion = formatVersion)

    /** Inserts a new entry, or updates an existing one and records the previous content in its history. */
    fun upsertEntry(doc: VaultDocument, entry: Entry, now: Long): VaultDocument {
        if (entry.groupId != null && doc.groups.none { it.id == entry.groupId }) {
            throw IllegalArgumentException("unknown group")
        }
        val existing = doc.entries.firstOrNull { it.id == entry.id }
        val entries = if (existing == null) {
            doc.entries + entry.copy(createdAt = now, modifiedAt = now, history = emptyList())
        } else {
            val contentChanged = existing.snapshot().copy(modifiedAt = 0) != entry.snapshot().copy(modifiedAt = 0)
            val history =
                if (contentChanged) (existing.history + existing.snapshot()).takeLast(VaultCodec.MAX_HISTORY)
                else existing.history
            doc.entries.map {
                if (it.id == entry.id) entry.copy(createdAt = existing.createdAt, modifiedAt = now, history = history) else it
            }
        }
        return doc.copy(entries = entries, modifiedAt = now)
    }

    fun deleteEntry(doc: VaultDocument, id: UUID, now: Long): VaultDocument =
        doc.copy(entries = doc.entries.filterNot { it.id == id }, modifiedAt = now)

    fun setFavorite(doc: VaultDocument, id: UUID, favorite: Boolean, now: Long): VaultDocument =
        doc.copy(entries = doc.entries.map { if (it.id == id) it.copy(favorite = favorite) else it }, modifiedAt = now)

    /** Makes history item [index] current again; the content it replaces goes into the history. */
    fun restoreFromHistory(doc: VaultDocument, id: UUID, index: Int, now: Long): VaultDocument {
        val entry = doc.entries.firstOrNull { it.id == id } ?: throw IllegalArgumentException("unknown entry")
        val s = entry.history.getOrNull(index) ?: throw IllegalArgumentException("unknown history item")
        return upsertEntry(
            doc,
            entry.copy(
                title = s.title, username = s.username, password = s.password, url = s.url, email = s.email,
                notes = s.notes, category = s.category, tags = s.tags, customFields = s.customFields,
                expiresAt = s.expiresAt,
            ),
            now,
        )
    }

    fun addGroup(doc: VaultDocument, name: String, parentId: UUID?, now: Long, id: UUID = UUID.randomUUID()): VaultDocument {
        if (name.isBlank()) throw IllegalArgumentException("group name is empty")
        if (parentId != null && doc.groups.none { it.id == parentId }) throw IllegalArgumentException("unknown parent group")
        return doc.copy(groups = doc.groups + Group(id, name.trim(), parentId, now, now), modifiedAt = now)
    }

    fun renameGroup(doc: VaultDocument, id: UUID, name: String, now: Long): VaultDocument {
        if (name.isBlank()) throw IllegalArgumentException("group name is empty")
        return doc.copy(
            groups = doc.groups.map { if (it.id == id) it.copy(name = name.trim(), modifiedAt = now) else it },
            modifiedAt = now,
        )
    }

    /** Moves a group under [newParentId] (null = top level). Refuses moves that would create a cycle. */
    fun moveGroup(doc: VaultDocument, id: UUID, newParentId: UUID?, now: Long): VaultDocument {
        if (newParentId != null && (newParentId == id || newParentId in descendants(doc, id))) {
            throw IllegalArgumentException("a group cannot be moved into itself")
        }
        if (newParentId != null && doc.groups.none { it.id == newParentId }) throw IllegalArgumentException("unknown parent group")
        return doc.copy(
            groups = doc.groups.map { if (it.id == id) it.copy(parentId = newParentId, modifiedAt = now) else it },
            modifiedAt = now,
        )
    }

    /** Deletes one group. Its subgroups and entries move up to the deleted group's parent; nothing else is deleted. */
    fun deleteGroup(doc: VaultDocument, id: UUID, now: Long): VaultDocument {
        val target = doc.groups.firstOrNull { it.id == id } ?: return doc
        return doc.copy(
            groups = doc.groups.filterNot { it.id == id }
                .map { if (it.parentId == id) it.copy(parentId = target.parentId, modifiedAt = now) else it },
            entries = doc.entries.map { if (it.groupId == id) it.copy(groupId = target.parentId) else it },
            modifiedAt = now,
        )
    }

    fun descendants(doc: VaultDocument, id: UUID): Set<UUID> {
        val result = LinkedHashSet<UUID>()
        val queue = ArrayDeque(listOf(id))
        while (queue.isNotEmpty()) {
            val current = queue.removeFirst()
            for (g in doc.groups) if (g.parentId == current && result.add(g.id)) queue.add(g.id)
        }
        return result
    }

    /** Full path such as "Work / Servers". */
    fun groupPath(doc: VaultDocument, id: UUID?): String {
        val names = ArrayList<String>()
        var cursor = id
        var guard = 0
        while (cursor != null && guard++ <= doc.groups.size) {
            val g = doc.groups.firstOrNull { it.id == cursor } ?: break
            names.add(0, g.name)
            cursor = g.parentId
        }
        return names.joinToString(" / ")
    }

    fun isExpired(entry: Entry, now: Long): Boolean = entry.expiresAt != null && entry.expiresAt <= now

    /** Case-insensitive search. Passwords and protected custom-field values are never searched. */
    fun search(doc: VaultDocument, filter: SearchFilter, now: Long): List<Entry> {
        val words = filter.query.lowercase(Locale.ROOT).split(Regex("\\s+")).filter { it.isNotEmpty() }
        val groups = filter.groupId?.let { descendants(doc, it) + it }
        return doc.entries.filter { e ->
            (!filter.favoritesOnly || e.favorite) &&
                (groups == null || e.groupId in groups) &&
                (filter.tag == null || e.tags.any { it.equals(filter.tag, ignoreCase = true) }) &&
                (!filter.expiredOnly || isExpired(e, now)) &&
                words.all { w -> haystack(e).any { it.lowercase(Locale.ROOT).contains(w) } }
        }.sortedBy { it.title.lowercase(Locale.ROOT) }
    }

    private fun haystack(e: Entry): List<String> =
        listOf(e.title, e.username, e.url, e.email, e.notes, e.category) + e.tags +
            e.customFields.flatMap { if (it.protected) listOf(it.name) else listOf(it.name, it.value) }

    fun allTags(doc: VaultDocument): List<String> =
        doc.entries.flatMap { it.tags }.distinctBy { it.lowercase(Locale.ROOT) }.sortedBy { it.lowercase(Locale.ROOT) }

    fun findDuplicates(doc: VaultDocument): DuplicateReport {
        val sameAccount = doc.entries
            .filter { it.username.isNotBlank() && it.url.isNotBlank() }
            .groupBy { (UrlUtil.host(it.url) ?: it.url.trim().lowercase(Locale.ROOT)) to it.username.trim().lowercase(Locale.ROOT) }
            .values.filter { it.size > 1 }
        val reused = doc.entries.filter { it.password.isNotEmpty() }.groupBy { it.password }.values.filter { it.size > 1 }
        return DuplicateReport(sameAccount, reused)
    }
}

object UrlUtil {
    /** Lower-case host of a URL; a missing scheme is treated as https. Null when there is no usable host. */
    fun host(url: String): String? {
        val trimmed = url.trim()
        if (trimmed.isEmpty() || trimmed.any { it.isWhitespace() }) return null
        val withScheme = if (Regex("^[a-zA-Z][a-zA-Z0-9+.-]*://").containsMatchIn(trimmed)) trimmed else "https://$trimmed"
        return try {
            java.net.URI(withScheme).host?.lowercase(Locale.ROOT)?.trimEnd('.')?.takeIf { it.isNotEmpty() }
        } catch (e: java.net.URISyntaxException) {
            null
        }
    }

    /** The URL to hand to a browser, or null unless it is plain http or https. */
    fun openableUrl(url: String): String? {
        val trimmed = url.trim()
        if (host(trimmed) == null) return null
        val lower = trimmed.lowercase(Locale.ROOT)
        return when {
            lower.startsWith("https://") || lower.startsWith("http://") -> trimmed
            Regex("^[a-zA-Z][a-zA-Z0-9+.-]*:").containsMatchIn(trimmed) -> null
            else -> "https://$trimmed"
        }
    }
}

/** Decides which credentials may be offered for an autofill request. Pure logic; tested on the JVM. */
object AutofillMatcher {
    /**
     * @param webDomain domain reported by the requesting app, already restricted by the caller to trusted browsers
     * @param packageName application id of the requesting app
     */
    fun match(doc: VaultDocument, webDomain: String?, packageName: String): List<Entry> {
        val domain = webDomain?.trim()?.lowercase(Locale.ROOT)?.trimEnd('.')?.takeIf { it.isNotEmpty() }
        return doc.entries.filter { e ->
            if (domain != null) {
                val host = UrlUtil.host(e.url)
                host != null && domainMatches(domain, host)
            } else {
                e.androidPackages.any { it == packageName }
            }
        }.sortedBy { it.title.lowercase(Locale.ROOT) }
    }

    /** Exact host match, or the request is a subdomain of a stored host that has at least two labels. */
    fun domainMatches(requestDomain: String, storedHost: String): Boolean {
        val stored = storedHost.removePrefix("www.")
        val request = requestDomain.removePrefix("www.")
        if (request == stored) return true
        return stored.count { it == '.' } >= 1 && request.endsWith(".$stored")
    }
}
