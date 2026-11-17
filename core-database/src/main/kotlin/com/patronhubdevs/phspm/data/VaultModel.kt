package com.patronhubdevs.phspm.data

import java.util.UUID

/** PHSPM credential schema, version 1. Field keys and encoding: docs/PHV_SERIALIZATION_SCHEMA.md. */
data class VaultDocument(
    val schemaVersion: Int = VaultCodec.SCHEMA_VERSION,
    val id: UUID,
    val name: String,
    val createdAt: Long,
    val modifiedAt: Long,
    val formatVersion: Int,
    val groups: List<Group> = emptyList(),
    val entries: List<Entry> = emptyList(),
    val metadata: Map<String, String> = emptyMap(),
)

data class Group(
    val id: UUID,
    val name: String,
    val parentId: UUID?,
    val createdAt: Long,
    val modifiedAt: Long,
)

data class CustomField(val name: String, val value: String, val protected: Boolean)

class Attachment(val name: String, val mimeType: String, val data: ByteArray) {
    override fun equals(other: Any?) =
        other is Attachment && name == other.name && mimeType == other.mimeType && data.contentEquals(other.data)
    override fun hashCode() = 31 * (31 * name.hashCode() + mimeType.hashCode()) + data.contentHashCode()
}

/** The user-editable content of an entry at one point in time. */
data class EntrySnapshot(
    val title: String,
    val username: String,
    val password: String,
    val url: String,
    val email: String,
    val notes: String,
    val category: String,
    val tags: List<String>,
    val customFields: List<CustomField>,
    val expiresAt: Long?,
    val modifiedAt: Long,
)

data class Entry(
    val id: UUID,
    val title: String,
    val username: String = "",
    val password: String = "",
    val url: String = "",
    val email: String = "",
    val notes: String = "",
    val category: String = "",
    val groupId: UUID? = null,
    val tags: List<String> = emptyList(),
    val customFields: List<CustomField> = emptyList(),
    val createdAt: Long,
    val modifiedAt: Long,
    val expiresAt: Long? = null,
    val favorite: Boolean = false,
    val history: List<EntrySnapshot> = emptyList(),
    val attachments: List<Attachment> = emptyList(),
    /** Android application ids this credential may be autofilled into. */
    val androidPackages: List<String> = emptyList(),
) {
    fun snapshot() = EntrySnapshot(
        title, username, password, url, email, notes, category, tags, customFields, expiresAt, modifiedAt,
    )
}
