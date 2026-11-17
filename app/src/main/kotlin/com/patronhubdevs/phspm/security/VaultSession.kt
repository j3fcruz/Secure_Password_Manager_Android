package com.patronhubdevs.phspm.security

import com.patronhubdevs.phspm.data.VaultCodec
import com.patronhubdevs.phspm.data.VaultDocument
import com.patronhubdevs.phspm.data.VaultOps
import com.patronhubdevs.phspm.data.VaultSchemaException
import com.patronhubdevs.phspm.storage.VaultDao
import com.patronhubdevs.phspm.storage.VaultFileStore
import com.patronhubdevs.phspm.storage.VaultRecord
import com.patronhubdevs.phv.crypto.Argon2Params
import com.patronhubdevs.phv.crypto.wipe
import com.patronhubdevs.phv.format.ExportFailedException
import com.patronhubdevs.phv.format.ExportTarget
import com.patronhubdevs.phv.format.OpenedPhv
import com.patronhubdevs.phv.format.VerifiedExport
import com.patronhubdevs.phv.format.PhvException
import com.patronhubdevs.phv.format.PhvFormat
import com.patronhubdevs.phv.format.PhvHeader
import com.patronhubdevs.phv.format.PhvLimits
import com.patronhubdevs.phv.format.PhvReader
import com.patronhubdevs.phv.format.PhvWriter
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import java.io.IOException
import java.nio.ByteBuffer
import java.util.UUID

sealed interface SessionState {
    data object Locked : SessionState
    data class Unlocked(val record: VaultRecord, val document: VaultDocument) : SessionState
}

class VaultLockedException : IllegalStateException("The vault is locked.")

/** [entries] is null when the vault was locked during export, so its contents could not be counted. */
data class ExportReport(val localId: String, val entries: Int?, val bytes: Int)

/**
 * The single owner of the unlocked vault: the decrypted document, the DEK and the current file header.
 * At most one vault is unlocked at a time. All mutations are serialised and written through to the encrypted
 * file before the in-memory state changes, so memory never runs ahead of disk.
 */
class VaultSession(
    private val files: VaultFileStore,
    private val registry: VaultDao,
    val limits: PhvLimits,
) {
    private val mutex = Mutex()
    private val keyLock = Any()
    private var dek: ByteArray? = null
    private var header: PhvHeader? = null
    private val _state = MutableStateFlow<SessionState>(SessionState.Locked)
    val state: StateFlow<SessionState> = _state.asStateFlow()

    val isUnlocked: Boolean get() = _state.value is SessionState.Unlocked

    /** Drops the document and overwrites the DEK. Safe to call from any thread, at any time. */
    fun lock() {
        synchronized(keyLock) {
            dek?.wipe()
            dek = null
            header = null
            _state.value = SessionState.Locked
        }
    }

    private fun install(record: VaultRecord, document: VaultDocument, newHeader: PhvHeader, newDek: ByteArray) {
        synchronized(keyLock) {
            dek?.wipe()
            dek = newDek
            header = newHeader
            _state.value = SessionState.Unlocked(record, document)
        }
    }

    /** A private copy of the DEK, e.g. to wrap under a biometric key. The caller wipes it. */
    fun copyDek(): ByteArray = synchronized(keyLock) { dek?.copyOf() ?: throw VaultLockedException() }

    suspend fun createVault(name: String, password: CharArray, kdf: Argon2Params): VaultRecord = mutex.withLock {
        withContext(Dispatchers.Default) {
            val now = System.currentTimeMillis()
            val document = VaultOps.newVault(name.trim().ifEmpty { "My vault" }, PhvFormat.VERSION_1, now)
            val payload = VaultCodec.encode(document)
            val sealed = try {
                PhvWriter.create(
                    password, kdf, PhvFormat.CONTENT_TYPE_PHSPM, uuidBytes(document.id), payload,
                    maxArgon2MemoryKiB = limits.maxArgon2MemoryKiB,
                )
            } finally {
                payload.wipe()
            }
            val record = VaultRecord(UUID.randomUUID().toString(), document.id.toString(), document.name, now, now, false)
            files.write(record.localId, sealed.bytes) { verifyWithDek(it, sealed.dek, document) }
            registry.upsert(record)
            install(record, document, sealed.header, sealed.dek)
            Diag.event("create", "done", "localId" to record.localId, "vaultId" to record.vaultUuid, "bytes" to sealed.bytes.size,
                "fp" to Diag.fingerprint(sealed.bytes), "entries" to 0, "result" to "ok")
            record
        }
    }

    suspend fun unlockWithPassword(record: VaultRecord, password: CharArray) = mutex.withLock {
        withContext(Dispatchers.Default) {
            val opened = PhvReader.open(files.read(record.localId), password, limits)
            finishUnlock(record, opened)
        }
    }

    /** Unlock with a DEK released by the device-bound biometric key. [deviceDek] is wiped by the caller. */
    suspend fun unlockWithDek(record: VaultRecord, deviceDek: ByteArray) = mutex.withLock {
        withContext(Dispatchers.Default) {
            val opened = PhvReader.openWithDek(files.read(record.localId), deviceDek, limits)
            finishUnlock(record, opened)
        }
    }

    private suspend fun finishUnlock(record: VaultRecord, opened: OpenedPhv) {
        val document = try {
            decodeChecked(opened)
        } catch (e: Exception) {
            opened.dek.wipe()
            throw e
        } finally {
            opened.payload.wipe()
        }
        val updated = record.copy(name = document.name, vaultUuid = document.id.toString(), lastOpenedAt = System.currentTimeMillis())
        registry.upsert(updated)
        install(updated, document, opened.header, opened.dek)
        Diag.event("unlock", "done", "localId" to updated.localId, "vaultId" to updated.vaultUuid,
            "entries" to document.entries.size, "groups" to document.groups.size, "result" to "ok")
    }

    private fun decodeChecked(opened: OpenedPhv): VaultDocument {
        if (opened.header.contentType != PhvFormat.CONTENT_TYPE_PHSPM) {
            throw VaultSchemaException("this PHV file does not contain a PHSPM vault")
        }
        val document = VaultCodec.decode(opened.payload)
        if (!uuidBytes(document.id).contentEquals(opened.header.vaultId)) {
            throw VaultSchemaException("vault id in header and payload differ")
        }
        return document
    }

    /**
     * Applies [transform] and saves. The new document becomes visible only after the encrypted file has been
     * written, read back, decrypted and compared. On any failure the previous file and state remain.
     */
    suspend fun mutate(transform: (VaultDocument) -> VaultDocument): VaultDocument = mutex.withLock {
        val current = _state.value as? SessionState.Unlocked ?: throw VaultLockedException()
        val (key, previousHeader) = synchronized(keyLock) {
            Pair(dek?.copyOf() ?: throw VaultLockedException(), header ?: throw VaultLockedException())
        }
        try {
            withContext(Dispatchers.Default) {
                val updated = transform(current.document)
                VaultCodec.validateReferences(updated)
                val payload = VaultCodec.encode(updated)
                val bytes = try {
                    PhvWriter.reseal(previousHeader, key, payload)
                } finally {
                    payload.wipe()
                }
                try {
                    files.write(current.record.localId, bytes) { verifyWithDek(it, key, updated) }
                } catch (e: Exception) {
                    Diag.event("save", "write", "localId" to current.record.localId, "entries" to updated.entries.size,
                        "result" to "failed", "error" to Diag.error(e))
                    throw e
                }
                Diag.event("save", "done", "localId" to current.record.localId, "vaultId" to current.record.vaultUuid,
                    "bytes" to bytes.size, "fp" to Diag.fingerprint(bytes), "entries" to updated.entries.size, "result" to "ok")
                val newHeader = PhvReader.parseHeader(bytes, limits)
                var record = current.record
                if (record.name != updated.name) {
                    record = record.copy(name = updated.name)
                    registry.upsert(record)
                }
                synchronized(keyLock) {
                    // If the vault was locked while saving, the save stands but the session stays locked.
                    if (dek != null) {
                        header = newHeader
                        _state.value = SessionState.Unlocked(record, updated)
                    }
                }
                updated
            }
        } finally {
            key.wipe()
        }
    }

    /**
     * Verifies [currentPassword] against the file, then writes a new file with a new DEK, salt and nonces under
     * [newPassword]. The result is verified by a full password unlock of the bytes read back from disk.
     * Device-bound biometric copies of the old DEK become useless; the caller removes them.
     */
    suspend fun changeMasterPassword(currentPassword: CharArray, newPassword: CharArray, kdf: Argon2Params) = mutex.withLock {
        val current = _state.value as? SessionState.Unlocked ?: throw VaultLockedException()
        withContext(Dispatchers.Default) {
            val verified = PhvReader.open(files.read(current.record.localId), currentPassword, limits)
            verified.dek.wipe()
            verified.payload.wipe()
            val payload = VaultCodec.encode(current.document)
            val sealed = try {
                PhvWriter.create(
                    newPassword, kdf, PhvFormat.CONTENT_TYPE_PHSPM, uuidBytes(current.document.id), payload,
                    maxArgon2MemoryKiB = limits.maxArgon2MemoryKiB,
                )
            } finally {
                payload.wipe()
            }
            files.write(current.record.localId, sealed.bytes) { readBack ->
                val reopened = PhvReader.open(readBack, newPassword, limits)
                try {
                    check(VaultCodec.decode(reopened.payload) == current.document) { "re-encrypted vault differs" }
                } finally {
                    reopened.dek.wipe()
                    reopened.payload.wipe()
                }
            }
            val record = current.record.copy(biometricEnabled = false)
            registry.upsert(record)
            install(record, current.document, sealed.header, sealed.dek)
        }
    }

    /** The encrypted file exactly as stored, for export. Never contains plaintext. */
    suspend fun encryptedBytes(localId: String): ByteArray = withContext(Dispatchers.IO) {
        files.read(localId).also { PhvReader.parseHeader(it, limits) }
    }

    /**
     * Imports an encrypted vault as a NEW local vault (never replaces one). Order, so that a failure at any point
     * leaves nothing registered and no orphan file:
     *  1. full validation and a real unlock with [password]; decode and check the contents;
     *  2. write under a fresh local id (atomic write, read back, decrypt, compare);
     *  3. read the stored file again from disk and compare with what was decoded in step 1;
     *  4. register in the metadata database; on failure, delete the file;
     *  5. make it the open vault.
     */
    suspend fun importVault(bytes: ByteArray, password: CharArray, sourceName: String? = null): VaultRecord = mutex.withLock {
        withContext(Dispatchers.Default) {
            Diag.event("import", "read", "file" to sourceName, "bytes" to bytes.size, "fp" to Diag.fingerprint(bytes))
            val opened = try {
                PhvReader.open(bytes, password, limits)
            } catch (e: Exception) {
                Diag.event("import", "decrypt", "file" to sourceName, "result" to "failed", "error" to Diag.error(e))
                throw e
            }
            var registered = false
            var localId: String? = null
            try {
                val document = try {
                    decodeChecked(opened)
                } finally {
                    opened.payload.wipe()
                }
                Diag.event("import", "decoded", "file" to sourceName, "vaultId" to document.id, "entries" to document.entries.size,
                    "groups" to document.groups.size)
                var newId = UUID.randomUUID().toString()
                while (registry.get(newId) != null || files.exists(newId)) newId = UUID.randomUUID().toString()
                localId = newId
                val now = System.currentTimeMillis()
                val record = VaultRecord(newId, document.id.toString(), document.name, now, now, false)
                files.write(newId, bytes) { verifyWithDek(it, opened.dek, document) }
                verifyWithDek(files.read(newId), opened.dek, document)
                registry.upsert(record)
                registered = true
                install(record, document, opened.header, opened.dek)
                Diag.event("import", "done", "localId" to newId, "vaultId" to record.vaultUuid, "file" to sourceName,
                    "fp" to Diag.fingerprint(bytes), "entries" to document.entries.size, "result" to "ok")
                record
            } catch (e: Exception) {
                opened.dek.wipe()
                val id = localId
                if (id != null) {
                    if (registered) try { registry.delete(id) } catch (ignored: Exception) { }
                    files.delete(id)
                }
                Diag.event("import", "failed", "localId" to id, "file" to sourceName, "result" to "failed",
                    "rolledBack" to (id != null), "error" to Diag.error(e))
                throw e
            }
        }
    }

    /**
     * Exports the stored, encrypted vault file to [target]. When this vault is the open one, the stored file is
     * decrypted first and must contain exactly the vault shown on screen; otherwise nothing is exported. After
     * writing, the copy at the destination is read back, compared byte for byte, decrypted and compared again.
     * Holds the session lock, so it can never copy a file in the middle of a save.
     * @throws ExportFailedException (the partial destination file is removed)
     */
    suspend fun exportVault(localId: String, target: ExportTarget, destinationName: String?): ExportReport = mutex.withLock {
        withContext(Dispatchers.IO) {
            Diag.event("export", "start", "localId" to localId, "file" to destinationName)
            val unlocked = _state.value as? SessionState.Unlocked
            val key: ByteArray? = synchronized(keyLock) {
                if (unlocked != null && unlocked.record.localId == localId) dek?.copyOf() else null
            }
            try {
                val bytes = try {
                    files.read(localId).also { PhvReader.parseHeader(it, limits) }
                } catch (e: Exception) {
                    val removed = try { target.discard() } catch (x: Exception) { false }
                    throw ExportFailedException("the vault file on this device could not be read (${Diag.error(e)})", e, !removed)
                }
                var entries: Int? = null
                if (key != null && unlocked != null) {
                    val stored = decodeWithDek(bytes, key)
                    Diag.event("export", "stored-file", "localId" to localId, "bytes" to bytes.size, "fp" to Diag.fingerprint(bytes),
                        "fileEntries" to stored.entries.size, "screenEntries" to unlocked.document.entries.size)
                    if (stored != unlocked.document) {
                        val removed = try { target.discard() } catch (x: Exception) { false }
                        throw ExportFailedException(
                            "the vault file on this device does not match the vault on screen " +
                                "(file: ${stored.entries.size} credentials, screen: ${unlocked.document.entries.size})",
                            null, !removed,
                        )
                    }
                    entries = stored.entries.size
                } else {
                    Diag.event("export", "stored-file", "localId" to localId, "bytes" to bytes.size, "fp" to Diag.fingerprint(bytes),
                        "contentCheck" to "skipped-locked")
                }
                VerifiedExport.write(bytes, target) { readBack ->
                    if (key != null && unlocked != null) {
                        val exported = decodeWithDek(readBack, key)
                        if (exported != unlocked.document) throw IOException("the exported file decrypts to different contents")
                    }
                }
                Diag.event("export", "done", "localId" to localId, "file" to destinationName, "bytes" to bytes.size,
                    "fp" to Diag.fingerprint(bytes), "entries" to entries, "result" to "ok")
                ExportReport(localId, entries, bytes.size)
            } catch (e: Exception) {
                Diag.event("export", "failed", "localId" to localId, "file" to destinationName, "result" to "failed",
                    "error" to Diag.error(e), "partialRemains" to (e as? ExportFailedException)?.incompleteFileRemains)
                throw e
            } finally {
                key?.wipe()
            }
        }
    }

    private fun decodeWithDek(fileBytes: ByteArray, key: ByteArray): VaultDocument {
        val opened = PhvReader.openWithDek(fileBytes, key, limits)
        try {
            return decodeChecked(opened)
        } finally {
            opened.dek.wipe()
            opened.payload.wipe()
        }
    }

    suspend fun setBiometricEnabled(enabled: Boolean) = mutex.withLock {
        val current = _state.value as? SessionState.Unlocked ?: throw VaultLockedException()
        val record = current.record.copy(biometricEnabled = enabled)
        registry.upsert(record)
        synchronized(keyLock) { if (dek != null) _state.value = current.copy(record = record) }
    }

    /** Removes a vault from this device. Exported copies elsewhere are not touched. */
    suspend fun removeVault(record: VaultRecord) = mutex.withLock {
        val current = _state.value
        if (current is SessionState.Unlocked && current.record.localId == record.localId) lock()
        withContext(Dispatchers.IO) { files.delete(record.localId) }
        registry.delete(record.localId)
    }

    private fun verifyWithDek(readBack: ByteArray, key: ByteArray, expected: VaultDocument) {
        val reopened = PhvReader.openWithDek(readBack, key, limits)
        try {
            if (VaultCodec.decode(reopened.payload) != expected) throw PhvException.PayloadAuthenticationFailed()
        } finally {
            reopened.dek.wipe()
            reopened.payload.wipe()
        }
    }

    companion object {
        fun uuidBytes(id: UUID): ByteArray =
            ByteBuffer.allocate(16).putLong(id.mostSignificantBits).putLong(id.leastSignificantBits).array()
    }
}
