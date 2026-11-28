package com.patronhubdevs.phspm.security

import com.patronhubdevs.phspm.data.KdbxConverter
import com.patronhubdevs.phspm.data.VaultCodec
import com.patronhubdevs.phspm.data.VaultDocument
import com.patronhubdevs.phspm.data.VaultOps
import com.patronhubdevs.phspm.data.VaultSchemaException
import com.patronhubdevs.phspm.storage.VaultDao
import com.patronhubdevs.phspm.storage.VaultFileStore
import com.patronhubdevs.phspm.storage.VaultRecord
import com.patronhubdevs.phv.crypto.Argon2Params
import com.patronhubdevs.phv.crypto.KeePassKeyFile
import com.patronhubdevs.phv.crypto.wipe
import com.patronhubdevs.phv.format.ExportFailedException
import com.patronhubdevs.phv.format.ExportTarget
import com.patronhubdevs.phv.format.OpenedPhv
import com.patronhubdevs.phv.format.VerifiedExport
import com.patronhubdevs.phv.kdbx.KdbxArgon2
import com.patronhubdevs.phv.kdbx.KdbxDetect
import com.patronhubdevs.phv.kdbx.KdbxLimits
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

class KdbxImportReport(val record: VaultRecord, val sourceFormat: String, val skippedRecycleBinEntries: Int, val historyTrimmed: Int)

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

    /** [keyFileKey]: 32-byte key from a KeePass-compatible key file, or null for a password-only vault. */
    suspend fun createVault(
        name: String,
        password: CharArray,
        kdf: Argon2Params,
        keyFileKey: ByteArray? = null,
        keyFileUri: String? = null,
    ): VaultRecord = mutex.withLock {
        withContext(Dispatchers.Default) {
            val now = System.currentTimeMillis()
            val document = VaultOps.newVault(name.trim().ifEmpty { "My vault" }, PhvFormat.VERSION_1, now)
            val payload = VaultCodec.encode(document)
            val sealed = try {
                PhvWriter.create(
                    password, kdf, PhvFormat.CONTENT_TYPE_PHSPM, uuidBytes(document.id), payload,
                    maxArgon2MemoryKiB = limits.maxArgon2MemoryKiB, keyFileKey = keyFileKey,
                )
            } finally {
                payload.wipe()
            }
            val record = VaultRecord(
                UUID.randomUUID().toString(), document.id.toString(), document.name, now, now, false,
                requiresKeyFile = keyFileKey != null, keyFileUri = if (keyFileKey != null) keyFileUri else null,
            )
            files.write(record.localId, sealed.bytes) { verifyWithDek(it, sealed.dek, document) }
            registry.upsert(record)
            install(record, document, sealed.header, sealed.dek)
            Diag.event("create", "done", "localId" to record.localId, "vaultId" to record.vaultUuid, "bytes" to sealed.bytes.size,
                "fp" to Diag.fingerprint(sealed.bytes), "entries" to 0, "keyFile" to (keyFileKey != null), "result" to "ok")
            record
        }
    }

    suspend fun unlockWithPassword(record: VaultRecord, password: CharArray, keyFileKey: ByteArray? = null, keyFileUri: String? = null) = mutex.withLock {
        withContext(Dispatchers.Default) {
            val opened = PhvReader.open(files.read(record.localId), password, limits, keyFileKey)
            val updated = if (opened.header.requiresKeyFile) record.copy(requiresKeyFile = true, keyFileUri = keyFileUri ?: record.keyFileUri)
                else record.copy(requiresKeyFile = false)
            finishUnlock(updated, opened)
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
        val updated = record.copy(
            name = document.name, vaultUuid = document.id.toString(), lastOpenedAt = System.currentTimeMillis(),
            requiresKeyFile = opened.header.requiresKeyFile,
        )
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
    /** The vault keeps its key-file requirement; [keyFileKey] must be its key file when it has one. */
    suspend fun changeMasterPassword(currentPassword: CharArray, newPassword: CharArray, kdf: Argon2Params, keyFileKey: ByteArray? = null) = mutex.withLock {
        val current = _state.value as? SessionState.Unlocked ?: throw VaultLockedException()
        withContext(Dispatchers.Default) {
            val verified = PhvReader.open(files.read(current.record.localId), currentPassword, limits, keyFileKey)
            val keepKeyFile = if (verified.header.requiresKeyFile) keyFileKey else null
            verified.dek.wipe()
            verified.payload.wipe()
            val payload = VaultCodec.encode(current.document)
            val sealed = try {
                PhvWriter.create(
                    newPassword, kdf, PhvFormat.CONTENT_TYPE_PHSPM, uuidBytes(current.document.id), payload,
                    maxArgon2MemoryKiB = limits.maxArgon2MemoryKiB, keyFileKey = keepKeyFile,
                )
            } finally {
                payload.wipe()
            }
            files.write(current.record.localId, sealed.bytes) { readBack ->
                val reopened = PhvReader.open(readBack, newPassword, limits, keepKeyFile)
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

    /**
     * Forgot-password path: the vault is already open (via a backup code, so the current password is unknown). Writes
     * a new file with a new DEK, salt and nonces under [newPassword], verified by reading it back. The vault keeps its
     * key-file requirement; [keyFileKey] must then be supplied. Every device-bound copy of the old DEK (biometric, PIN,
     * backup-code slots) is retired by the caller.
     */
    suspend fun resetMasterPasswordUnlocked(newPassword: CharArray, kdf: Argon2Params, keyFileKey: ByteArray? = null) = mutex.withLock {
        val current = _state.value as? SessionState.Unlocked ?: throw VaultLockedException()
        if (current.record.requiresKeyFile && keyFileKey == null) throw PhvException.KeyFileRequired()
        withContext(Dispatchers.Default) {
            val keepKeyFile = if (current.record.requiresKeyFile) keyFileKey else null
            val payload = VaultCodec.encode(current.document)
            val sealed = try {
                PhvWriter.create(
                    newPassword, kdf, PhvFormat.CONTENT_TYPE_PHSPM, uuidBytes(current.document.id), payload,
                    maxArgon2MemoryKiB = limits.maxArgon2MemoryKiB, keyFileKey = keepKeyFile,
                )
            } finally {
                payload.wipe()
            }
            files.write(current.record.localId, sealed.bytes) { readBack ->
                val reopened = PhvReader.open(readBack, newPassword, limits, keepKeyFile)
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
    suspend fun importVault(
        bytes: ByteArray,
        password: CharArray,
        sourceName: String? = null,
        keyFileKey: ByteArray? = null,
        keyFileUri: String? = null,
    ): VaultRecord = mutex.withLock {
        withContext(Dispatchers.Default) {
            Diag.event("import", "read", "file" to sourceName, "bytes" to bytes.size, "fp" to Diag.fingerprint(bytes))
            val opened = try {
                PhvReader.open(bytes, password, limits, keyFileKey)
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
                val needsKeyFile = opened.header.requiresKeyFile
                val record = VaultRecord(
                    newId, document.id.toString(), document.name, now, now, false,
                    requiresKeyFile = needsKeyFile, keyFileUri = if (needsKeyFile) keyFileUri else null,
                )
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
     * Imports a KeePass KDBX database as a NEW PHSPM vault protected by the same password and key file. The KDBX is
     * decrypted and converted in memory, sealed as PHV, and then goes through exactly the same verified import as a
     * .phvault file ([importVault]).
     */
    suspend fun importKdbx(
        bytes: ByteArray,
        password: CharArray,
        keyFileKey: ByteArray?,
        kdf: Argon2Params,
        sourceName: String?,
        keyFileUri: String?,
    ): KdbxImportReport {
        val converted = withContext(Dispatchers.Default) {
            Diag.event("import", "kdbx-read", "file" to sourceName, "bytes" to bytes.size, "keyFile" to (keyFileKey != null))
            val composite = KeePassKeyFile.kdbxCompositeKey(password, keyFileKey)
            val result = try {
                KdbxConverter.read(bytes, composite, KdbxLimits(maxFileSize = limits.maxFileSize.toInt(), maxArgon2MemoryKiB = limits.maxArgon2MemoryKiB))
            } catch (e: Exception) {
                Diag.event("import", "kdbx-decrypt", "file" to sourceName, "result" to "failed", "error" to Diag.error(e))
                throw e
            } finally {
                composite.wipe()
            }
            Diag.event("import", "kdbx-decoded", "format" to result.sourceFormat, "entries" to result.document.entries.size,
                "groups" to result.document.groups.size, "skippedRecycleBin" to result.skippedRecycleBinEntries)
            val payload = VaultCodec.encode(result.document)
            val sealed = try {
                PhvWriter.create(password, kdf, PhvFormat.CONTENT_TYPE_PHSPM, uuidBytes(result.document.id), payload,
                    maxArgon2MemoryKiB = limits.maxArgon2MemoryKiB, keyFileKey = keyFileKey)
            } finally {
                payload.wipe()
            }
            sealed.dek.wipe()
            result to sealed.bytes
        }
        val record = importVault(converted.second, password, sourceName, keyFileKey, keyFileUri)
        return KdbxImportReport(record, converted.first.sourceFormat, converted.first.skippedRecycleBinEntries, converted.first.historyTrimmed)
    }

    /**
     * Exports the open vault as a KeePass KDBX 4.0 database protected by the vault's master password and, when the
     * vault has one, its key file. The password (and key file) are first checked against the stored vault, the
     * stored vault must match the screen, and the written copy is read back, decrypted and compared.
     */
    suspend fun exportKdbx(
        localId: String,
        password: CharArray,
        keyFileKey: ByteArray?,
        kdf: Argon2Params,
        target: ExportTarget,
        destinationName: String?,
    ): ExportReport = mutex.withLock {
        withContext(Dispatchers.Default) {
            Diag.event("export-kdbx", "start", "localId" to localId, "file" to destinationName, "keyFile" to (keyFileKey != null))
            fun fail(reason: String, cause: Throwable?): Nothing {
                val removed = try { target.discard() } catch (x: Exception) { false }
                throw ExportFailedException(reason, cause, !removed)
            }
            try {
                val unlocked = _state.value as? SessionState.Unlocked
                if (unlocked == null || unlocked.record.localId != localId) fail("the vault was locked; unlock it and export again", null)
                val stored = files.read(localId)
                val check = try {
                    PhvReader.open(stored, password, limits, keyFileKey)
                } catch (e: PhvException) {
                    fail(if (e is PhvException.KeyFileRequired) "this vault's key file is needed" else "the master password or key file is not correct", e)
                }
                val storedDoc = try { decodeChecked(check) } finally { check.dek.wipe(); check.payload.wipe() }
                if (storedDoc != unlocked.document) fail("the vault file on this device does not match the vault on screen", null)
                val useKeyFile = if (check.header.requiresKeyFile) keyFileKey else null
                val composite = KeePassKeyFile.kdbxCompositeKey(password, useKeyFile)
                try {
                    val kdbx = KdbxConverter.write(unlocked.document, composite, KdbxArgon2(kdf.memoryKiB, kdf.iterations, kdf.parallelism))
                    VerifiedExport.write(kdbx, target, isEncryptedVault = { KdbxDetect.isKdbx(it) }) { readBack ->
                        val back = KdbxConverter.read(readBack, composite).document
                        if (back.entries.size != unlocked.document.entries.size || back.groups.size != unlocked.document.groups.size) {
                            throw IOException("the exported KeePass file decrypts to different contents")
                        }
                    }
                    Diag.event("export-kdbx", "done", "localId" to localId, "file" to destinationName, "bytes" to kdbx.size,
                        "fp" to Diag.fingerprint(kdbx), "entries" to unlocked.document.entries.size, "result" to "ok")
                    ExportReport(localId, unlocked.document.entries.size, kdbx.size)
                } finally {
                    composite.wipe()
                }
            } catch (e: Exception) {
                Diag.event("export-kdbx", "failed", "localId" to localId, "result" to "failed", "error" to Diag.error(e),
                    "partialRemains" to (e as? ExportFailedException)?.incompleteFileRemains)
                if (e is ExportFailedException) throw e
                fail(e.message ?: Diag.error(e), e)
            }
        }
    }

    /** Remembers where the user picked this vault's key file. Stores the document location only. */
    suspend fun rememberKeyFile(localId: String, keyFileUri: String?) = mutex.withLock {
        val record = registry.get(localId) ?: return@withLock
        val updated = record.copy(keyFileUri = keyFileUri)
        registry.upsert(updated)
        synchronized(keyLock) {
            val s = _state.value
            if (s is SessionState.Unlocked && s.record.localId == localId && dek != null) _state.value = s.copy(record = updated)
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
