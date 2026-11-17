package com.patronhubdevs.phspm

import android.app.Application
import android.net.Uri
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.patronhubdevs.phspm.core.GeneratorException
import com.patronhubdevs.phspm.core.GeneratorOptions
import com.patronhubdevs.phspm.core.PassphraseOptions
import com.patronhubdevs.phspm.core.PasswordGenerator
import com.patronhubdevs.phspm.data.Entry
import com.patronhubdevs.phspm.data.VaultDocument
import com.patronhubdevs.phspm.data.VaultOps
import com.patronhubdevs.phspm.data.VaultSchemaException
import com.patronhubdevs.phspm.security.BiometricAuth
import com.patronhubdevs.phspm.security.BiometricKeyInvalidatedException
import com.patronhubdevs.phspm.security.Diag
import com.patronhubdevs.phspm.security.SessionState
import com.patronhubdevs.phspm.security.VaultLockedException
import com.patronhubdevs.phspm.storage.SafIo
import com.patronhubdevs.phspm.storage.Settings
import com.patronhubdevs.phspm.storage.VaultRecord
import com.patronhubdevs.phv.crypto.Argon2Params
import com.patronhubdevs.phv.crypto.KdfCalibration
import com.patronhubdevs.phv.crypto.wipe
import com.patronhubdevs.phv.format.ExportFailedException
import com.patronhubdevs.phv.format.PhvException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.FileNotFoundException
import java.io.IOException
import java.security.GeneralSecurityException
import java.util.UUID

/** Turns failures into text that is safe to show: never includes secrets, file contents or stack traces. */
fun describeError(e: Throwable): String = when (e) {
    is PhvException.WrongPasswordOrCorruptKeySlot -> "Wrong master password (or the vault's key data is damaged)."
    is PhvException.PayloadAuthenticationFailed -> "The vault file failed its integrity check. It was modified or is corrupted."
    is PhvException.InvalidSignature -> "This is not a PHV vault file."
    is PhvException.UnsupportedVersion -> "This vault uses PHV format version ${e.version}, which this app version cannot read. Update PHSPM."
    is PhvException.Truncated -> "The vault file is incomplete (truncated)."
    is PhvException.UnsupportedAlgorithm -> "The vault uses an algorithm this app version does not support."
    is PhvException.InvalidKdfParameters -> "The vault file has invalid key-derivation settings and was rejected."
    is PhvException.ResourceLimitExceeded -> "The vault file exceeds what this device can safely open."
    is PhvException.MalformedHeader -> "The vault file header is malformed."
    is VaultSchemaException -> "The vault contents could not be read: ${e.message}"
    is VaultLockedException -> "The vault is locked."
    is BiometricKeyInvalidatedException -> "Biometric unlock is no longer valid on this device. Unlock with your master password and enable it again."
    is GeneratorException -> e.message ?: "Invalid generator settings."
    is ExportFailedException ->
        "Export failed: ${e.reason}. " +
            (if (e.incompleteFileRemains) "An incomplete file may remain at the chosen location. It is NOT a usable backup: delete it."
            else "No backup file was left behind.") + " Your vault was not changed."
    is FileNotFoundException -> "The vault file is missing from this device."
    is IOException -> "File operation failed: ${e.message ?: "unknown error"}. Your existing vault was not changed."
    is GeneralSecurityException -> "A device security operation failed: ${e.message ?: e.javaClass.simpleName}"
    is IllegalArgumentException -> e.message ?: "Invalid input."
    is OutOfMemoryError -> "Not enough memory for this operation."
    else -> "Unexpected error: ${e.javaClass.simpleName}"
}

class MainViewModel(application: Application) : AndroidViewModel(application) {
    private val c = application.container
    private val generator = PasswordGenerator()

    /** null until the registry has been read. */
    val vaults: StateFlow<List<VaultRecord>?> =
        c.registry.observeAll().map<List<VaultRecord>, List<VaultRecord>?> { it }
            .stateIn(viewModelScope, SharingStarted.Eagerly, null)
    val session: StateFlow<SessionState> = c.session.state
    val settings: StateFlow<Settings> = c.settings.settings

    private val _busy = MutableStateFlow(false)
    val busy: StateFlow<Boolean> = _busy.asStateFlow()
    private val _message = MutableStateFlow<String?>(null)
    val message: StateFlow<String?> = _message.asStateFlow()

    val maxArgon2MemoryKiB: Int get() = c.limits.maxArgon2MemoryKiB
    val biometricsAvailable: Boolean get() = c.biometrics.isAvailable()

    fun showMessage(text: String) { _message.value = text }
    fun messageShown() { _message.value = null }

    private fun launchOp(onSuccess: () -> Unit = {}, block: suspend () -> Unit) {
        if (_busy.value) return
        _busy.value = true
        viewModelScope.launch {
            try {
                block()
                onSuccess()
            } catch (e: Throwable) {
                if (e is kotlinx.coroutines.CancellationException) throw e
                _message.value = describeError(e)
            } finally {
                _busy.value = false
            }
        }
    }

    // ---- vault lifecycle ----

    fun createVault(name: String, password: CharArray, onDone: () -> Unit) = launchOp(onDone) {
        try {
            val kdf = withContext(Dispatchers.Default) { KdfCalibration.calibrate(c.limits.maxArgon2MemoryKiB) }
            c.session.createVault(name, password, kdf)
        } finally {
            password.wipe()
        }
    }

    fun unlock(record: VaultRecord, password: CharArray, onDone: () -> Unit) = launchOp(onDone) {
        try {
            c.session.unlockWithPassword(record, password)
        } finally {
            password.wipe()
        }
    }

    fun unlockWithBiometrics(activity: FragmentActivity, record: VaultRecord, onDone: () -> Unit) {
        val cipher = try {
            c.biometrics.beginUnlock(record.localId)
        } catch (e: Exception) {
            biometricLost(record)
            _message.value = describeError(e)
            return
        }
        BiometricAuth.authenticate(
            activity, "Unlock ${record.name}", "PatronHubDevs Secured Password Manager", cipher,
            onSuccess = { authorized ->
                launchOp(onDone) {
                    val dek = try {
                        c.biometrics.finishUnlock(record.localId, record.vaultUuid, authorized)
                    } catch (e: Exception) {
                        biometricLost(record)
                        throw e
                    }
                    try {
                        c.session.unlockWithDek(record, dek)
                    } catch (e: PhvException.PayloadAuthenticationFailed) {
                        // The device copy no longer matches the file (e.g. the password was changed elsewhere).
                        biometricLost(record)
                        throw BiometricKeyInvalidatedException()
                    } finally {
                        dek.wipe()
                    }
                }
            },
            onFailure = { text -> if (text != null) _message.value = text },
        )
    }

    private fun biometricLost(record: VaultRecord) {
        c.biometrics.remove(record.localId)
        viewModelScope.launch { c.registry.upsert(record.copy(biometricEnabled = false)) }
    }

    fun enableBiometrics(activity: FragmentActivity) {
        val unlocked = session.value as? SessionState.Unlocked ?: return
        val record = unlocked.record
        val cipher = try {
            c.biometrics.beginEnrollment(record.localId)
        } catch (e: Exception) {
            _message.value = "Biometric unlock could not be set up. Check that a fingerprint or face is enrolled in system settings."
            return
        }
        BiometricAuth.authenticate(
            activity, "Enable biometric unlock", record.name, cipher,
            onSuccess = { authorized ->
                launchOp({ _message.value = "Biometric unlock enabled on this device." }) {
                    val dek = c.session.copyDek()
                    try {
                        c.biometrics.finishEnrollment(record.localId, record.vaultUuid, authorized, dek)
                    } finally {
                        dek.wipe()
                    }
                    c.session.setBiometricEnabled(true)
                }
            },
            onFailure = { text ->
                c.biometrics.remove(record.localId)
                if (text != null) _message.value = text
            },
        )
    }

    fun disableBiometrics() = launchOp {
        val unlocked = session.value as? SessionState.Unlocked ?: throw VaultLockedException()
        c.biometrics.remove(unlocked.record.localId)
        c.session.setBiometricEnabled(false)
    }

    fun changeMasterPassword(current: CharArray, new: CharArray, onDone: () -> Unit) = launchOp(onDone) {
        try {
            val unlocked = session.value as? SessionState.Unlocked ?: throw VaultLockedException()
            val kdf = withContext(Dispatchers.Default) { KdfCalibration.calibrate(c.limits.maxArgon2MemoryKiB) }
            c.session.changeMasterPassword(current, new, kdf)
            c.biometrics.remove(unlocked.record.localId)   // the old device copy wraps a retired key
            _message.value = "Master password changed. Biometric unlock was turned off; enable it again if you use it."
        } finally {
            current.wipe()
            new.wipe()
        }
    }

    fun lock() = c.autoLock.lockNow()

    fun removeVault(record: VaultRecord, onDone: () -> Unit) = launchOp(onDone) {
        c.biometrics.remove(record.localId)
        c.session.removeVault(record)
    }

    // ---- credentials and groups ----

    private fun mutate(onDone: () -> Unit = {}, transform: (VaultDocument, Long) -> VaultDocument) = launchOp(onDone) {
        c.session.mutate { doc -> transform(doc, System.currentTimeMillis()) }
    }

    fun saveEntry(entry: Entry, onDone: () -> Unit) = mutate(onDone) { doc, now -> VaultOps.upsertEntry(doc, entry, now) }
    fun deleteEntry(id: UUID, onDone: () -> Unit) = mutate(onDone) { doc, now -> VaultOps.deleteEntry(doc, id, now) }
    fun setFavorite(id: UUID, favorite: Boolean) = mutate { doc, now -> VaultOps.setFavorite(doc, id, favorite, now) }
    fun restoreHistory(id: UUID, index: Int) = mutate { doc, now -> VaultOps.restoreFromHistory(doc, id, index, now) }
    fun addGroup(name: String, parent: UUID?) = mutate { doc, now -> VaultOps.addGroup(doc, name, parent, now) }
    fun renameGroup(id: UUID, name: String) = mutate { doc, now -> VaultOps.renameGroup(doc, id, name, now) }
    fun deleteGroup(id: UUID) = mutate { doc, now -> VaultOps.deleteGroup(doc, id, now) }
    fun renameVault(name: String) = mutate { doc, now ->
        if (name.isBlank()) throw IllegalArgumentException("The vault name is empty.")
        doc.copy(name = name.trim(), modifiedAt = now)
    }

    // ---- backup ----

    // Export runs in three steps so that it cannot be lost between them:
    // beginExport (remember which vault) -> system "create document" screen -> finishExport (write + verify).
    // It needs no key: the file is copied exactly as stored, already encrypted. It therefore still completes if
    // the vault auto-locks while the system file picker is in front.
    private var pendingExportLocalId: String? = null

    fun beginExport(localId: String) {
        pendingExportLocalId = localId
    }

    /** The system has no "create document" screen, so nothing was started. */
    fun exportUnavailable() {
        pendingExportLocalId = null
        _message.value = "This device has no file picker that can create documents. Nothing was exported."
    }

    /** Result of the system "create document" screen. [uri] is null when the user cancelled. */
    fun finishExport(uri: Uri?) {
        val localId = pendingExportLocalId
        pendingExportLocalId = null
        if (uri == null) return                       // cancelled: the picker created nothing
        _busy.value = true
        // Application scope: an export that has started finishes (or cleans up) even if the screen goes away.
        c.scope.launch {
            try {
                if (localId == null) {
                    // The app was restarted while the picker was open. Remove the empty document it created.
                    val removed = withContext(Dispatchers.IO) { SafIo.discard(c.appContext, uri) }
                    throw ExportFailedException("the app was restarted before the export could run", null, !removed)
                }
                val name = withContext(Dispatchers.IO) { SafIo.displayName(c.appContext, uri) }
                val report = c.session.exportVault(localId, SafIo.target(c.appContext, uri), name)
                _message.value = "Exported ${name ?: "the vault"}" +
                    (report.entries?.let { " with $it credential(s), read back and decrypted to confirm" } ?: ", verified byte for byte") + "."
            } catch (e: Throwable) {
                if (e is kotlinx.coroutines.CancellationException) throw e
                _message.value = describeError(e)
            } finally {
                _busy.value = false
            }
        }
    }

    /** A file chosen in the system picker, kept here so it survives the import screen being recreated or removed. */
    data class PickedFile(val uri: Uri, val name: String?)

    private val _pendingImport = MutableStateFlow<PickedFile?>(null)
    val pendingImport: StateFlow<PickedFile?> = _pendingImport.asStateFlow()

    /** Result of the system "open document" screen; null when the user cancelled. */
    fun onImportFilePicked(uri: Uri?) {
        if (uri == null) return
        viewModelScope.launch {
            val name = withContext(Dispatchers.IO) { SafIo.displayName(c.appContext, uri) }
            _pendingImport.value = PickedFile(uri, name)
            Diag.event("import", "picked", "file" to name)
        }
    }

    fun importPickerUnavailable() {
        _message.value = "This device has no file picker. Nothing was imported."
    }

    /**
     * The only import workflow. Every entry point (first-run welcome screen, Settings › Vault management) calls this.
     * Reads the picked document, then VaultSession.importVault validates, decrypts, verifies, stores and registers
     * it as a new vault; nothing is registered unless every step succeeds.
     */
    fun importPicked(password: CharArray, onDone: () -> Unit) = launchOp(onDone) {
        try {
            val picked = _pendingImport.value ?: throw IllegalArgumentException("Choose a .phvault file first.")
            val bytes = withContext(Dispatchers.IO) { SafIo.read(c.appContext, picked.uri, c.limits.maxFileSize) }
            c.session.importVault(bytes, password, picked.name)
            _pendingImport.value = null
            val imported = (session.value as? SessionState.Unlocked)?.document
            if (imported != null) {
                val saved = java.time.Instant.ofEpochMilli(imported.modifiedAt).atZone(java.time.ZoneId.systemDefault()).toLocalDateTime().withNano(0).toString().replace('T', ' ')
                _message.value = "Imported \"${imported.name}\" from ${picked.name ?: "the selected file"}: ${imported.entries.size} credential(s), last changed $saved."
            }
        } finally {
            password.wipe()
        }
    }

    fun clearPendingImport() {
        _pendingImport.value = null
    }

    // ---- vault switching ----

    private val _preferredVault = MutableStateFlow<String?>(null)
    /** Vault to preselect on the unlock screen. */
    val preferredVault: StateFlow<String?> = _preferredVault.asStateFlow()

    /** Locks the open vault and opens the unlock screen with [localId] selected. Nothing is merged or moved. */
    fun switchTo(localId: String) {
        _preferredVault.value = localId
        lock()
    }

    // ---- generator, clipboard, settings ----

    fun generatePassword(options: GeneratorOptions): String? = try {
        generator.generate(options)
    } catch (e: GeneratorException) {
        _message.value = describeError(e)
        null
    }

    fun generatePassphrase(options: PassphraseOptions): String? = try {
        generator.passphrase(options)
    } catch (e: GeneratorException) {
        _message.value = describeError(e)
        null
    }

    fun copySecret(text: String, what: String) {
        c.clipboard.copySensitive(text)
        _message.value = "$what copied. The clipboard is cleared in ${settings.value.clipboardClearSeconds} seconds."
    }

    fun updateSettings(transform: (Settings) -> Settings) = c.settings.update(transform)
}
