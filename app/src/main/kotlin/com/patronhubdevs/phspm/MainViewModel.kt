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
import com.patronhubdevs.phspm.security.PinInvalidException
import com.patronhubdevs.phspm.security.RecoveryCodeInvalidException
import com.patronhubdevs.phspm.security.RecoveryNotSetUpException
import com.patronhubdevs.phspm.security.PinLockedException
import com.patronhubdevs.phspm.security.PinPolicy
import com.patronhubdevs.phspm.security.PinWipedException
import com.patronhubdevs.phspm.security.Diag
import com.patronhubdevs.phspm.security.SessionState
import com.patronhubdevs.phspm.security.VaultLockedException
import com.patronhubdevs.phspm.ui.ImportFlow
import com.patronhubdevs.phspm.ui.ImportState
import com.patronhubdevs.phspm.storage.SafIo
import com.patronhubdevs.phspm.storage.Settings
import com.patronhubdevs.phspm.storage.VaultRecord
import com.patronhubdevs.phv.crypto.Argon2Params
import com.patronhubdevs.phv.crypto.KdfCalibration
import com.patronhubdevs.phv.crypto.wipe
import com.patronhubdevs.phv.format.ExportFailedException
import com.patronhubdevs.phv.format.PhvException
import com.patronhubdevs.phv.crypto.KeePassKeyFile
import com.patronhubdevs.phv.crypto.KeyFileException
import com.patronhubdevs.phv.kdbx.KdbxDetect
import com.patronhubdevs.phv.kdbx.KdbxException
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
    is PhvException.WrongPasswordOrCorruptKeySlot -> "Wrong master password or key file (or the vault's key data is damaged)."
    is PhvException.KeyFileRequired -> "This vault needs its key file. Choose the key file and try again."
    is KeyFileException -> "Key file problem: ${e.message}."
    is KdbxException.WrongCredentials -> "Wrong master password or key file for this KeePass database."
    is KdbxException -> "KeePass database: ${e.message}."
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
    is PinInvalidException -> "Wrong PIN. ${e.attemptsLeft} attempt(s) left before PIN unlock is turned off."
    is PinLockedException -> "Too many wrong PINs. Try again in ${(e.remainingMs + 999) / 1000} s, or use your master password."
    is PinWipedException -> (e.message ?: "PIN unlock was turned off.") + " Unlock with your master password."
    is RecoveryCodeInvalidException -> "That backup code is not valid for this vault. Check it and try again."
    is RecoveryNotSetUpException -> "No backup codes exist for this vault on this device. Backup codes only work on the device where they were generated."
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
    fun biometricUnavailableReason(): String? = c.biometrics.unavailableReason()
    fun biometricNeedsEnrollment(): Boolean = c.biometrics.needsEnrollment()

    /** Bumped whenever PIN/quick-unlock state changes so screens re-read it. */
    private val _quickRev = MutableStateFlow(0)
    val quickUnlockRev: StateFlow<Int> = _quickRev.asStateFlow()
    private fun quickChanged() { _quickRev.value += 1 }
    /** Re-reads device state (e.g. after the user enrolled a fingerprint in system settings). */
    fun refreshQuickUnlock() = quickChanged()

    fun pinEnabled(record: VaultRecord): Boolean = c.pins.isEnrolled(record.localId)
    /** False when the master password must be typed again (device restarted, or 14 days since it was last typed). */
    fun quickUnlockAllowed(record: VaultRecord): Boolean = !c.quickGate.masterPasswordRequired(record.localId)

    private val _backupCodes = MutableStateFlow<List<String>?>(null)
    /** Freshly generated backup codes, shown exactly once; cleared on dismiss and whenever the vault locks. */
    val freshBackupCodes: StateFlow<List<String>?> = _backupCodes.asStateFlow()

    // Must stay below the properties it touches: viewModelScope runs this immediately on the main thread.
    init {
        // Remember the last opened vault for the unlock screen; drop any shown backup codes as soon as the vault locks.
        viewModelScope.launch {
            c.session.state.collect { s ->
                if (s is SessionState.Unlocked) {
                    val st = c.settings.settings.value
                    if (st.rememberVault && st.lastVaultId != s.record.localId) c.settings.update { it.copy(lastVaultId = s.record.localId) }
                } else {
                    _backupCodes.value = null
                }
            }
        }
    }

    // ---- backup codes (forgot master password) ----

    fun dismissBackupCodes() { _backupCodes.value = null }

    private val promptDismissed = HashSet<String>()
    /** True once per app run per vault while it has no backup codes. */
    fun backupPromptNeeded(record: VaultRecord): Boolean = c.recovery.remaining(record.localId) == 0 && record.localId !in promptDismissed
    fun dismissBackupPrompt(record: VaultRecord) { promptDismissed += record.localId }
    fun backupCodesRemaining(record: VaultRecord): Int = c.recovery.remaining(record.localId)

    fun generateBackupCodes() = launchOp({ quickChanged() }) {
        val unlocked = session.value as? SessionState.Unlocked ?: throw VaultLockedException()
        val dek = c.session.copyDek()
        try {
            _backupCodes.value = withContext(Dispatchers.Default) { c.recovery.generate(unlocked.record.localId, unlocked.record.vaultUuid, dek) }
        } finally {
            dek.wipe()
        }
    }

    /**
     * Forgot master password: a valid backup code opens the vault, then [newPassword] re-encrypts it under a new key.
     * All old device copies of the key (biometric, PIN, backup codes) are retired and ten new codes are generated.
     * A wrong code or weak password changes nothing and burns no code. [newPassword] is wiped here.
     */
    fun recoverWithBackupCode(record: VaultRecord, code: String, newPassword: CharArray, onDone: () -> Unit) = launchOp(onDone) {
        try {
            if (newPassword.size < 8) throw IllegalArgumentException("Use at least 8 characters for the new master password.")
            val dek = c.recovery.recover(record.localId, record.vaultUuid, code)
            try {
                c.session.unlockWithDek(record, dek)
            } catch (e: PhvException.PayloadAuthenticationFailed) {
                c.recovery.remove(record.localId)    // the saved slots no longer match this vault file
                throw RecoveryNotSetUpException()
            } finally {
                dek.wipe()
            }
            try {
                val open = (session.value as? SessionState.Unlocked)?.record ?: throw VaultLockedException()
                val kdf = withContext(Dispatchers.Default) { KdfCalibration.calibrate(c.limits.maxArgon2MemoryKiB) }
                val kf = if (open.requiresKeyFile) {
                    readKeyFile(Uri.parse(open.keyFileUri ?: throw PhvException.KeyFileRequired()))
                } else null
                try {
                    c.session.resetMasterPasswordUnlocked(newPassword, kdf, kf)
                } finally {
                    kf?.wipe()
                }
            } catch (e: Throwable) {
                c.autoLock.lockNow("RECOVERY_FAILED")    // never leave the vault open after a half-finished reset
                throw e
            }
            c.biometrics.remove(record.localId)
            c.pins.remove(record.localId)
            c.quickGate.recordMasterAuth(record.localId)
            val fresh = c.session.copyDek()
            try {
                _backupCodes.value = withContext(Dispatchers.Default) { c.recovery.generate(record.localId, record.vaultUuid, fresh) }
            } finally {
                fresh.wipe()
            }
            quickChanged()
            _message.value = "Master password reset. Save your new backup codes: the old ones no longer work."
        } finally {
            newPassword.wipe()
        }
    }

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

    /** [useKeyFile]: protect the vault with the currently selected key file as well as the password. */
    fun createVault(name: String, password: CharArray, useKeyFile: Boolean, onDone: () -> Unit) = launchOp(onDone) {
        var kf: ByteArray? = null
        try {
            val picked = if (useKeyFile) _keyFiles.value[KeyFilePurpose.CREATE] ?: throw IllegalArgumentException("Create or choose a key file first.") else null
            kf = picked?.let { readKeyFile(it.uri) }
            val kdf = withContext(Dispatchers.Default) { KdfCalibration.calibrate(c.limits.maxArgon2MemoryKiB) }
            val created = c.session.createVault(name, password, kdf, kf, picked?.uri?.toString())
            c.quickGate.recordMasterAuth(created.localId)
            clearKeyFile(KeyFilePurpose.CREATE)
        } finally {
            password.wipe()
            kf?.wipe()
        }
    }

    fun unlock(record: VaultRecord, password: CharArray, onDone: () -> Unit) = launchOp(onDone) {
        var kf: ByteArray? = null
        try {
            val picked = _keyFiles.value[KeyFilePurpose.UNLOCK]
            if (record.requiresKeyFile && picked == null) throw PhvException.KeyFileRequired()
            kf = if (record.requiresKeyFile) picked?.let { readKeyFile(it.uri) } else null
            c.session.unlockWithPassword(record, password, kf, if (record.requiresKeyFile) picked?.uri?.toString() else null)
            c.quickGate.recordMasterAuth(record.localId)
            quickChanged()
        } finally {
            password.wipe()
            kf?.wipe()
        }
    }

    fun unlockWithBiometrics(activity: FragmentActivity, record: VaultRecord, onDone: () -> Unit) {
        if (!quickUnlockAllowed(record)) {
            _message.value = "For your security, enter your master password this time."
            quickChanged()
            return
        }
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
                    c.quickGate.ensure(record.localId)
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

    /** Sets (or replaces) the quick-unlock PIN for the open vault. [pin] is wiped here. */
    fun enablePin(pin: CharArray, onDone: () -> Unit = {}) {
        val problem = PinPolicy.validate(pin)
        if (problem != null) { pin.wipe(); _message.value = problem; return }
        launchOp({ quickChanged(); _message.value = "PIN unlock enabled on this device."; onDone() }) {
            try {
                val unlocked = session.value as? SessionState.Unlocked ?: throw VaultLockedException()
                val dek = c.session.copyDek()
                try {
                    withContext(Dispatchers.Default) { c.pins.enroll(unlocked.record.localId, unlocked.record.vaultUuid, pin, dek) }
                } finally {
                    dek.wipe()
                }
                c.quickGate.ensure(unlocked.record.localId)
            } finally {
                pin.wipe()
            }
        }
    }

    fun disablePin() = launchOp({ quickChanged() }) {
        val unlocked = session.value as? SessionState.Unlocked ?: throw VaultLockedException()
        c.pins.remove(unlocked.record.localId)
    }

    fun unlockWithPin(record: VaultRecord, pin: CharArray, onDone: () -> Unit) {
        if (!quickUnlockAllowed(record)) {
            pin.wipe()
            _message.value = "For your security, enter your master password this time."
            quickChanged()
            return
        }
        launchOp(onDone) {
            var dek: ByteArray? = null
            try {
                dek = withContext(Dispatchers.Default) { c.pins.unlock(record.localId, record.vaultUuid, pin) }
                try {
                    c.session.unlockWithDek(record, dek)
                } catch (e: PhvException.PayloadAuthenticationFailed) {
                    // The device copy no longer matches the file (password changed elsewhere).
                    c.pins.remove(record.localId)
                    throw PinWipedException("The saved PIN no longer matches this vault.")
                }
            } finally {
                pin.wipe()
                dek?.wipe()
                quickChanged()
            }
        }
    }

    fun changeMasterPassword(current: CharArray, new: CharArray, onDone: () -> Unit) = launchOp(onDone) {
        try {
            val unlocked = session.value as? SessionState.Unlocked ?: throw VaultLockedException()
            val kdf = withContext(Dispatchers.Default) { KdfCalibration.calibrate(c.limits.maxArgon2MemoryKiB) }
            val kf = if (unlocked.record.requiresKeyFile) {
                val uri = unlocked.record.keyFileUri ?: throw PhvException.KeyFileRequired()
                readKeyFile(Uri.parse(uri))
            } else null
            try {
                c.session.changeMasterPassword(current, new, kdf, kf)
            } finally {
                kf?.wipe()
            }
            c.biometrics.remove(unlocked.record.localId)   // the old device copy wraps a retired key
            c.pins.remove(unlocked.record.localId)
            val hadCodes = c.recovery.remaining(unlocked.record.localId) > 0
            if (hadCodes) {
                // New DEK: the old backup codes are dead. Replace them now so the user is never left with codes that fail.
                val fresh = c.session.copyDek()
                try {
                    _backupCodes.value = withContext(Dispatchers.Default) { c.recovery.generate(unlocked.record.localId, unlocked.record.vaultUuid, fresh) }
                } finally {
                    fresh.wipe()
                }
            }
            c.quickGate.recordMasterAuth(unlocked.record.localId)
            quickChanged()
            _message.value = "Master password changed. Biometric and PIN unlock were turned off; enable them again if you use them." + (if (hadCodes) " New backup codes were generated: save them, the old ones no longer work." else "")
        } finally {
            current.wipe()
            new.wipe()
        }
    }

    fun lock() = c.autoLock.lockNow()

    fun removeVault(record: VaultRecord, onDone: () -> Unit) = launchOp(onDone) {
        c.biometrics.remove(record.localId)
        c.pins.remove(record.localId)
        c.recovery.remove(record.localId)
        c.quickGate.remove(record.localId)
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

    private val importFlow = ImportFlow(::describeError)
    /** Running / succeeded / failed state of the current import; shown as a dialog until acknowledged. */
    val importState: StateFlow<ImportState> = importFlow.state

    /**
     * The only import workflow. Every entry point (first-run welcome screen, Settings › Vault management) calls this.
     * Reads the picked document, then VaultSession.importVault validates, decrypts, verifies, stores and registers
     * it as a new vault; nothing is registered unless every step succeeds. The result is reported through
     * [importState] and stays on screen until the user acknowledges it.
     */
    fun importPicked(password: CharArray) {
        val picked = _pendingImport.value
        if (picked == null) {
            password.wipe()
            _message.value = "Choose a .phvault file first."
            return
        }
        viewModelScope.launch {
            try {
                val started = importFlow.run(picked.name) {
                    val bytes = withContext(Dispatchers.IO) { SafIo.read(c.appContext, picked.uri, c.limits.maxFileSize) }
                    val keyPick = _keyFiles.value[KeyFilePurpose.IMPORT]
                    val kf = keyPick?.let { readKeyFile(it.uri) }
                    var source = "PatronHubDevs Vault (.phvault)"
                    var note: String? = null
                    try {
                        if (KdbxDetect.isKdbx(bytes)) {
                            val kdf = withContext(Dispatchers.Default) { KdfCalibration.calibrate(c.limits.maxArgon2MemoryKiB) }
                            val report = c.session.importKdbx(bytes, password, kf, kdf, picked.name, keyPick?.uri?.toString())
                            source = "KeePass ${report.sourceFormat}"
                            note = listOfNotNull(
                                if (report.skippedRecycleBinEntries > 0) "${report.skippedRecycleBinEntries} item(s) in KeePass's recycle bin were not imported." else null,
                                if (report.historyTrimmed > 0) "${report.historyTrimmed} older history version(s) beyond ${com.patronhubdevs.phspm.data.VaultCodec.MAX_HISTORY} per entry were not imported." else null,
                                "The new vault uses the same master password" + (if (kf != null) " and key file." else "."),
                            ).joinToString(" ")
                        } else {
                            c.session.importVault(bytes, password, picked.name, kf, keyPick?.uri?.toString())
                        }
                    } finally {
                        kf?.wipe()
                    }
                    val doc = (session.value as? SessionState.Unlocked)?.document
                        ?: throw IllegalStateException("The vault was imported but could not be opened. It is listed in Settings › Vault management.")
                    (session.value as? SessionState.Unlocked)?.record?.let { c.quickGate.recordMasterAuth(it.localId) }
                    _pendingImport.value = null
                    clearKeyFile(KeyFilePurpose.IMPORT)
                    ImportState.Succeeded(
                        vaultName = doc.name, fileName = picked.name, credentials = doc.entries.size, groups = doc.groups.size,
                        source = source, note = note,
                        keyFile = (session.value as? SessionState.Unlocked)?.record?.requiresKeyFile == true,
                        lastChanged = java.time.Instant.ofEpochMilli(doc.modifiedAt).atZone(java.time.ZoneId.systemDefault())
                            .toLocalDateTime().withNano(0).toString().replace('T', ' '),
                    )
                }
                if (!started) _message.value = "An import is already in progress."
            } finally {
                password.wipe()
            }
        }
    }

    fun acknowledgeImportResult() = importFlow.acknowledge()

    fun clearPendingImport() {
        _pendingImport.value = null
    }

    // ---- key files (KeePass-compatible) ----

    /** Each screen keeps its own key-file choice, so unlocking can never replace the one picked for an import. */
    enum class KeyFilePurpose { CREATE, UNLOCK, IMPORT }

    private val _keyFiles = MutableStateFlow<Map<KeyFilePurpose, PickedFile>>(emptyMap())
    /** Selected key files by purpose. Holds locations only, never key bytes. */
    val keyFiles: StateFlow<Map<KeyFilePurpose, PickedFile>> = _keyFiles.asStateFlow()
    private var keyFileRequestPurpose = KeyFilePurpose.IMPORT

    private fun setKeyFile(purpose: KeyFilePurpose, file: PickedFile?) {
        _keyFiles.value = if (file == null) _keyFiles.value - purpose else _keyFiles.value + (purpose to file)
    }

    fun clearKeyFile(purpose: KeyFilePurpose) = setKeyFile(purpose, null)

    /** Called just before the key-file chooser or creator opens; the result is stored for [purpose]. */
    fun requestKeyFile(purpose: KeyFilePurpose) {
        keyFileRequestPurpose = purpose
    }

    // ---- system screens opened by the app ----

    /** A system picker or settings screen is opening on the user's behalf: not a reason to auto-lock. */
    fun externalTaskStarted() = c.autoLock.onExternalTaskStarted()

    fun externalTaskFinished() = c.autoLock.onExternalTaskFinished()

    /** Preselects the key file remembered for [record] (unlock screen). */
    fun selectRememberedKeyFile(record: VaultRecord?) {
        val uri = record?.takeIf { it.requiresKeyFile }?.keyFileUri?.let { Uri.parse(it) }
        if (uri == null) { setKeyFile(KeyFilePurpose.UNLOCK, null); return }
        viewModelScope.launch {
            val name = withContext(Dispatchers.IO) { SafIo.displayName(c.appContext, uri) }
            setKeyFile(KeyFilePurpose.UNLOCK, PickedFile(uri, name))
        }
    }

    /** Result of "choose key file". The read permission is kept so the file can be used again next time. */
    fun onKeyFilePicked(uri: Uri?) {
        if (uri == null) return
        val purpose = keyFileRequestPurpose
        viewModelScope.launch {
            withContext(Dispatchers.IO) { SafIo.keepReadPermission(c.appContext, uri) }
            val name = withContext(Dispatchers.IO) { SafIo.displayName(c.appContext, uri) }
            setKeyFile(purpose, PickedFile(uri, name))
            Diag.event("keyfile", "picked", "purpose" to purpose, "file" to name)
        }
    }

    /** Result of "create key file": writes a new KeePass XML 2.0 key file there, verifies it and selects it. */
    fun onKeyFileCreated(uri: Uri?) {
        if (uri == null) return
        val purpose = keyFileRequestPurpose
        viewModelScope.launch {
            try {
                withContext(Dispatchers.IO) { SafIo.writeKeyFile(c.appContext, uri) }
                withContext(Dispatchers.IO) { SafIo.keepReadPermission(c.appContext, uri) }
                val name = withContext(Dispatchers.IO) { SafIo.displayName(c.appContext, uri) }
                setKeyFile(purpose, PickedFile(uri, name))
                _message.value = "Key file ${name ?: ""} created. Keep a copy somewhere safe: without it the vault cannot be opened."
            } catch (e: Exception) {
                _message.value = "The key file could not be created: ${describeError(e)}"
            }
        }
    }

    fun keyFilePickerUnavailable() {
        _message.value = "This device has no file picker. A key file cannot be selected."
    }

    private suspend fun readKeyFile(uri: Uri): ByteArray = withContext(Dispatchers.IO) {
        val bytes = try {
            SafIo.read(c.appContext, uri, KeePassKeyFile.MAX_FILE_SIZE.toLong())
        } catch (e: SecurityException) {
            throw KeyFileException("the key file can no longer be read; choose it again")
        } catch (e: java.io.FileNotFoundException) {
            throw KeyFileException("the key file was not found; choose it again")
        }
        try {
            KeePassKeyFile.key(bytes)
        } finally {
            bytes.wipe()
        }
    }

    // ---- KeePass (.kdbx) export ----

    private var pendingKdbxPassword: CharArray? = null
    private var pendingKdbxLocalId: String? = null

    /** Keeps the confirmed master password only until the system "create document" screen returns. */
    fun beginKdbxExport(localId: String, password: CharArray) {
        pendingKdbxPassword?.wipe()
        pendingKdbxPassword = password
        pendingKdbxLocalId = localId
    }

    fun kdbxExportUnavailable() {
        pendingKdbxPassword?.wipe(); pendingKdbxPassword = null; pendingKdbxLocalId = null
        _message.value = "This device has no file picker that can create documents. Nothing was exported."
    }

    fun finishKdbxExport(uri: Uri?) {
        val password = pendingKdbxPassword
        val localId = pendingKdbxLocalId
        pendingKdbxPassword = null
        pendingKdbxLocalId = null
        if (uri == null || password == null || localId == null) {
            password?.wipe()
            if (uri != null) viewModelScope.launch { withContext(Dispatchers.IO) { SafIo.discard(c.appContext, uri) } }
            return
        }
        _busy.value = true
        c.scope.launch {
            var kf: ByteArray? = null
            try {
                val record = c.registry.get(localId) ?: throw VaultLockedException()
                if (record.requiresKeyFile) {
                    val keyUri = record.keyFileUri ?: throw PhvException.KeyFileRequired()
                    kf = readKeyFile(Uri.parse(keyUri))
                }
                val name = withContext(Dispatchers.IO) { SafIo.displayName(c.appContext, uri) }
                val kdf = withContext(Dispatchers.Default) { KdfCalibration.calibrate(c.limits.maxArgon2MemoryKiB) }
                val report = c.session.exportKdbx(localId, password, kf, kdf, SafIo.target(c.appContext, uri), name)
                _message.value = "Exported ${name ?: "the KeePass database"} (KDBX 4.0) with ${report.entries} credential(s), read back and decrypted to confirm. " +
                    "It opens in KeePass with this vault's master password" + (if (kf != null) " and key file." else ".")
            } catch (e: Throwable) {
                if (e is kotlinx.coroutines.CancellationException) throw e
                if (e !is ExportFailedException) withContext(Dispatchers.IO) { SafIo.discard(c.appContext, uri) }
                _message.value = describeError(e)
            } finally {
                password.wipe()
                kf?.wipe()
                _busy.value = false
            }
        }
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
