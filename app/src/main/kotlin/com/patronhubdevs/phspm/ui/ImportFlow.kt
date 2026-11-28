package com.patronhubdevs.phspm.ui

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/** What the user is told about an import. Text is ready to show; it never contains secrets. */
sealed interface ImportState {
    data object Idle : ImportState
    data class Running(val fileName: String?) : ImportState
    data class Succeeded(
        val vaultName: String,
        val fileName: String?,
        val credentials: Int,
        val groups: Int,
        val lastChanged: String,
        /** "PatronHubDevs Vault (.phvault)" or "KeePass KDBX 4.0" etc. */
        val source: String = "",
        val note: String? = null,
        val keyFile: Boolean = false,
    ) : ImportState
    data class Failed(val fileName: String?, val reason: String) : ImportState
}

/**
 * Drives one import from start to an explicit, acknowledged result. The outcome stays in [state] until the user
 * dismisses it with [acknowledge], so it cannot be lost to navigation, recomposition or a short-lived message.
 */
class ImportFlow(private val describe: (Throwable) -> String) {
    private val _state = MutableStateFlow<ImportState>(ImportState.Idle)
    val state: StateFlow<ImportState> = _state.asStateFlow()

    /**
     * Runs [work] (which must return the imported vault's summary). Returns false, without running anything, when
     * another import is in progress or an earlier result has not been acknowledged.
     */
    suspend fun run(fileName: String?, work: suspend () -> ImportState.Succeeded): Boolean {
        if (_state.value != ImportState.Idle) return false
        _state.value = ImportState.Running(fileName)
        _state.value = try {
            work()
        } catch (e: Throwable) {
            if (e is kotlinx.coroutines.CancellationException) {
                _state.value = ImportState.Idle
                throw e
            }
            ImportState.Failed(fileName, describe(e))
        }
        return true
    }

    fun acknowledge() {
        if (_state.value !is ImportState.Running) _state.value = ImportState.Idle
    }
}
