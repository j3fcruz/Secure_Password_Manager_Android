package com.patronhubdevs.phspm.ui

import android.content.ActivityNotFoundException
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Snackbar
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Surface
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.navigation.NavHostController
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.rememberNavController
import com.patronhubdevs.phspm.MainViewModel
import com.patronhubdevs.phspm.security.SessionState
import com.patronhubdevs.phspm.ui.screens.AboutScreen
import com.patronhubdevs.phspm.ui.screens.BackupCodesScreen
import com.patronhubdevs.phspm.ui.screens.ForgotPasswordScreen
import com.patronhubdevs.phspm.ui.screens.QuickUnlockSetupScreen
import com.patronhubdevs.phspm.ui.screens.AppSettingsScreen
import com.patronhubdevs.phspm.ui.screens.AutofillSetupScreen
import com.patronhubdevs.phspm.ui.screens.CreateVaultScreen
import com.patronhubdevs.phspm.ui.screens.CredentialDetailsScreen
import com.patronhubdevs.phspm.ui.screens.CredentialListScreen
import com.patronhubdevs.phspm.ui.screens.DashboardScreen
import com.patronhubdevs.phspm.ui.screens.EditCredentialScreen
import com.patronhubdevs.phspm.ui.screens.ExportVaultScreen
import com.patronhubdevs.phspm.ui.screens.GeneratorScreen
import com.patronhubdevs.phspm.ui.screens.GroupsScreen
import com.patronhubdevs.phspm.ui.screens.ImportVaultScreen
import com.patronhubdevs.phspm.ui.screens.MasterPasswordSetupScreen
import com.patronhubdevs.phspm.ui.screens.SearchScreen
import com.patronhubdevs.phspm.ui.screens.SecuritySettingsScreen
import com.patronhubdevs.phspm.ui.screens.UnlockScreen
import com.patronhubdevs.phspm.ui.screens.WelcomeScreen
import com.patronhubdevs.phspm.ui.theme.PhspmTheme

object Routes {
    const val START = "start"
    const val CREATE_VAULT = "create-vault"
    const val MASTER_PASSWORD = "master-password"
    const val IMPORT = "import"
    const val DASHBOARD = "dashboard"
    const val LIST = "list/{filter}"
    const val SEARCH = "search"
    const val DETAILS = "details/{id}"
    const val ADD = "add"
    const val EDIT = "edit/{id}"
    const val GENERATOR = "generator"
    const val GROUPS = "groups"
    const val EXPORT = "export"
    const val AUTOFILL = "autofill"
    const val SECURITY = "security"
    const val SETTINGS = "settings"
    const val ABOUT = "about"
    const val QUICK_SETUP = "quick_setup"
    const val RECOVER = "recover"

    fun list(filter: String) = "list/$filter"
    fun details(id: String) = "details/$id"
    fun edit(id: String) = "edit/$id"
}

/** First run after vault creation: register PIN / biometrics before the vault is used. */
private fun NavHostController.toQuickSetup() = navigate(Routes.QUICK_SETUP) {
    popUpTo(Routes.START) { inclusive = false }
    launchSingleTop = true
}

private fun NavHostController.toDashboard() = navigate(Routes.DASHBOARD) {
    popUpTo(Routes.START) { inclusive = false }
    launchSingleTop = true
}

@Composable
fun PhspmRoot(viewModel: MainViewModel) {
    val settings by viewModel.settings.collectAsState()
    val session by viewModel.session.collectAsState()
    val vaults by viewModel.vaults.collectAsState()
    val message by viewModel.message.collectAsState()
    val importState by viewModel.importState.collectAsState()
    val nav = rememberNavController()
    val snackbar = remember { SnackbarHostState() }
    var pendingVaultName by remember { mutableStateOf("") }
    var pendingRecoverId by remember { mutableStateOf("") }
    val freshBackupCodes by viewModel.freshBackupCodes.collectAsState()

    // Registered here, in the composable that lives as long as the activity, and not in the export screen:
    // if the vault locks while the system picker is open the export screen is removed, and a launcher owned by
    // it would drop the result, leaving an empty file at the destination.
    val exportLauncher = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/octet-stream")) { uri ->
        viewModel.externalTaskFinished()
        viewModel.finishExport(uri)
    }

    // The import picker is registered here for the same reason. Previously each import screen owned its own
    // launcher: when the vault locked while the picker was open (screen off, inactivity, "lock when leaving the
    // app"), that screen was removed from the back stack and the chosen file was dropped.
    val importLauncher = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        viewModel.externalTaskFinished()
        viewModel.onImportFilePicked(uri)
    }
    val pickImportFile = {
        try {
            viewModel.externalTaskStarted()
            importLauncher.launch(arrayOf("*/*"))
        } catch (e: ActivityNotFoundException) {
            viewModel.externalTaskFinished()
            viewModel.importPickerUnavailable()
        }
    }

    // Key files: one chooser and one creator for every screen that needs a key file.
    val keyFileOpenLauncher = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        viewModel.externalTaskFinished()
        viewModel.onKeyFilePicked(uri)
    }
    val keyFileCreateLauncher = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/octet-stream")) { uri ->
        viewModel.externalTaskFinished()
        viewModel.onKeyFileCreated(uri)
    }
    val chooseKeyFile = { purpose: MainViewModel.KeyFilePurpose ->
        viewModel.requestKeyFile(purpose)
        viewModel.externalTaskStarted()
        try { keyFileOpenLauncher.launch(arrayOf("*/*")) } catch (e: ActivityNotFoundException) { viewModel.externalTaskFinished(); viewModel.keyFilePickerUnavailable() }
    }
    val createKeyFile = { purpose: MainViewModel.KeyFilePurpose, suggested: String ->
        viewModel.requestKeyFile(purpose)
        viewModel.externalTaskStarted()
        try { keyFileCreateLauncher.launch(suggested) } catch (e: ActivityNotFoundException) { viewModel.externalTaskFinished(); viewModel.keyFilePickerUnavailable() }
    }
    val kdbxExportLauncher = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/octet-stream")) { uri ->
        viewModel.externalTaskFinished()
        viewModel.finishKdbxExport(uri)
    }

    // Whenever the vault locks, every screen that showed vault content is removed from the back stack.
    val locked = session is SessionState.Locked
    LaunchedEffect(locked) {
        if (locked) nav.popBackStack(Routes.START, inclusive = false)
    }
    LaunchedEffect(message) {
        val text = message
        if (text != null) {
            snackbar.showSnackbar(text)
            viewModel.messageShown()
        }
    }

    PhspmTheme(settings.themeMode) {
        Surface(Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background) {
            Box(Modifier.fillMaxSize()) {
                NavHost(navController = nav, startDestination = Routes.START) {
                    composable(Routes.START) {
                        val list = vaults
                        when {
                            list == null -> Box(Modifier.fillMaxSize())
                            list.isEmpty() -> WelcomeScreen(
                                onCreate = { nav.navigate(Routes.CREATE_VAULT) },
                                onImport = { nav.navigate(Routes.IMPORT) },
                                onAbout = { nav.navigate(Routes.ABOUT) },
                            )
                            else -> UnlockScreen(
                                viewModel = viewModel,
                                vaults = list,
                                onUnlocked = { nav.toDashboard() },
                                onChooseKeyFile = { chooseKeyFile(MainViewModel.KeyFilePurpose.UNLOCK) },
                                onForgot = { id -> pendingRecoverId = id; nav.navigate(Routes.RECOVER) },
                            )
                        }
                    }
                    composable(Routes.CREATE_VAULT) {
                        CreateVaultScreen(
                            onBack = { nav.popBackStack() },
                            onNext = { name -> pendingVaultName = name; nav.navigate(Routes.MASTER_PASSWORD) },
                        )
                    }
                    composable(Routes.MASTER_PASSWORD) {
                        MasterPasswordSetupScreen(
                            viewModel, pendingVaultName, onBack = { nav.popBackStack() }, onCreated = { nav.toQuickSetup() },
                            onChooseKeyFile = { chooseKeyFile(MainViewModel.KeyFilePurpose.CREATE) },
                            onCreateKeyFile = { createKeyFile(MainViewModel.KeyFilePurpose.CREATE, pendingVaultName.ifBlank { "vault" } + ".keyx") },
                        )
                    }
                    // Reachable from the first-run welcome screen (no vault registered) or from Settings › Vault management.
                    // Entry is restricted where it is offered (welcome screen with no vault, Settings while unlocked). There is
                    // deliberately no condition here: a condition on the vault list made this screen vanish halfway through
                    // a first-run import, because the new vault is registered a moment before it is opened.
                    composable(Routes.IMPORT) {
                        ImportVaultScreen(
                            viewModel, onPickFile = pickImportFile, onChooseKeyFile = { chooseKeyFile(MainViewModel.KeyFilePurpose.IMPORT) },
                            onBack = {
                                viewModel.clearPendingImport()
                                viewModel.clearKeyFile(MainViewModel.KeyFilePurpose.IMPORT)
                                nav.popBackStack()
                            },
                        )
                    }
                    composable(Routes.ABOUT) {
                        AboutScreen(
                            onBack = { nav.popBackStack() },
                            onExternalStarted = { viewModel.externalTaskStarted() },
                            onExternalFinished = { viewModel.externalTaskFinished() },
                        )
                    }
                    composable(Routes.RECOVER) {
                        ForgotPasswordScreen(viewModel, pendingRecoverId, onBack = { nav.popBackStack() }, onRecovered = { nav.toDashboard() })
                    }
                    composable(Routes.QUICK_SETUP) {
                        (session as? SessionState.Unlocked)?.let { QuickUnlockSetupScreen(viewModel, it, onDone = { nav.toDashboard() }) }
                    }

                    // Everything below needs an unlocked vault; `unlocked` is null for the instant before the pop.
                    composable(Routes.DASHBOARD) {
                        (session as? SessionState.Unlocked)?.let { DashboardScreen(viewModel, it, nav) }
                    }
                    composable(Routes.LIST) { entry ->
                        val filter = entry.arguments?.getString("filter") ?: "all"
                        (session as? SessionState.Unlocked)?.let { CredentialListScreen(viewModel, it, filter, nav) }
                    }
                    composable(Routes.SEARCH) {
                        (session as? SessionState.Unlocked)?.let { SearchScreen(it, nav) }
                    }
                    composable(Routes.DETAILS) { entry ->
                        val id = entry.arguments?.getString("id") ?: ""
                        (session as? SessionState.Unlocked)?.let { CredentialDetailsScreen(viewModel, it, id, nav) }
                    }
                    composable(Routes.ADD) {
                        (session as? SessionState.Unlocked)?.let { EditCredentialScreen(viewModel, it, null, nav) }
                    }
                    composable(Routes.EDIT) { entry ->
                        val id = entry.arguments?.getString("id")
                        (session as? SessionState.Unlocked)?.let { EditCredentialScreen(viewModel, it, id, nav) }
                    }
                    composable(Routes.GENERATOR) { GeneratorScreen(viewModel, onBack = { nav.popBackStack() }) }
                    composable(Routes.GROUPS) {
                        (session as? SessionState.Unlocked)?.let { GroupsScreen(viewModel, it, nav) }
                    }
                    composable(Routes.EXPORT) {
                        (session as? SessionState.Unlocked)?.let { unlocked ->
                            ExportVaultScreen(viewModel, unlocked, onBack = { nav.popBackStack() }, onExportKdbx = { fileName, password ->
                                viewModel.beginKdbxExport(unlocked.record.localId, password)
                                viewModel.externalTaskStarted()
                                try {
                                    kdbxExportLauncher.launch(fileName)
                                } catch (e: ActivityNotFoundException) {
                                    viewModel.externalTaskFinished()
                                    viewModel.kdbxExportUnavailable()
                                }
                            }, onExport = { fileName ->
                                viewModel.beginExport(unlocked.record.localId)
                                viewModel.externalTaskStarted()
                                try {
                                    exportLauncher.launch(fileName)
                                } catch (e: ActivityNotFoundException) {
                                    viewModel.externalTaskFinished()
                                    viewModel.exportUnavailable()
                                }
                            })
                        }
                    }
                    composable(Routes.AUTOFILL) { AutofillSetupScreen(
                            onBack = { nav.popBackStack() },
                            onExternalStarted = { viewModel.externalTaskStarted() },
                            onExternalFinished = { viewModel.externalTaskFinished() },
                        ) }
                    composable(Routes.SECURITY) {
                        (session as? SessionState.Unlocked)?.let { SecuritySettingsScreen(viewModel, it, onBack = { nav.popBackStack() }) }
                    }
                    composable(Routes.SETTINGS) {
                        (session as? SessionState.Unlocked)?.let { AppSettingsScreen(viewModel, it, nav) }
                    }
                }
                ImportStatusDialogs(
                    state = importState,
                    onOpenVault = {
                        viewModel.acknowledgeImportResult()
                        nav.toQuickSetup()    // imported vaults get the same biometric / PIN / backup-code setup as new ones
                    },
                    onDismiss = { viewModel.acknowledgeImportResult() },
                )
                // Fresh backup codes are shown above everything, exactly once, until the user confirms they saved them.
                freshBackupCodes?.let { codes -> BackupCodesScreen(viewModel, codes, onDone = { viewModel.dismissBackupCodes() }) }
                SnackbarHost(snackbar, Modifier.align(Alignment.BottomCenter).padding(12.dp)) { data -> Snackbar(data) }
            }
        }
    }
}

/**
 * Progress and result of an import, shown above every screen. The result stays until the user responds; the app
 * only moves to the imported vault when the user chooses "Open vault".
 */
@Composable
private fun ImportStatusDialogs(state: ImportState, onOpenVault: () -> Unit, onDismiss: () -> Unit) {
    when (state) {
        ImportState.Idle -> Unit
        is ImportState.Running -> AlertDialog(
            onDismissRequest = {},
            icon = { CircularProgressIndicator() },
            title = { Text("Importing vault") },
            text = { Text("Verifying and decrypting ${state.fileName ?: "the selected file"}. Nothing is added to this device until every check has passed.") },
            confirmButton = {},
        )
        is ImportState.Succeeded -> AlertDialog(
            onDismissRequest = {},
            icon = { Icon(Icons.Filled.CheckCircle, contentDescription = null, tint = MaterialTheme.colorScheme.tertiary) },
            title = { Text("Vault imported") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text("\"${state.vaultName}\" was verified and added as a new vault on this device.")
                    if (state.source.isNotEmpty()) Text("Source: ${state.source}")
                    Text("Credentials: ${state.credentials}", fontWeight = FontWeight.SemiBold)
                    Text("Groups: ${state.groups}")
                    Text("Last changed: ${state.lastChanged}")
                    Text(if (state.keyFile) "Unlock: master password + key file" else "Unlock: master password")
                    state.fileName?.let { Text("File: $it", style = MaterialTheme.typography.bodySmall) }
                    state.note?.let { Text(it, style = MaterialTheme.typography.bodySmall) }
                    if (state.credentials == 0) {
                        Text("This vault contains no credentials.", color = MaterialTheme.colorScheme.error)
                    }
                }
            },
            confirmButton = { Button(onClick = onOpenVault) { Text("Open vault") } },
        )
        is ImportState.Failed -> AlertDialog(
            onDismissRequest = onDismiss,
            icon = { Icon(Icons.Filled.Warning, contentDescription = null, tint = MaterialTheme.colorScheme.error) },
            title = { Text("Import failed") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text(state.reason)
                    state.fileName?.let { Text("File: $it", style = MaterialTheme.typography.bodySmall) }
                    Text("Nothing was added to this device. Your existing vaults were not changed.", style = MaterialTheme.typography.bodySmall)
                }
            },
            confirmButton = { TextButton(onClick = onDismiss) { Text("OK") } },
        )
    }
}
