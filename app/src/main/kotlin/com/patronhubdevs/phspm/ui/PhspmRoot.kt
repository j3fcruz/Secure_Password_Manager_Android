package com.patronhubdevs.phspm.ui

import android.content.ActivityNotFoundException
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Box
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

    fun list(filter: String) = "list/$filter"
    fun details(id: String) = "details/$id"
    fun edit(id: String) = "edit/$id"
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
    val nav = rememberNavController()
    val snackbar = remember { SnackbarHostState() }
    var pendingVaultName by remember { mutableStateOf("") }

    // Registered here, in the composable that lives as long as the activity, and not in the export screen:
    // if the vault locks while the system picker is open the export screen is removed, and a launcher owned by
    // it would drop the result, leaving an empty file at the destination.
    val exportLauncher = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/octet-stream")) { uri ->
        viewModel.finishExport(uri)
    }

    // The import picker is registered here for the same reason. Previously each import screen owned its own
    // launcher: when the vault locked while the picker was open (screen off, inactivity, "lock when leaving the
    // app"), that screen was removed from the back stack and the chosen file was dropped.
    val importLauncher = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        viewModel.onImportFilePicked(uri)
    }
    val pickImportFile = {
        try {
            importLauncher.launch(arrayOf("*/*"))
        } catch (e: ActivityNotFoundException) {
            viewModel.importPickerUnavailable()
        }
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
                                onCreate = { nav.navigate(Routes.CREATE_VAULT) },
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
                        MasterPasswordSetupScreen(viewModel, pendingVaultName, onBack = { nav.popBackStack() }, onCreated = { nav.toDashboard() })
                    }
                    // Reachable from the first-run welcome screen (no vault registered) or from Settings › Vault management.
                    composable(Routes.IMPORT) {
                        if (session is SessionState.Unlocked || vaults?.isEmpty() == true) {
                            ImportVaultScreen(viewModel, onPickFile = pickImportFile, onBack = { nav.popBackStack() }, onImported = { nav.toDashboard() })
                        }
                    }
                    composable(Routes.ABOUT) { AboutScreen(onBack = { nav.popBackStack() }) }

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
                            ExportVaultScreen(viewModel, unlocked, onBack = { nav.popBackStack() }, onExport = { fileName ->
                                viewModel.beginExport(unlocked.record.localId)
                                try {
                                    exportLauncher.launch(fileName)
                                } catch (e: ActivityNotFoundException) {
                                    viewModel.exportUnavailable()
                                }
                            })
                        }
                    }
                    composable(Routes.AUTOFILL) { AutofillSetupScreen(onBack = { nav.popBackStack() }) }
                    composable(Routes.SECURITY) {
                        (session as? SessionState.Unlocked)?.let { SecuritySettingsScreen(viewModel, it, onBack = { nav.popBackStack() }) }
                    }
                    composable(Routes.SETTINGS) {
                        (session as? SessionState.Unlocked)?.let { AppSettingsScreen(viewModel, it, nav) }
                    }
                }
                SnackbarHost(snackbar, Modifier.align(Alignment.BottomCenter).padding(12.dp)) { data -> Snackbar(data) }
            }
        }
    }
}
