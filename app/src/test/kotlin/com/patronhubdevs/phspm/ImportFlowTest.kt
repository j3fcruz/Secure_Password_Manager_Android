package com.patronhubdevs.phspm

import com.patronhubdevs.phspm.ui.ImportFlow
import com.patronhubdevs.phspm.ui.ImportState
import com.patronhubdevs.phv.format.PhvException
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/** The import result must always reach the user and stay until acknowledged. */
class ImportFlowTest {
    private val ok = ImportState.Succeeded("My vault", "backup.phvault", 3, 1, "2026-11-17 10:00:00")
    private fun flow() = ImportFlow { e -> "described: ${e.javaClass.simpleName}" }

    @Test fun successIsReportedAndStaysUntilAcknowledged() = runTest {
        val f = flow()
        var seenWhileRunning: ImportState? = null
        assertTrue(f.run("backup.phvault") { seenWhileRunning = f.state.value; ok })
        assertEquals(ImportState.Running("backup.phvault"), seenWhileRunning)
        assertEquals(ok, f.state.value)
        assertEquals(3, (f.state.value as ImportState.Succeeded).credentials)
        f.acknowledge()
        assertEquals(ImportState.Idle, f.state.value)
    }

    @Test fun failureIsReportedWithAReason() = runTest {
        val f = flow()
        assertTrue(f.run("backup.phvault") { throw PhvException.WrongPasswordOrCorruptKeySlot() })
        assertEquals(ImportState.Failed("backup.phvault", "described: WrongPasswordOrCorruptKeySlot"), f.state.value)
        f.acknowledge()
        assertEquals(ImportState.Idle, f.state.value)
    }

    @Test fun anUnacknowledgedResultIsNeverOverwrittenSilently() = runTest {
        val f = flow()
        f.run("a.phvault") { ok }
        var ranSecond = false
        assertFalse(f.run("b.phvault") { ranSecond = true; ok })
        assertFalse(ranSecond)
        assertEquals(ok, f.state.value)
    }
}

/** Source-level guards for the first-run import redirect. */
class ImportResultUiTest {
    private val root = listOf(File("src/main/kotlin"), File("app/src/main/kotlin")).first { it.isDirectory }
    private fun src(name: String) = root.walkTopDown().first { it.name == name }.readText()

    @Test fun importRouteHasNoConditionThatCanRemoveItMidImport() {
        val r = src("PhspmRoot.kt")
        val block = r.substring(r.indexOf("composable(Routes.IMPORT)"), r.indexOf("composable(Routes.ABOUT)"))
        assertFalse(block.contains("vaults"))
        assertFalse(block.contains("session is"))
    }

    @Test fun resultIsShownAsADialogAndNavigationWaitsForTheUser() {
        val r = src("PhspmRoot.kt")
        assertTrue(r.contains("ImportStatusDialogs("))
        assertTrue(r.contains("\"Vault imported\"") && r.contains("\"Import failed\"") && r.contains("\"Importing vault\""))
        val screen = src("ToolScreens.kt")
        val importScreen = screen.substring(screen.indexOf("fun ImportVaultScreen"), screen.indexOf("fun ExportVaultScreen"))
        assertFalse("the import screen must not navigate on completion", importScreen.contains("nav.") || importScreen.contains("onImported"))
    }
}

class KeyFileSlotsTest {
    private val root = listOf(File("src/main/kotlin"), File("app/src/main/kotlin")).first { it.isDirectory }
    private fun src(name: String) = root.walkTopDown().first { it.name == name }.readText()

    @Test fun eachScreenUsesItsOwnKeyFileSelection() {
        val vm = src("MainViewModel.kt")
        assertTrue(vm.contains("enum class KeyFilePurpose { CREATE, UNLOCK, IMPORT }"))
        assertFalse("no single shared key-file slot", vm.contains("_keyFile.value"))
        // The unlock screen's preselection writes only the UNLOCK slot.
        val remembered = vm.substring(vm.indexOf("fun selectRememberedKeyFile"), vm.indexOf("fun onKeyFilePicked"))
        assertFalse(remembered.contains("KeyFilePurpose.IMPORT") || remembered.contains("KeyFilePurpose.CREATE"))
        assertTrue(src("ToolScreens.kt").contains("keyFiles[MainViewModel.KeyFilePurpose.IMPORT]"))
        assertTrue(src("LoginScreens.kt").contains("keyFiles[MainViewModel.KeyFilePurpose.UNLOCK]"))   // unlock screen lives in LoginScreens.kt
    }
}
