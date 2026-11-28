package com.patronhubdevs.phspm

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * Source-level guards for the import consolidation. They do not exercise the UI; they make sure the structure that
 * fixes the defect cannot quietly come back: one picker owned at activity lifetime, one import workflow, and import
 * reachable only from Settings › Vault management and the first-run welcome screen.
 */
class ImportEntryPointTest {
    private val sources: Map<String, String> by lazy {
        val root = listOf(File("src/main/kotlin"), File("app/src/main/kotlin")).first { it.isDirectory }
        root.walkTopDown().filter { it.extension == "kt" }.associate { it.name to it.readText() }
    }
    private fun count(text: String, needle: String) = text.windowed(needle.length) { it }.count { it == needle }
    private fun total(needle: String) = sources.values.sumOf { count(it.toString(), needle) }

    @Test fun documentPickersAreOwnedOnlyByTheActivityLevelComposable() {
        // One picker for the vault file to import and one for key files, both in PhspmRoot.
        assertEquals("2 vault pickers in PhspmRoot + 1 release-manifest picker in About", 3, total("ActivityResultContracts.OpenDocument()"))
        assertEquals(1, count(sources.getValue("ManifestImportSection.kt"), "ActivityResultContracts.OpenDocument()"))
        assertEquals(2, count(sources.getValue("PhspmRoot.kt"), "ActivityResultContracts.OpenDocument()"))
        assertEquals(1, total("rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument") - count(sources.getValue("PhspmRoot.kt"), "rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument"))
    }

    @Test fun importIsReachableOnlyFromSettingsAndFirstRun() {
        assertFalse("Tools / dashboard must not offer import", sources.getValue("VaultScreens.kt").contains("Routes.IMPORT"))
        assertFalse("the unlock screen (vaults exist) must not offer import", sources.getValue("OnboardingScreens.kt").contains("Routes.IMPORT"))
        assertEquals(1, count(sources.getValue("ToolScreens.kt"), "nav.navigate(Routes.IMPORT)"))   // Settings › Vault management
        val root = sources.getValue("PhspmRoot.kt")
        assertEquals(1, count(root, "nav.navigate(Routes.IMPORT)"))                               // WelcomeScreen only
        val welcome = root.substring(root.indexOf("list.isEmpty() -> WelcomeScreen"), root.indexOf("else -> UnlockScreen"))
        assertTrue(welcome.contains("nav.navigate(Routes.IMPORT)"))
    }

    @Test fun everyEntryPointUsesTheSameImportWorkflow() {
        assertEquals("one UI call site of the shared workflow", 1, total("viewModel.importPicked("))
        assertEquals("one call into the session import", 1, total("c.session.importVault("))
        // No cryptography or persistence in screens.
        for ((name, text) in sources.filter { it.key.endsWith("Screens.kt") || it.key == "PhspmRoot.kt" }) {
            for (forbidden in listOf("PhvReader", "PhvWriter", "VaultCodec", "registry.", "VaultFileStore", "KdbxConverter", "KeePassKeyFile")) {
                assertFalse("$name uses $forbidden", text.contains(forbidden))
            }
        }
    }
}
