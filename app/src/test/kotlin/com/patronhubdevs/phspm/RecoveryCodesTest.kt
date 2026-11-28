package com.patronhubdevs.phspm

import com.patronhubdevs.phspm.security.RecoveryCodeInvalidException
import com.patronhubdevs.phspm.security.RecoveryCodes
import com.patronhubdevs.phspm.security.RecoveryNotSetUpException
import java.io.File
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

class RecoveryCodesTest {
    private val dir = java.nio.file.Files.createTempDirectory("recovery").toFile()
    private val rc = RecoveryCodes(dir)
    private val dek = ByteArray(32) { (it * 5 + 3).toByte() }

    @After fun cleanup() { dir.deleteRecursively() }

    @Test fun generatesTenDistinctFormattedCodes() {
        val codes = rc.generate("L1", "U1", dek)
        assertEquals(10, codes.size)
        assertEquals(10, codes.toSet().size)
        assertEquals(10, rc.remaining("L1"))
        for (c in codes) assertTrue(c, c.matches(Regex("[0-9A-HJKMNP-TV-Z]{4}(-[0-9A-HJKMNP-TV-Z]{4}){3}")))
    }

    @Test fun everyCodeRecoversTheDek() {
        for (c in rc.generate("L1", "U1", dek)) assertArrayEquals(dek, rc.recover("L1", "U1", c))
    }

    @Test fun inputIsForgivingAboutCaseDashesAndLookAlikes() {
        val c = rc.generate("L1", "U1", dek)[3]
        assertArrayEquals(dek, rc.recover("L1", "U1", c.lowercase()))
        assertArrayEquals(dek, rc.recover("L1", "U1", c.replace("-", " ")))
        assertEquals("0123456789ABCDEF".take(16), RecoveryCodes.normalize("O123-4567-89ab-cdef"))
        assertEquals("1111111111111111", RecoveryCodes.normalize("iIlL iIlL iIlL iIlL"))
        assertNull(RecoveryCodes.normalize("too-short"))
        assertNull(RecoveryCodes.normalize("UUUU-UUUU-UUUU-UUUU"))
    }

    @Test fun wrongCodeIsRejectedAndDoesNotBurnAnything() {
        val codes = rc.generate("L1", "U1", dek)
        try { rc.recover("L1", "U1", "AAAA-BBBB-CCCC-DDDD"); fail() } catch (e: RecoveryCodeInvalidException) { }
        assertEquals(10, rc.remaining("L1"))
        assertArrayEquals(dek, rc.recover("L1", "U1", codes[0]))
    }

    @Test fun codesAreBoundToTheVault() {
        val codes = rc.generate("L1", "U1", dek)
        try { rc.recover("L1", "OTHER", codes[0]); fail() } catch (e: RecoveryCodeInvalidException) { }
        rc.generate("L2", "U2", ByteArray(32) { 9 })
        try { rc.recover("L2", "U2", codes[0]); fail() } catch (e: RecoveryCodeInvalidException) { }
    }

    @Test fun regeneratingRetiresTheOldSet() {
        val old = rc.generate("L1", "U1", dek)
        val fresh = rc.generate("L1", "U1", dek)
        assertTrue(old.intersect(fresh.toSet()).isEmpty())
        try { rc.recover("L1", "U1", old[0]); fail() } catch (e: RecoveryCodeInvalidException) { }
        assertArrayEquals(dek, rc.recover("L1", "U1", fresh[0]))
    }

    @Test fun stored_file_contains_neither_dek_nor_codes() {
        val codes = rc.generate("L1", "U1", dek)
        val text = String(File(dir, "L1.rec").readBytes(), Charsets.ISO_8859_1)
        assertFalse(text.contains(String(dek, Charsets.ISO_8859_1)))
        for (c in codes) assertFalse(text.contains(c.replace("-", "")))
    }

    @Test fun missingOrRemovedSetReportsNotSetUp() {
        try { rc.recover("none", "U", "AAAA-BBBB-CCCC-DDDD"); fail() } catch (e: RecoveryNotSetUpException) { }
        rc.generate("L1", "U1", dek); rc.remove("L1")
        assertEquals(0, rc.remaining("L1"))
        try { rc.recover("L1", "U1", "AAAA-BBBB-CCCC-DDDD"); fail() } catch (e: RecoveryNotSetUpException) { }
    }

    @Test fun codesHaveFullEntropyDistribution() {
        val all = (1..20).flatMap { rc.generate("L$it", "U", dek) }.joinToString("").replace("-", "")
        assertTrue(all.toSet().size >= 28)           // 32-symbol alphabet, 3200 samples
        assertNotEquals(all.substring(0, 16), all.substring(16, 32))
    }
}

/** Source guards: login redesign, recovery UI wiring. */
class LoginScreenSourceTest {
    private val root = listOf(File("src/main/kotlin"), File("app/src/main/kotlin")).first { it.isDirectory }
    private fun src(name: String) = root.walkTopDown().first { it.name == name }.readText()

    @Test fun loginScreenHasNoVaultCreationAndHasForgotAndBiometricAndBranding() {
        val s = src("LoginScreens.kt")
        val login = s.substring(s.indexOf("fun UnlockScreen"), s.indexOf("fun ForgotPasswordScreen"))
        assertFalse(login.contains("New vault") || login.contains("onCreate"))
        assertTrue(login.contains("Forgot Master Password?"))
        assertTrue(login.contains("Remember vault selection"))
        assertTrue(login.contains("Unlock with Biometrics"))
        assertTrue(login.contains("R.drawable.ic_login_shield"))
        assertTrue(login.contains("Secured by PatronHubDevs IT Services"))
        assertFalse("old P logo/name must not appear", s.contains("PatronHubDevs\"") && s.contains("ic_p_logo"))
    }

    @Test fun forgotFlowIsWiredAndCodesAreShownAboveEverything() {
        val r = src("PhspmRoot.kt")
        assertTrue(r.contains("composable(Routes.RECOVER)"))
        assertTrue(r.contains("onForgot = "))
        assertTrue(r.contains("BackupCodesScreen(viewModel, codes"))
        val vm = src("MainViewModel.kt")
        assertTrue(vm.contains("fun recoverWithBackupCode"))
    }

    @Test fun backupCodesNeverLoggedOrPersistedInSettings() {
        for (n in listOf("LoginScreens.kt", "QuickUnlockScreens.kt", "RecoveryCodes.kt")) {
            val t = src(n)
            assertFalse("$n logs", t.contains("Log.") || t.contains("Diag.event(\"recovery"))
        }
        assertTrue(src("LoginScreens.kt").contains("FLAG_SECURE"))
    }

    @Test fun launcherAndLoginUseTheShieldIcon() {
        val res = listOf(File("src/main/res"), File("app/src/main/res")).first { it.isDirectory }
        assertTrue(File(res, "drawable-nodpi/ic_about_logo.png").isFile)
        assertTrue(File(res, "drawable-xxxhdpi/ic_launcher_foreground.png").isFile)
    }

    @Test fun importedVaultsGoThroughQuickUnlockSetupAndBiometricsAreExplained() {
        val r = src("PhspmRoot.kt")
        val dialogs = r.substring(r.indexOf("ImportStatusDialogs(\n"), r.indexOf("onDismiss = { viewModel.acknowledgeImportResult() }"))
        assertTrue(dialogs.contains("nav.toQuickSetup()"))
        assertFalse(dialogs.contains("nav.toDashboard()"))
        assertTrue(src("ToolScreens.kt").contains("BiometricControls(viewModel, session.record)"))
        assertTrue(src("QuickUnlockScreens.kt").contains("BiometricControls(viewModel, session.record)"))
        assertTrue(src("QuickUnlockScreens.kt").contains("ACTION_BIOMETRIC_ENROLL"))
    }
}
