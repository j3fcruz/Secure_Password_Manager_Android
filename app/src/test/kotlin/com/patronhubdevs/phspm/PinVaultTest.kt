package com.patronhubdevs.phspm

import com.patronhubdevs.phspm.security.DeviceKeyWrapper
import com.patronhubdevs.phspm.security.PinInvalidException
import com.patronhubdevs.phspm.security.PinLockedException
import com.patronhubdevs.phspm.security.PinPolicy
import com.patronhubdevs.phspm.security.PinVault
import com.patronhubdevs.phspm.security.PinWipedException
import com.patronhubdevs.phspm.security.QuickUnlockGate
import com.patronhubdevs.phv.crypto.AesGcm
import com.patronhubdevs.phv.crypto.SystemRandom
import java.io.File
import java.security.GeneralSecurityException
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

/** Software stand-in for the Android Keystore wrapping key. */
private class SoftWrapper : DeviceKeyWrapper {
    val keys = HashMap<String, ByteArray>()
    override fun wrap(localId: String, plaintext: ByteArray, aad: ByteArray): ByteArray {
        val key = keys.getOrPut(localId) { SystemRandom.bytes(32) }
        val nonce = SystemRandom.bytes(12)
        return nonce + AesGcm.seal(key, nonce, aad, plaintext)
    }
    override fun unwrap(localId: String, blob: ByteArray, aad: ByteArray): ByteArray {
        val key = keys[localId] ?: throw GeneralSecurityException("device key missing")
        try { return AesGcm.open(key, blob.copyOfRange(0, 12), aad, blob.copyOfRange(12, blob.size)) }
        catch (e: Exception) { throw GeneralSecurityException(e) }
    }
    override fun delete(localId: String) { keys.remove(localId) }
}

class PinVaultTest {
    private val dir = java.nio.file.Files.createTempDirectory("pinvault").toFile()
    private var now = 1_000_000L
    private val wrapper = SoftWrapper()
    private fun vault() = PinVault(File(dir, "pin"), wrapper, clock = { now })
    private val dek = ByteArray(32) { (it * 7 + 1).toByte() }
    private val good = "482915".toCharArray()
    private val bad = "739104".toCharArray()

    @After fun cleanup() { dir.deleteRecursively() }

    private fun enrolled(): PinVault = vault().also { it.enroll("L1", "U1", good, dek) }

    // ---- policy ----

    @Test fun pinMustBeSixNonTrivialDigits() {
        assertNull(PinPolicy.validate("482915".toCharArray()))
        for (p in listOf("12345", "1234567", "12a456", "", "000000", "111111", "123456", "654321", "345678", "121212", "123123", "482482"))
            assertNotNull("should reject $p", PinPolicy.validate(p.toCharArray()))
    }

    @Test fun lockoutSchedule() {
        assertEquals(0, PinPolicy.lockoutMillis(2))
        assertEquals(30_000, PinPolicy.lockoutMillis(3))
        assertEquals(60_000, PinPolicy.lockoutMillis(4))
        assertEquals(10_000, PinPolicy.remainingLockMs(3, 0, 20_000))
        assertEquals(0, PinPolicy.remainingLockMs(3, 0, 30_000))
        assertEquals(30_000, PinPolicy.remainingLockMs(3, 100, 50)) // clock moved backwards
    }

    @Test fun masterPasswordIsRequiredAfterAgeRebootOrClockRollback() {
        val day = 24L * 60 * 60 * 1000
        assertFalse(PinPolicy.masterPasswordRequired(0, 5, 13 * day, 5))
        assertTrue(PinPolicy.masterPasswordRequired(0, 5, 15 * day, 5))
        assertTrue(PinPolicy.masterPasswordRequired(0, 5, day, 6))
        assertFalse(PinPolicy.masterPasswordRequired(0, -1, day, 6))   // boot count unavailable: ignore
        assertTrue(PinPolicy.masterPasswordRequired(100, 5, 50, 5))
    }

    // ---- vault ----

    @Test fun correctPinReturnsTheDek() {
        assertArrayEquals(dek, enrolled().unlock("L1", "U1", good))
    }

    @Test fun storedBlobDoesNotContainThePlainDekOrPin() {
        enrolled()
        val bytes = File(dir, "pin/L1.pin").readBytes()
        assertFalse(String(bytes, Charsets.ISO_8859_1).contains(String(dek, Charsets.ISO_8859_1)))
        assertFalse(String(bytes, Charsets.ISO_8859_1).contains("482915"))
    }

    @Test fun wrongPinIsCountedAndSurvivesRestart() {
        enrolled()
        try { vault().unlock("L1", "U1", bad); fail() } catch (e: PinInvalidException) { assertEquals(4, e.attemptsLeft) }
        // a brand-new instance (process restart) still knows about the failure
        try { vault().unlock("L1", "U1", bad); fail() } catch (e: PinInvalidException) { assertEquals(3, e.attemptsLeft) }
    }

    @Test fun thirdMissLocksEvenForTheCorrectPinUntilTheDelayPasses() {
        val v = enrolled()
        repeat(3) { try { v.unlock("L1", "U1", bad); fail() } catch (e: PinInvalidException) { } }
        try { v.unlock("L1", "U1", good); fail() } catch (e: PinLockedException) { assertEquals(30_000, e.remainingMs) }
        now += 30_001
        assertArrayEquals(dek, v.unlock("L1", "U1", good))
        assertEquals(0, v.remainingLockMs("L1"))      // success resets the counter
    }

    @Test fun fifthMissDestroysThePinForGood() {
        val v = enrolled()
        repeat(4) { try { v.unlock("L1", "U1", bad); fail() } catch (e: PinInvalidException) { } catch (e: PinLockedException) { } ; now += 61_000 }
        try { v.unlock("L1", "U1", bad); fail() } catch (e: PinWipedException) { }
        assertFalse(v.isEnrolled("L1"))
        assertTrue(wrapper.keys.isEmpty())
        try { v.unlock("L1", "U1", good); fail("correct PIN must not work after wipe") } catch (e: PinWipedException) { }
    }

    @Test fun lostDeviceKeyWipesTheEnrollment() {
        val v = enrolled()
        wrapper.keys.clear()
        try { v.unlock("L1", "U1", good); fail() } catch (e: PinWipedException) { }
        assertFalse(v.isEnrolled("L1"))
    }

    @Test fun blobIsBoundToVaultIdentity() {
        val v = enrolled()
        try { v.unlock("L1", "OTHER-UUID", good); fail() } catch (e: PinWipedException) { }
    }

    @Test fun enrollRejectsWeakPins() {
        try { vault().enroll("L1", "U1", "111111".toCharArray(), dek); fail() } catch (e: IllegalArgumentException) { }
        assertFalse(vault().isEnrolled("L1"))
    }

    @Test fun removeDeletesEverything() {
        val v = enrolled(); v.remove("L1")
        assertFalse(v.isEnrolled("L1")); assertTrue(wrapper.keys.isEmpty())
    }

    // ---- gate ----

    @Test fun gateForcesMasterPasswordAfterRebootAndRelaxesOnceTypedAgain() {
        var boot = 10
        val g = QuickUnlockGate(File(dir, "gate"), clock = { now }, bootCount = { boot })
        g.recordMasterAuth("L1")
        assertFalse(g.masterPasswordRequired("L1"))
        boot = 11
        assertTrue(g.masterPasswordRequired("L1"))
        g.recordMasterAuth("L1")
        assertFalse(g.masterPasswordRequired("L1"))
        now += 15L * 24 * 60 * 60 * 1000
        assertTrue(g.masterPasswordRequired("L1"))
    }

    @Test fun gateStartsTheClockForLegacyEnrollments() {
        val g = QuickUnlockGate(File(dir, "gate2"), clock = { now })
        assertFalse(g.masterPasswordRequired("legacy"))
    }
}

/** Source-level guards for the first-run quick-unlock flow and the locked login screen. */
class QuickUnlockFlowSourceTest {
    private val root = listOf(File("src/main/kotlin"), File("app/src/main/kotlin")).first { it.isDirectory }
    private fun src(name: String) = root.walkTopDown().first { it.name == name }.readText()

    @Test fun loginScreenOffersNoWayToCreateAVault() {
        val s = src("LoginScreens.kt")
        val unlock = s.substring(s.indexOf("fun UnlockScreen"), s.indexOf("fun ForgotPasswordScreen"))
        assertFalse(unlock.contains("New vault"))
        assertFalse(unlock.contains("onCreate"))
        assertFalse(src("PhspmRoot.kt").substringAfter("else -> UnlockScreen(").substringBefore("onForgot").contains("CREATE_VAULT"))
    }

    @Test fun newVaultGoesThroughQuickUnlockSetupBeforeTheDashboard() {
        val r = src("PhspmRoot.kt")
        assertTrue(r.contains("onCreated = { nav.toQuickSetup() }"))
        assertTrue(r.contains("composable(Routes.QUICK_SETUP)"))
    }

    @Test fun pinIsNeverStoredOrLoggedByTheUi() {
        for (name in listOf("QuickUnlockScreens.kt", "MainViewModel.kt", "PinVault.kt")) {
            val t = src(name)
            assertFalse("$name logs", t.contains("Log.") || t.contains("Diag.event(\"pin"))
            assertFalse("$name persists the PIN in settings", t.contains("updateSettings") && t.contains("pin ="))
        }
    }
}
