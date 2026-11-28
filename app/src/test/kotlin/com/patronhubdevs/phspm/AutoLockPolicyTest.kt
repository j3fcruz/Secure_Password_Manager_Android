package com.patronhubdevs.phspm

import com.patronhubdevs.phspm.security.AutoLockPolicy
import com.patronhubdevs.phspm.security.AutoLockPolicy.Reason
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * Regression tests for "after choosing a KeePass file or key file the app returns to the login screen":
 * opening the system file picker counted as leaving the app, so auto-lock fired and the lock handler sent the
 * user back to the unlock screen.
 */
class AutoLockPolicyTest {
    private var now = 0L
    private fun policy() = AutoLockPolicy { now }.also { it.onActivityStarted() }

    @Test fun pickerDoesNotLockWithLockWhenLeavingApp() {
        val p = policy()
        p.onExternalTaskStarted()
        assertNull("opening the picker is not leaving the app", p.onActivityStopped(timeoutSeconds = 0))
        now += 90_000
        assertNull(p.check(unlocked = true, timeoutSeconds = 0))
        p.onExternalTaskFinished(); p.onActivityStarted()
        assertNull(p.check(unlocked = true, timeoutSeconds = 0))
    }

    @Test fun pickerDoesNotLockWhenBrowsingLongerThanTheInactivityTimeout() {
        val p = policy()
        p.onExternalTaskStarted(); p.onActivityStopped(60)
        now += 3 * 60_000                                            // three minutes in the file picker
        assertNull(p.check(true, 60))
        p.onExternalTaskFinished(); p.onActivityStarted()
        assertNull("the result arriving counts as activity", p.check(true, 60))
        now += 60_000
        assertEquals(Reason.INACTIVITY, p.check(true, 60))           // normal timeout applies again afterwards
    }

    @Test fun aForgottenPickerStillLocksAfterTheGracePeriod() {
        val p = policy()
        p.onExternalTaskStarted(); p.onActivityStopped(30)
        now += AutoLockPolicy.EXTERNAL_GRACE_MS
        assertEquals(Reason.EXTERNAL_TASK_TOO_LONG, p.check(true, 30))
        // A configured timeout longer than the grace period is respected.
        val q = policy(); q.onExternalTaskStarted(); now += AutoLockPolicy.EXTERNAL_GRACE_MS
        assertNull(q.check(true, 900))
    }

    @Test fun reallyLeavingTheAppStillLocks() {
        val p = policy()
        assertEquals(Reason.LEFT_APP, p.onActivityStopped(0))
        val q = policy(); q.onActivityStopped(60)
        now += 61_000
        assertEquals(Reason.INACTIVITY, q.check(true, 60))
        assertNull(q.check(false, 60))
    }

    @Test fun everySystemScreenTheAppOpensIsMarkedAsAnExternalTask() {
        val root = listOf(File("src/main/kotlin"), File("app/src/main/kotlin")).first { it.isDirectory }
        val sources = root.walkTopDown().filter { it.extension == "kt" }.map { it.readText() }.joinToString("\n")
        val launchers = Regex("rememberLauncherForActivityResult\\(").findAll(sources).count()
        val finished = Regex("rememberLauncherForActivityResult\\([^{]*\\{[^}]*?(externalTaskFinished\\(\\)|onExternalFinished\\(\\))", RegexOption.DOT_MATCHES_ALL)
            .findAll(sources).count()
        assertEquals("every result callback ends the external task", launchers, finished)
        assertTrue(Regex("\\.launch\\(").findAll(sources.substringAfter("val pickImportFile")).count() > 0)
    }
}
