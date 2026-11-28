package com.patronhubdevs.phspm

import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/** Source guards for the autofill audit fixes (UI/Android types cannot run on the JVM). */
class AutofillSourceTest {
    private fun src(name: String): String {
        val root = listOf(File("src/main/kotlin"), File("app/src/main/kotlin")).first { it.isDirectory }
        return root.walkTopDown().first { it.name == name }.readText()
    }

    @Test fun rememberAppIsSavedBeforeTheResultIsReturned() {
        val deliver = src("AutofillAuthActivity.kt").substringAfter("private fun deliver").substringBefore("override fun onStart")
        val launch = deliver.indexOf("container.scope.launch")
        val mutate = deliver.indexOf("session.mutate")
        val lastFinish = deliver.lastIndexOf("finish()")
        assertTrue(launch in 0 until mutate)
        assertTrue("result must be returned after the write", mutate < lastFinish && lastFinish > launch)
    }

    @Test fun pickerPreselectsMostRecentlyOpenedVault() {
        assertTrue(src("AutofillAuthActivity.kt").contains("maxByOrNull { vaults[it].lastOpenedAt }"))
    }

    @Test fun insecurePagesAreNeverTrustedForMatching() {
        val parser = src("Autofill.kt")
        assertTrue(parser.contains("AutofillRules.classify"))
        assertTrue(parser.contains("webScheme"))
        assertTrue(parser.contains("TRUSTED_SECURE) usable"))
    }

    @Test fun setupScreenRefreshesOnResume() {
        assertTrue(src("ToolScreens.kt").contains("Lifecycle.Event.ON_RESUME"))
    }
}

class ClipboardSourceTest {
    private fun src(name: String): String {
        val root = listOf(File("src/main/kotlin"), File("app/src/main/kotlin")).first { it.isDirectory }
        return root.walkTopDown().first { it.name == name }.readText()
    }

    @Test fun automaticLocksDoNotWipeTheClipboard() {
        val lock = src("DeviceSecurity.kt").substringAfter("fun lockNow").substringBefore("class BiometricKeyInvalidatedException")
        assertTrue(lock.contains("if (reason == \"MANUAL\""))
        assertTrue(!lock.contains("        clipboard.clearNow()\n"))
        assertTrue(!lock.contains("INACTIVITY") && !lock.contains("LEFT_APP"))
    }

    @Test fun sensitiveFlagFollowsTheSetting() {
        val helper = src("DeviceSecurity.kt").substringAfter("class ClipboardHelper").substringBefore("fun clearNow")
        assertTrue(helper.contains("if (settings.settings.value.clipboardHideFromHistory)"))
        assertTrue(src("Storage.kt").contains("\"clipboardHideFromHistory\", true"))
    }
}
