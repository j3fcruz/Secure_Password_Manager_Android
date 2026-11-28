package com.patronhubdevs.phspm.security

/**
 * When the vault must lock. Pure logic with an injectable clock, so it can be tested without Android.
 *
 * A system screen the app opens on purpose (document picker, "create document", system settings) is part of the
 * user's task, not "leaving the app". While one is open the vault stays unlocked for up to [EXTERNAL_GRACE_MS]
 * (or the configured inactivity timeout, if longer). Screen-off still locks immediately.
 */
class AutoLockPolicy(private val clock: () -> Long) {
    companion object {
        const val EXTERNAL_GRACE_MS = 5 * 60_000L
    }

    enum class Reason { INACTIVITY, LEFT_APP, EXTERNAL_TASK_TOO_LONG }

    private var lastInteraction = clock()
    private var startedActivities = 0
    private var externalSince: Long? = null

    val externalTaskActive: Boolean get() = externalSince != null

    fun onInteraction() { lastInteraction = clock() }

    fun onExternalTaskStarted() {
        externalSince = clock()
        lastInteraction = clock()
    }

    /** Called from the result callback of the system screen, whether something was picked or not. */
    fun onExternalTaskFinished() {
        externalSince = null
        lastInteraction = clock()
    }

    fun onActivityStarted() { startedActivities++ }

    /** @return a reason when the vault must lock now because the app went to the background. */
    fun onActivityStopped(timeoutSeconds: Int): Reason? {
        startedActivities = (startedActivities - 1).coerceAtLeast(0)
        return if (startedActivities == 0 && timeoutSeconds == 0 && !externalTaskActive) Reason.LEFT_APP else null
    }

    /** Periodic and on-return check. */
    fun check(unlocked: Boolean, timeoutSeconds: Int): Reason? {
        if (!unlocked) return null
        val now = clock()
        val since = externalSince
        if (since != null) {
            val allowed = maxOf(EXTERNAL_GRACE_MS, timeoutSeconds * 1000L)
            return if (now - since >= allowed) Reason.EXTERNAL_TASK_TOO_LONG else null
        }
        if (timeoutSeconds > 0 && now - lastInteraction >= timeoutSeconds * 1000L) return Reason.INACTIVITY
        if (timeoutSeconds == 0 && startedActivities == 0) return Reason.LEFT_APP
        return null
    }
}
