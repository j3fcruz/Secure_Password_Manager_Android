package com.patronhubdevs.phspm.autofill

import android.app.PendingIntent
import android.app.assist.AssistStructure
import android.content.Intent
import android.os.Build
import android.os.CancellationSignal
import android.service.autofill.AutofillService
import android.service.autofill.Dataset
import android.service.autofill.FillCallback
import android.service.autofill.FillRequest
import android.service.autofill.FillResponse
import android.service.autofill.SaveCallback
import android.service.autofill.SaveRequest
import android.text.InputType
import android.view.View
import android.view.autofill.AutofillId
import android.widget.RemoteViews
import com.patronhubdevs.phspm.R
import java.util.Locale

/** What a login form looks like to PHSPM. */
class ParsedForm(
    val packageName: String,
    /** Web domain reported by the app, only when it is a browser PHSPM trusts to report it truthfully. */
    val trustedWebDomain: String?,
    /** A domain was reported by an app that is not a known browser; shown to the user, never used for matching. */
    val unverifiedWebDomain: String?,
    val usernameId: AutofillId?,
    val passwordId: AutofillId?,
) {
    val isFillable: Boolean get() = usernameId != null || passwordId != null
}

/** Reads an [AssistStructure] defensively. Nothing in it is trusted beyond what the platform guarantees. */
object StructureParser {
    private enum class Kind { USERNAME, PASSWORD, NEW_PASSWORD, TEXT, NONE }

    /**
     * Browsers whose reported web domain is used for matching. Any other app can claim any domain in its view
     * structure, so for other apps only the application id is used.
     */
    val TRUSTED_BROWSERS: Set<String> = setOf(
        "com.android.chrome", "com.chrome.beta", "com.chrome.dev", "com.chrome.canary", "org.chromium.chrome",
        "org.mozilla.firefox", "org.mozilla.firefox_beta", "org.mozilla.fenix", "org.mozilla.focus",
        "com.brave.browser", "com.microsoft.emmx", "com.opera.browser", "com.opera.mini.native",
        "com.duckduckgo.mobile.android", "com.sec.android.app.sbrowser", "com.vivaldi.browser",
        "com.mi.globalbrowser", "com.android.browser", "com.kiwibrowser.browser", "org.bromite.bromite",
        "app.vanadium.browser", "com.ecosia.android", "org.torproject.torbrowser",
    )

    private const val MAX_NODES = 5_000

    fun parse(structure: AssistStructure): ParsedForm {
        val packageName = structure.activityComponent?.packageName ?: ""
        var domain: String? = null
        var conflictingDomains = false
        var username: AutofillId? = null
        var password: AutofillId? = null
        var lastText: AutofillId? = null
        var visited = 0

        fun visit(node: AssistStructure.ViewNode, depth: Int) {
            if (depth > 60 || ++visited > MAX_NODES) return
            node.webDomain?.takeIf { it.isNotBlank() }?.let { reported ->
                val d = reported.lowercase(Locale.ROOT)
                if (domain == null) domain = d else if (domain != d) conflictingDomains = true
            }
            val id = node.autofillId
            if (id != null && node.autofillType == View.AUTOFILL_TYPE_TEXT && node.visibility == View.VISIBLE) {
                when (classify(node)) {
                    Kind.PASSWORD -> if (password == null) {
                        password = id
                        if (username == null) username = lastText
                    }
                    Kind.USERNAME -> if (username == null) username = id
                    Kind.TEXT -> if (password == null) lastText = id
                    Kind.NEW_PASSWORD, Kind.NONE -> Unit
                }
            }
            for (i in 0 until node.childCount) visit(node.getChildAt(i), depth + 1)
        }
        for (i in 0 until structure.windowNodeCount) visit(structure.getWindowNodeAt(i).rootViewNode, 0)

        val usable = domain?.takeIf { !conflictingDomains }
        val trusted = packageName in TRUSTED_BROWSERS
        return ParsedForm(
            packageName = packageName,
            trustedWebDomain = if (trusted) usable else null,
            unverifiedWebDomain = if (trusted) null else domain,
            usernameId = username,
            passwordId = password,
        )
    }

    private fun classify(node: AssistStructure.ViewNode): Kind {
        val hints = node.autofillHints?.map { it.lowercase(Locale.ROOT) } ?: emptyList()
        if (hints.any { it == "newpassword" || it == "new-password" }) return Kind.NEW_PASSWORD
        if (hints.any { it == View.AUTOFILL_HINT_PASSWORD || it == "current-password" }) return Kind.PASSWORD
        if (hints.any { it == View.AUTOFILL_HINT_USERNAME || it == "emailaddress" || it == "email" }) return Kind.USERNAME

        val html = node.htmlInfo
        if (html != null && html.tag.equals("input", ignoreCase = true)) {
            val attributes = html.attributes?.associate { it.first.lowercase(Locale.ROOT) to (it.second ?: "").lowercase(Locale.ROOT) } ?: emptyMap()
            val type = attributes["type"] ?: "text"
            val autocomplete = attributes["autocomplete"] ?: ""
            val label = (attributes["name"] ?: "") + " " + (attributes["id"] ?: "")
            return when {
                autocomplete == "new-password" -> Kind.NEW_PASSWORD
                type == "password" -> Kind.PASSWORD
                type == "email" || autocomplete == "username" || autocomplete == "email" -> Kind.USERNAME
                type == "text" || type == "tel" -> if (looksLikeUsername(label)) Kind.USERNAME else Kind.TEXT
                else -> Kind.NONE
            }
        }

        val inputType = node.inputType
        if (inputType and InputType.TYPE_MASK_CLASS == InputType.TYPE_CLASS_TEXT) {
            when (inputType and InputType.TYPE_MASK_VARIATION) {
                InputType.TYPE_TEXT_VARIATION_PASSWORD, InputType.TYPE_TEXT_VARIATION_WEB_PASSWORD -> return Kind.PASSWORD
                InputType.TYPE_TEXT_VARIATION_EMAIL_ADDRESS, InputType.TYPE_TEXT_VARIATION_WEB_EMAIL_ADDRESS -> return Kind.USERNAME
            }
        }
        val label = ((node.idEntry ?: "") + " " + (node.hint ?: "")).lowercase(Locale.ROOT)
        return when {
            label.contains("pass") || label.contains("pwd") -> Kind.PASSWORD
            looksLikeUsername(label) -> Kind.USERNAME
            inputType and InputType.TYPE_MASK_CLASS == InputType.TYPE_CLASS_TEXT -> Kind.TEXT
            else -> Kind.NONE
        }
    }

    private fun looksLikeUsername(label: String): Boolean =
        listOf("user", "login", "email", "e-mail", "account", "identifier").any { label.contains(it) }
}

/**
 * The system-registered autofill service. It never reads the vault itself: for a recognised login form it offers
 * one locked suggestion. Tapping it opens [AutofillAuthActivity], where the user unlocks (if needed) and picks the
 * credential. Only that explicitly chosen credential is handed to the system.
 */
class PhspmAutofillService : AutofillService() {

    override fun onFillRequest(request: FillRequest, cancellationSignal: CancellationSignal, callback: FillCallback) {
        try {
            val structure = request.fillContexts.lastOrNull()?.structure
            val form = structure?.let { StructureParser.parse(it) }
            if (form == null || !form.isFillable || form.packageName == packageName) {
                callback.onSuccess(null)
                return
            }
            val presentation = RemoteViews(packageName, R.layout.autofill_item).apply {
                setTextViewText(R.id.autofill_text, getString(R.string.autofill_prompt))
            }
            val flags = PendingIntent.FLAG_CANCEL_CURRENT or
                (if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) PendingIntent.FLAG_MUTABLE else 0)
            val sender = PendingIntent.getActivity(this, 1, Intent(this, AutofillAuthActivity::class.java), flags).intentSender

            @Suppress("DEPRECATION")
            val dataset = Dataset.Builder(presentation).apply {
                form.usernameId?.let { setValue(it, null) }
                form.passwordId?.let { setValue(it, null) }
                setAuthentication(sender)
            }.build()
            callback.onSuccess(FillResponse.Builder().addDataset(dataset).build())
        } catch (e: RuntimeException) {
            callback.onSuccess(null)   // a malformed structure must never crash the service or leak anything
        }
    }

    override fun onSaveRequest(request: SaveRequest, callback: SaveCallback) {
        callback.onFailure(getString(R.string.autofill_save_unsupported))
    }
}
