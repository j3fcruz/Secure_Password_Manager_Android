package com.patronhubdevs.phspm.data

/** Pure autofill trust rules (no Android types), unit-tested on the JVM. */
object AutofillRules {
    /**
     * Browsers whose reported web domain is used for matching. Any other app can claim any domain in its view
     * structure, so for other apps only the application id is used.
     */
    val TRUSTED_BROWSERS: Set<String> = setOf(
        "com.android.chrome", "com.chrome.beta", "com.chrome.dev", "com.chrome.canary", "org.chromium.chrome",
        "org.mozilla.firefox", "org.mozilla.firefox_beta", "org.mozilla.fenix", "org.mozilla.focus",
        "com.brave.browser", "com.brave.browser_beta", "com.brave.browser_nightly",
        "com.microsoft.emmx", "com.opera.browser", "com.opera.mini.native", "com.opera.gx",
        "com.duckduckgo.mobile.android", "com.sec.android.app.sbrowser", "com.sec.android.app.sbrowser.beta", "com.vivaldi.browser",
        "com.mi.globalbrowser", "com.android.browser", "com.kiwibrowser.browser", "org.bromite.bromite",
        "app.vanadium.browser", "com.ecosia.android", "org.torproject.torbrowser",
    )

    enum class WebTrust {
        /** No web domain was reported: match by application id only. */
        NOT_WEB,
        /** A trusted browser reported the domain over HTTPS (or the scheme is unknown). */
        TRUSTED_SECURE,
        /** A trusted browser reported the domain but the page is plain http: nothing is offered automatically. */
        TRUSTED_INSECURE,
        /** A non-browser app claims a domain: shown to the user, never used for matching. */
        UNVERIFIED,
    }

    fun isInsecureScheme(scheme: String?): Boolean = scheme?.trim().equals("http", ignoreCase = true)

    /** @param scheme page scheme as reported by the platform, null when unknown (older Android versions). */
    fun classify(packageName: String, webDomain: String?, scheme: String?): WebTrust = when {
        webDomain.isNullOrBlank() -> WebTrust.NOT_WEB
        packageName !in TRUSTED_BROWSERS -> WebTrust.UNVERIFIED
        isInsecureScheme(scheme) -> WebTrust.TRUSTED_INSECURE
        else -> WebTrust.TRUSTED_SECURE
    }
}
