package com.patronhubdevs.phspm.about

/**
 * Parses a PatronHubDevs release manifest (schema v1) the user supplies and compares it with the values computed on
 * this device. Pure Kotlin so it is unit-tested on the JVM. Trust note: a match only means the installed APK agrees
 * with the manifest the user chose; the manifest must come from an official channel independent of the APK download.
 */
object ReleaseManifestCheck {
    const val MAX_BYTES = 64 * 1024
    const val PUBLISHER = "PatronHubDevs IT Services"
    private val STRING_FIELDS = listOf(
        "apkFileName", "apkSha256", "applicationName", "buildTimestampUtc", "packageId", "publisher", "releaseChannel",
        "signatureScheme", "signingCertSha256", "versionName",
    )
    private val INT_FIELDS = listOf("apkSizeBytes", "schemaVersion", "versionCode")
    private val HEX64 = Regex("^[0-9a-f]{64}$")
    private val TIMESTAMP = Regex("^\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}Z$")

    class Manifest(val values: Map<String, Any>) {
        val schemaVersion: Int get() = num("schemaVersion").toInt()
        fun str(k: String) = values.getValue(k) as String
        fun num(k: String) = values.getValue(k) as Long
    }

    sealed interface Parsed {
        class Ok(val manifest: Manifest) : Parsed
        class Invalid(val reason: String) : Parsed
    }

    enum class Overall(val label: String, val isVerified: Boolean) {
        VERIFIED("VERIFIED — HASH AND SIGNATURE MATCH", true),
        PARTIAL("PARTIALLY VERIFIED — APK HASH NOT VERIFIED", false),
        HASH_MISMATCH("HASH MISMATCH", false),
        SIGNATURE_MISMATCH("SIGNATURE MISMATCH", false),
        APP_ID_MISMATCH("APPLICATION ID MISMATCH", false),
        VERSION_MISMATCH("VERSION MISMATCH", false),
        INCOMPLETE("INCOMPLETE VERIFICATION", false),
    }

    enum class Kind { PASS, FAIL, NOT_PERFORMED }

    /** One separately displayed result, e.g. "APPLICATION ID MATCH". */
    class Check(val label: String, val kind: Kind, val detail: String = "")

    class Report(val overall: Overall, val checks: List<Check>, val notes: List<String>)

    /** True when the manifest describes this application (same package ID); incompatible manifests never verify. */
    fun isCompatible(m: Manifest, info: IntegrityInfo) = m.str("packageId") == info.packageId

    fun parse(text: String): Parsed {
        if (text.length > MAX_BYTES) return Parsed.Invalid("File is too large to be a release manifest.")
        val map = try { FlatJson(text).parseObject() } catch (e: IllegalArgumentException) { return Parsed.Invalid("Not valid JSON: ${e.message}") }
        val problems = mutableListOf<String>()
        (STRING_FIELDS + INT_FIELDS).filter { it !in map }.forEach { problems += "missing field: $it" }
        map.keys.filter { it !in STRING_FIELDS && it !in INT_FIELDS }.forEach { problems += "unexpected field: $it" }
        STRING_FIELDS.filter { map[it] != null && map[it] !is String }.forEach { problems += "wrong type: $it" }
        INT_FIELDS.filter { map[it] != null && map[it] !is Long }.forEach { problems += "wrong type: $it" }
        if (problems.isNotEmpty()) return Parsed.Invalid(problems.joinToString("; "))
        val m = Manifest(map)
        if (m.num("schemaVersion") != 1L) problems += "unsupported schemaVersion"
        if (m.str("publisher") != PUBLISHER) problems += "publisher is not $PUBLISHER"
        if (m.str("releaseChannel") !in setOf("stable", "beta", "internal")) problems += "invalid releaseChannel"
        if (m.str("signatureScheme") !in setOf("v1", "v2", "v3", "v3.1")) problems += "invalid signatureScheme"
        if (!HEX64.matches(m.str("apkSha256"))) problems += "apkSha256 must be 64 lowercase hex digits"
        if (!HEX64.matches(m.str("signingCertSha256"))) problems += "signingCertSha256 must be 64 lowercase hex digits"
        if (!TIMESTAMP.matches(m.str("buildTimestampUtc"))) problems += "invalid buildTimestampUtc"
        if (m.num("apkSizeBytes") <= 0 || m.num("versionCode") < 0) problems += "invalid size or version code"
        return if (problems.isEmpty()) Parsed.Ok(m) else Parsed.Invalid(problems.joinToString("; "))
    }

    /**
     * Compares the manifest with the installed application. Every check is reported separately; the overall status is
     * VERIFIED only when identity, signing certificate and the real APK hash/size all match and the install is a single
     * APK. Anything that could not be checked is reported as such and never counts as a match.
     */
    fun verify(m: Manifest, info: IntegrityInfo): Report {
        val checks = mutableListOf<Check>()
        val notes = mutableListOf<String>()
        val installedApk = ReleaseIntegrity.normalizeSha256(info.apkSha256)
        val installedCert = ReleaseIntegrity.normalizeSha256(info.certSha256)

        val idOk = isCompatible(m, info)
        checks += if (idOk) Check("APPLICATION ID MATCH", Kind.PASS, info.packageId)
        else Check("APPLICATION ID MISMATCH", Kind.FAIL, "Manifest: ${m.str("packageId")} / Installed: ${info.packageId}")

        val versionOk = m.num("versionCode") == info.versionCode && m.str("versionName") == info.versionName
        checks += if (versionOk) Check("VERSION MATCH", Kind.PASS, "${info.versionName} (${info.versionCode})")
        else Check("VERSION MISMATCH", Kind.FAIL, "Manifest: ${m.str("versionName")} (${m.num("versionCode")}) / Installed: ${info.versionName} (${info.versionCode})")

        info.appLabel?.let { label ->
            if (label != m.str("applicationName")) notes += "Application name differs (informational): manifest \"${m.str("applicationName")}\", installed label \"$label\"."
        }

        val certKind = when {
            installedCert == null -> Kind.NOT_PERFORMED
            installedCert == m.str("signingCertSha256") -> Kind.PASS
            else -> Kind.FAIL
        }
        checks += when (certKind) {
            Kind.PASS -> Check("SIGNING CERTIFICATE MATCH", Kind.PASS, "The installed signer equals the manifest certificate.")
            Kind.FAIL -> Check("SIGNATURE MISMATCH", Kind.FAIL, "The installed APK is signed by a different certificate than the manifest states.")
            Kind.NOT_PERFORMED -> Check("INCOMPLETE VERIFICATION", Kind.NOT_PERFORMED, "The installed signing certificate could not be read.")
        }

        val scheme = info.signatureScheme
        val schemeKind = when {
            scheme == null -> Kind.NOT_PERFORMED
            scheme == m.str("signatureScheme") -> Kind.PASS
            else -> Kind.FAIL
        }
        if (schemeKind == Kind.FAIL) checks += Check("SIGNATURE SCHEME MISMATCH", Kind.FAIL, "Manifest: ${m.str("signatureScheme")} / Installed: $scheme")
        if (schemeKind == Kind.NOT_PERFORMED) notes += "The signature scheme of the installed APK could not be detected."

        val sizeDiffers = info.apkSizeBytes != null && m.num("apkSizeBytes") != info.apkSizeBytes
        val hashKind = when {
            installedApk == null -> Kind.NOT_PERFORMED
            installedApk != m.str("apkSha256") || sizeDiffers -> Kind.FAIL
            else -> Kind.PASS
        }
        checks += when (hashKind) {
            Kind.PASS -> Check("APK HASH MATCH", Kind.PASS, "SHA-256 and size of the installed base APK equal the manifest.")
            Kind.FAIL -> Check("APK HASH MISMATCH", Kind.FAIL, if (installedApk != m.str("apkSha256")) "The installed APK bytes differ from the file the manifest describes." else "Manifest: ${m.num("apkSizeBytes")} bytes / Installed: ${info.apkSizeBytes} bytes")
            Kind.NOT_PERFORMED -> Check("INCOMPLETE VERIFICATION", Kind.NOT_PERFORMED, "The installed APK could not be hashed.")
        }
        if (hashKind == Kind.FAIL) notes += "A hash mismatch is not automatically proof of tampering: the store or installer may have repackaged or split the APK. It does mean this install is not byte-identical to the file in the manifest."
        if (info.splitApks) notes += "This install uses split APKs. A single-APK manifest identifies only one APK, so the installation cannot be verified completely."

        val overall = when {
            !idOk -> Overall.APP_ID_MISMATCH
            !versionOk -> Overall.VERSION_MISMATCH
            hashKind == Kind.FAIL -> Overall.HASH_MISMATCH
            certKind == Kind.FAIL || schemeKind == Kind.FAIL -> Overall.SIGNATURE_MISMATCH
            certKind == Kind.NOT_PERFORMED -> Overall.INCOMPLETE
            hashKind == Kind.NOT_PERFORMED -> Overall.PARTIAL
            info.splitApks -> Overall.INCOMPLETE
            else -> Overall.VERIFIED
        }
        return Report(overall, checks, notes)
    }

    /** Minimal strict parser for a flat JSON object of strings and integers (the whole of schema v1). */
    private class FlatJson(private val s: String) {
        private var i = 0
        fun parseObject(): Map<String, Any> {
            ws(); expect('{')
            val out = linkedMapOf<String, Any>()
            ws()
            if (peek() == '}') { i++; return finish(out) }
            while (true) {
                ws()
                val key = string()
                ws(); expect(':'); ws()
                val value: Any = when (peek()) {
                    '"' -> string()
                    '-', in '0'..'9' -> number()
                    else -> throw IllegalArgumentException("unsupported value at position $i")
                }
                require(out.put(key, value) == null) { "duplicate field $key" }
                ws()
                when (peek()) { ',' -> i++; '}' -> { i++; return finish(out) }; else -> throw IllegalArgumentException("expected , or } at position $i") }
            }
        }
        private fun finish(m: Map<String, Any>): Map<String, Any> { ws(); require(i == s.length) { "trailing data" }; return m }
        private fun peek(): Char = if (i < s.length) s[i] else throw IllegalArgumentException("unexpected end")
        private fun ws() { while (i < s.length && s[i].isWhitespace()) i++ }
        private fun expect(c: Char) { require(peek() == c) { "expected '$c' at position $i" }; i++ }
        private fun number(): Long {
            val start = i
            if (peek() == '-') i++
            while (i < s.length && s[i].isDigit()) i++
            val text = s.substring(start, i)
            require(i >= s.length || s[i] !in ".eE") { "only integers are allowed" }
            return text.toLongOrNull() ?: throw IllegalArgumentException("bad number")
        }
        private fun string(): String {
            expect('"')
            val sb = StringBuilder()
            while (true) {
                val c = peek(); i++
                when (c) {
                    '"' -> return sb.toString()
                    '\\' -> {
                        when (val e = peek().also { i++ }) {
                            '"', '\\', '/' -> sb.append(e)
                            'n' -> sb.append('\n'); 't' -> sb.append('\t'); 'r' -> sb.append('\r'); 'b' -> sb.append('\b'); 'f' -> sb.append('\u000C')
                            'u' -> { require(i + 4 <= s.length) { "bad escape" }; sb.append(s.substring(i, i + 4).toInt(16).toChar()); i += 4 }
                            else -> throw IllegalArgumentException("bad escape")
                        }
                    }
                    else -> { require(c >= ' ') { "control character in string" }; sb.append(c) }
                }
            }
        }
    }
}
