package com.patronhubdevs.phspm.about

import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import androidx.core.content.pm.PackageInfoCompat
import com.patronhubdevs.phspm.BuildConfig
import com.patronhubdevs.phspm.R
import com.patronhubdevs.phv.format.PhvFormat
import java.security.Provider

/** Version of the Bouncy Castle library actually bundled at runtime, or null if it cannot be determined. */
internal fun bundledBouncyCastleVersion(): String? = try {
    // Reflection keeps :app free of a direct bcprov dependency; the class ships with :core-crypto.
    val provider = Class.forName("org.bouncycastle.jce.provider.BouncyCastleProvider")
        .getDeclaredConstructor().newInstance() as Provider
    // Provider.getVersionStr() is not in every android.jar, so look it up reflectively and fall back to getVersion().
    val str = try {
        Provider::class.java.getMethod("getVersionStr").invoke(provider) as? String
    } catch (_: Throwable) {
        null
    }
    @Suppress("DEPRECATION")
    (str ?: provider.version.toString()).takeIf { it.isNotBlank() }
} catch (_: Throwable) {
    null
}

/** Technology rows. Only entries with a real, runtime-derived value are included; no LibVLC (not used by PHSPM). */
internal fun technologyInfo(bouncyCastleVersion: String? = bundledBouncyCastleVersion()): List<Pair<String, String>> =
    buildList {
        bouncyCastleVersion?.let { add("Bouncy Castle (crypto engine)" to it) }
        add("PHV vault format" to "versions ${PhvFormat.VERSION_1}–${PhvFormat.VERSION_2}")
    }

fun collectAboutInfo(context: Context): AboutInfo {
    val pm = context.packageManager
    val pkg = context.packageName
    val info = try {
        pm.getPackageInfo(pkg, 0)
    } catch (_: PackageManager.NameNotFoundException) {
        null
    }
    val versionName = info?.versionName ?: BuildConfig.VERSION_NAME
    return AboutInfo(
        appName = context.getString(R.string.app_full_name),
        versionName = versionName,
        buildNumber = info?.let { PackageInfoCompat.getLongVersionCode(it) } ?: BuildConfig.VERSION_CODE.toLong(),
        packageName = pkg,
        buildType = BuildConfig.BUILD_TYPE.replaceFirstChar { it.uppercase() },
        androidRelease = Build.VERSION.RELEASE,
        androidApi = Build.VERSION.SDK_INT,
        technology = technologyInfo(),
        releaseNotes = Changelog.forVersion(versionName),
        productWebsite = AboutLinks.verifiedProductWebsite(BuildConfig.PRODUCT_WEBSITE),
        copyright = PublisherIdentity.copyright(),
    )
}

/** Opens [url] in the default external browser. Refuses non-HTTPS URLs. Returns false if nothing could handle it. */
fun openInBrowser(context: Context, url: String): Boolean {
    if (!AboutLinks.isSafeHttps(url)) return false
    val intent = Intent(Intent.ACTION_VIEW, Uri.parse(url)).addCategory(Intent.CATEGORY_BROWSABLE)
    return try {
        context.startActivity(intent)
        true
    } catch (_: android.content.ActivityNotFoundException) {
        false
    }
}
