package com.patronhubdevs.phspm.about

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Build
import com.patronhubdevs.phspm.BuildConfig
import java.io.File
import java.security.MessageDigest

private fun sha256Hex(bytes: ByteArray): String = MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }

private fun sha256Hex(file: File): String {
    val md = MessageDigest.getInstance("SHA-256")
    file.inputStream().buffered().use { input ->
        val buffer = ByteArray(64 * 1024)
        while (true) {
            val n = input.read(buffer)
            if (n < 0) break
            md.update(buffer, 0, n)
        }
    }
    return md.digest().joinToString("") { "%02x".format(it) }
}

/** Reads the installed APK and its signer. Blocking (hashes the file): call off the main thread. */
fun collectIntegrity(context: Context): IntegrityInfo {
    val app = context.applicationInfo
    val apk = File(app.sourceDir)
    val pkgInfo = try { context.packageManager.getPackageInfo(context.packageName, 0) } catch (_: Exception) { null }
    val versionCode = pkgInfo?.let { androidx.core.content.pm.PackageInfoCompat.getLongVersionCode(it) } ?: BuildConfig.VERSION_CODE.toLong()
    val versionName = pkgInfo?.versionName ?: BuildConfig.VERSION_NAME
    val apkHash = try { sha256Hex(apk) } catch (_: Exception) { null }
    val cert = try {
        val pm = context.packageManager
        @Suppress("DEPRECATION")
        val signatures = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            val info = pm.getPackageInfo(context.packageName, PackageManager.GET_SIGNING_CERTIFICATES)
            val si = info.signingInfo
            if (si == null) null else if (si.hasMultipleSigners()) si.apkContentsSigners else si.signingCertificateHistory.takeLast(1).toTypedArray()
        } else {
            pm.getPackageInfo(context.packageName, PackageManager.GET_SIGNATURES).signatures
        }
        signatures?.singleOrNull()?.let { sha256Hex(it.toByteArray()) }
    } catch (_: Exception) {
        null
    }
    return IntegrityInfo(
        apkFileName = apk.name,
        apkSha256 = apkHash,
        apkSizeBytes = try { apk.length().takeIf { it > 0 } } catch (_: Exception) { null },
        certSha256 = cert,
        debuggable = app.flags and ApplicationInfo.FLAG_DEBUGGABLE != 0,
        splitApks = !app.splitSourceDirs.isNullOrEmpty(),
        signatureScheme = ApkSignatureScheme.best(ApkSignatureScheme.detect(apk)),
        packageId = context.packageName,
        appLabel = try { context.packageManager.getApplicationLabel(app).toString() } catch (_: Exception) { null },
        versionCode = versionCode,
        versionName = versionName,
        releaseChannel = BuildConfig.RELEASE_CHANNEL,
        buildDateUtc = BuildConfig.BUILD_DATE_UTC,
        officialCertSha256 = BuildConfig.OFFICIAL_CERT_SHA256,
    )
}
