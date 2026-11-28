import java.time.LocalDate
import java.time.ZoneOffset
import java.util.Properties

plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.android)
    alias(libs.plugins.kotlin.compose)
    alias(libs.plugins.ksp)
}

val appVersionName = "1.5.0"
val appVersionCode = 14

// Public release identity (non-secret): official certificate fingerprint + channel. See release-identity.properties.
val releaseIdentity = Properties().apply {
    val file = rootProject.file("release-identity.properties")
    if (file.exists()) file.inputStream().use { load(it) }
}
val officialCertSha256: String = releaseIdentity.getProperty("officialCertSha256", "").trim().lowercase().filter { it.isLetterOrDigit() }
val releaseChannelName: String = releaseIdentity.getProperty("releaseChannel", "stable").trim().ifEmpty { "stable" }
require(releaseChannelName in setOf("stable", "beta", "internal")) { "release-identity.properties: releaseChannel must be stable, beta or internal" }
require(officialCertSha256.isEmpty() || Regex("[0-9a-f]{64}").matches(officialCertSha256)) {
    "release-identity.properties: officialCertSha256 must be 64 hexadecimal digits (or empty)"
}

// Optional release signing: create keystore.properties (never commit it) with
// storeFile=..., storePassword=..., keyAlias=..., keyPassword=...
val keystoreProperties = Properties().apply {
    val file = rootProject.file("keystore.properties")
    if (file.exists()) file.inputStream().use { load(it) }
}

android {
    namespace = "com.patronhubdevs.phspm"
    compileSdk = 35

    defaultConfig {
        applicationId = "com.patronhubdevs.phspm"
        minSdk = 26
        targetSdk = 35
        versionCode = appVersionCode
        versionName = appVersionName
        // Official product website (https, patronhubdevs.com host). Leave empty until one is assigned AND verified:
        // the About screen then omits the entry. Never guess a URL.
        buildConfigField("String", "PRODUCT_WEBSITE", "\"\"")
        buildConfigField("String", "RELEASE_CHANNEL", "\"$releaseChannelName\"")
        buildConfigField("String", "BUILD_DATE_UTC", "\"${LocalDate.now(ZoneOffset.UTC)}\"")
        buildConfigField("String", "OFFICIAL_CERT_SHA256", "\"$officialCertSha256\"")
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }

    signingConfigs {
        if (keystoreProperties.containsKey("storeFile")) {
            create("release") {
                storeFile = rootProject.file(keystoreProperties.getProperty("storeFile"))
                storePassword = keystoreProperties.getProperty("storePassword")
                keyAlias = keystoreProperties.getProperty("keyAlias")
                keyPassword = keystoreProperties.getProperty("keyPassword")
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            signingConfig = signingConfigs.findByName("release")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions {
        jvmTarget = "17"
    }
    buildFeatures {
        compose = true
        buildConfig = true
    }
    packaging {
        resources {
            excludes += setOf(
                "/META-INF/{AL2.0,LGPL2.1}",
                "META-INF/versions/9/OSGI-INF/MANIFEST.MF",
            )
        }
    }
}

dependencies {
    implementation(project(":core"))
    implementation(project(":core-crypto"))
    implementation(project(":core-vault"))
    implementation(project(":core-database"))

    implementation(libs.androidx.core.ktx)
    implementation(libs.androidx.activity.compose)
    implementation(libs.androidx.lifecycle.runtime.ktx)
    implementation(libs.androidx.lifecycle.viewmodel.ktx)
    implementation(libs.androidx.navigation.compose)
    implementation(platform(libs.androidx.compose.bom))
    implementation(libs.androidx.compose.ui)
    implementation(libs.androidx.compose.ui.tooling.preview)
    implementation(libs.androidx.compose.material3)
    implementation(libs.androidx.compose.material.icons.core)
    debugImplementation(libs.androidx.compose.ui.tooling)
    implementation(libs.androidx.room.runtime)
    implementation(libs.androidx.room.ktx)
    ksp(libs.androidx.room.compiler)
    implementation(libs.androidx.biometric)
    // biometric 1.1.0 only pulls in fragment 1.2.x, whose FragmentActivity crashes every Activity Result launch
    // ("Can only use lower 16 bits for requestCode"). Declare a current fragment explicitly.
    implementation(libs.androidx.fragment)
    implementation(libs.kotlinx.coroutines.android)

    testImplementation(libs.junit)
    testImplementation(libs.kotlinx.coroutines.test)

    androidTestImplementation(libs.junit)
    androidTestImplementation(libs.androidx.test.ext.junit)
    androidTestImplementation(libs.androidx.test.runner)
    androidTestImplementation(libs.kotlinx.coroutines.test)
}

// ---- PatronHubDevs APK Integrity Identity Standard v1 -----------------------------------------------------------
// After a SIGNED release APK exists, tools/make_release_manifest.py (Python 3, stdlib only) reads the final APK,
// verifies its signature with apksigner, and writes release-manifest.json (canonical 13-field schema v1),
// release-report.txt, <apk>.sha256 and an unchanged copy of the APK to app/build/release/. No credentials are passed to it.
// Skipped (with a message) when the signed APK does not exist, e.g. no keystore.properties. See docs/RELEASE_INTEGRITY.md.
val releaseApkFile = layout.buildDirectory.file("outputs/apk/release/app-release.apk").get().asFile
val releaseManifestDir = layout.buildDirectory.dir("release").get().asFile
val sdkDirFromLocal: String? = Properties().apply {
    val f = rootProject.file("local.properties")
    if (f.exists()) f.inputStream().use { load(it) }
}.getProperty("sdk.dir")
val pythonCommand: String = (findProperty("pythonCmd") as String?)
    ?: if (System.getProperty("os.name").lowercase().contains("win")) "python" else "python3"

val generateReleaseManifest by tasks.registering(Exec::class) {
    group = "publishing"
    description = "Writes the PatronHubDevs release integrity manifest (schema v1) for the signed release APK."
    onlyIf {
        val present = releaseApkFile.isFile
        if (!present) logger.warn("Release manifest skipped: ${releaseApkFile.name} not found (is keystore.properties present so the release APK is signed?).")
        present
    }
    workingDir = rootProject.projectDir
    commandLine(buildList {
        add(pythonCommand)
        add(rootProject.file("tools/make_release_manifest.py").absolutePath)
        add("--apk"); add(releaseApkFile.absolutePath)
        add("--app-name"); add("PatronHubDevs Secured Password Manager")
        add("--channel"); add(releaseChannelName)
        add("--out-dir"); add(releaseManifestDir.absolutePath)
        if (sdkDirFromLocal != null) { add("--sdk-dir"); add(sdkDirFromLocal) }
    })
}
tasks.matching { it.name == "assembleRelease" }.configureEach { finalizedBy(generateReleaseManifest) }
