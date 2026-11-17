# Full local verification on Windows (PowerShell). Run from the project root.
# Writes logs and checksums to .\evidence\. Paste the tail of any failing log back for a fix.
$ErrorActionPreference = "Continue"
New-Item -ItemType Directory -Force -Path evidence | Out-Null
.\gradlew.bat --version                 2>&1 | Tee-Object evidence\gradle-version.log
.\gradlew.bat clean test --console=plain 2>&1 | Tee-Object evidence\gradle-unit-tests.log
.\gradlew.bat :app:assembleDebug --console=plain 2>&1 | Tee-Object evidence\gradle-assemble-debug.log
$apk = "app\build\outputs\apk\debug\app-debug.apk"
if (Test-Path $apk) {
    Get-FileHash $apk -Algorithm SHA256 | Format-List | Tee-Object evidence\apk-sha256.txt
} else {
    "NO APK PRODUCED" | Tee-Object evidence\apk-sha256.txt
}
# With a device or emulator attached, also run:
#   .\gradlew.bat :app:connectedDebugAndroidTest --console=plain 2>&1 | Tee-Object evidence\gradle-connected-tests.log
