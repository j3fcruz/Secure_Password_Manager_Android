#!/usr/bin/env bash
# Full local verification on Linux/macOS. Run from the project root.
set -u
mkdir -p evidence
./gradlew --version 2>&1 | tee evidence/gradle-version.log
./gradlew clean test --console=plain 2>&1 | tee evidence/gradle-unit-tests.log
./gradlew :app:assembleDebug --console=plain 2>&1 | tee evidence/gradle-assemble-debug.log
APK=app/build/outputs/apk/debug/app-debug.apk
if [ -f "$APK" ]; then sha256sum "$APK" | tee evidence/apk-sha256.txt; else echo "NO APK PRODUCED" | tee evidence/apk-sha256.txt; fi
# With a device attached: ./gradlew :app:connectedDebugAndroidTest --console=plain 2>&1 | tee evidence/gradle-connected-tests.log
