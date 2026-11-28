# Changelog

## 1.5.0 (build 14)
- Manual manifest import (SAF `OpenDocument`, application/json): `ManifestImportSection`, `ManifestStore` (private, atomic, SHA-256
  checked envelope), preview with Import/Cancel, replace, remove, view, corrupted-store handling.
- `ReleaseManifestCheck.verify`: separate results + overall status per the standard; split installs never fully verified.
- Generator output layout: `app/build/release/{<apk>,release-manifest.json,release-report.txt,<apk>.sha256}`.
- Verifier status `PACKAGE MISMATCH` renamed `APPLICATION ID MISMATCH`.

## 1.4.3 (build 13)
- Clipboard: automatic locks (leave app / inactivity) no longer wipe the clipboard (the timed clear remains); manual lock, screen-off and failed recovery still clear immediately.
- New `clipboardHideFromHistory` setting (default on) controlling the IS_SENSITIVE flag that makes Android 13+ clipboard panels show empty.

## 1.4.2 (build 12)
- Release Integrity: manifest JSON upload (`ReleaseManifestCheck`) replaces the paste-a-SHA-256 field; strict schema v1 parse + comparison with the installed APK.
- Fix: `java.time` unresolved in app/build.gradle.kts (imports instead).

## 1.4.1 (build 11)
- Manifest schema v1 (13 canonical fields: apkFileName, apkSha256, apkSizeBytes, applicationName, buildTimestampUtc,
  packageId, publisher, releaseChannel, schemaVersion, signatureScheme, signingCertSha256, versionCode, versionName).
- Generation moved to `tools/make_release_manifest.py` (reads the final signed APK, verifies with apksigner); Gradle task
  `generateReleaseManifest` just runs it after `assembleRelease`. Also writes `<apk>.release-report.txt` and `.sha256`.
- `tools/verify_apk.py` rewritten (+ `apk_identity.py`, `test_integrity.py`): schema validation, hash, size, filename,
  cryptographic signature, certificate, scheme, package, version; `--expected-cert`, `--manifest-sha256`.
- About: package ID, version code, signature scheme, channel, EXTERNAL RELEASE VERIFICATION UNAVAILABLE banner.

## 1.4.0 (build 10)
- Release Integrity: About section (APK + signing certificate SHA-256 computed on device, copy buttons, details,
  instructions, paste-to-compare), `release-identity.properties`, Gradle task `generateReleaseManifest`
  (runs after `assembleRelease`, writes `<apk>.manifest.json` and `<apk>.sha256`), `tools/verify_apk.py|ps1`.
- Gradle wrapper: `distributionSha256Sum` pinned for gradle-8.9-bin.zip (value from gradle.org/release-checksums).
- Docs: docs/RELEASE_INTEGRITY.md.

## 1.3.3 (build 9)
- Autofill audit fixes: `AutofillAuthActivity.deliver()` saved "remember app" on a background scope while finishing, so
  the auto-lock (0 s on leaving the app) could lock the vault first and silently drop the write; the result is now
  returned after the write completes.
- Picker preselects the most recently opened vault instead of the first one.
- Plain-http pages (`ViewNode.webScheme`, API 29+) are not matched automatically and show a warning (`AutofillRules`).
- Setup screen re-checks status on resume; Chrome third-party autofill guidance; extra browsers in the trusted list.

## 1.3.2 (build 8)
- Import (PHV and KeePass KDBX) now continues to Quick unlock setup (biometrics, PIN, backup codes) instead of straight to the dashboard.
- Biometric controls (`BiometricControls`) shared by Settings and setup: show the real reason when unavailable and a
  button to enrol a fingerprint in system settings, plus Refresh.

## 1.3.1 (build 7)
- Login: shield icon on a tinted tile (light/dark) as in the reference, back arrow, caret always shown.
- Dashboard prompts to create the 10 backup codes when the vault has none (existing vaults had none).

## 1.3.0 (build 6)
- Fix: backup codes could not be regenerated on Windows (File.renameTo does not overwrite); now uses Files.move(REPLACE_EXISTING).
- Test fix: key-file guard looks for the unlock screen in LoginScreens.kt.

## 1.3.0 (build 5) — 2026-11-23
- Login screen redesigned to the supplied reference (light + dark): shield icon, app name, vault selector, show/hide
  password, "Remember vault selection", Forgot Master Password?, biometrics, PIN, offline note, publisher footer.
- Forgot Master Password -> 10 backup codes (`security/RecoveryCodes.kt`): enter a code + new master password; vault is
  re-encrypted, PIN/biometrics turned off, ten new codes issued. Generate/replace codes in Security settings or in the
  first-run Quick unlock step. Codes work on this device only (they are not in the portable .phvault file).
- Codes screen is FLAG_SECURE, shown once, back-button trapped until "Done".
- Note: `RecoveryCodes`, `resetMasterPasswordUnlocked`, `rememberVault` and the view-model hooks were found already in
  the working tree (not written in this change); reviewed, tested (`RecoveryCodesTest`) and wired to the UI.

## 1.2.0 (build 4) — 2026-11-23
- First run: after the vault is created, a Quick unlock step registers biometrics and/or a 6-digit PIN.
- PIN unlock (Security settings, unlock screen, autofill unlock). Device-bound: DEK sealed under Argon2id(PIN) and a
  non-exportable Keystore key; attempts counted before each check; 30 s / 60 s delay after the 3rd / 4th miss; the
  5th miss destroys the PIN copy. Master password stays the encryption root.
- Quick unlock (PIN and biometrics) requires the master password after a reboot or 14 days.
- Master password change disables PIN and biometrics. Vault removal deletes them.
- "New vault" removed from the unlock screen (still on the first-run screen and in Settings).
- See `docs/QUICK_UNLOCK.md`.

## 1.1.0 (build 3) — 2026-11-21
- Build 3: fixes a compile error in the About technology info (Provider.versionStr is missing from android.jar).

- New app icon (shield + padlock), adaptive and themed (monochrome) variants.
- About screen rebuilt to the PatronHubDevs Android About Signature, standard 1.1 (application, device and
  technology info, version-specific release notes, publisher website, dynamic copyright).
- Product website entry intentionally omitted: none assigned/verified. Set `PRODUCT_WEBSITE` in `app/build.gradle.kts`.
- Release notes live in `app/.../about/AboutModel.kt` (`Changelog`); add an entry for every new `versionName`
  (a unit test fails if the current version has none).

## 1.0.0 (build 1)
- Initial release.
