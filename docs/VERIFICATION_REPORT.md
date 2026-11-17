# PHSPM Verification Report

Date: 2026-11-16. Status words: **TESTED** = executed, output in `evidence/`. **TYPE-CHECKED** = compiled
against the real `android.jar` (API 35) plus hand-written stubs for AndroidX/Compose; never run. **WRITTEN** =
code exists, not executed. **BLOCKED** = could not be attempted in the authoring environment.

## 1. The governing fact

No Gradle task has run and no APK has been built. The authoring environment has a JRE 21 but no Gradle
distribution, no Android SDK, and no route to Google Maven, Maven Central or services.gradle.org
(`evidence/environment-sandbox.txt`). Everything Android-specific is therefore unverified until
`scripts\verify.ps1` is run on the development PC.

## 2. Build

| Item | Status | Evidence / note |
|---|---|---|
| `./gradlew --version`, `clean`, `test`, `:app:assembleDebug` | BLOCKED | no Gradle, no repositories |
| Debug APK, checksum | BLOCKED — none exists | |
| Release APK | BLOCKED (also needs a signing configuration) | |
| Version catalog: every `libs.*` reference in a build script exists | TESTED | static check with Python `tomllib` |
| Dependency versions resolve and are mutually compatible | NOT VERIFIED | same set as the other PatronHubDevs projects; unconfirmed here |
| Manifest classes exist; XML resources well-formed | TESTED | static check |
| `:app` Kotlin sources compile | TYPE-CHECKED | `evidence/app-typecheck-sandbox.log` (exit 0, 208 class files) |
| Room/KSP code generation, resource compilation, manifest merge, dexing | BLOCKED | |

## 3. Automated tests

74 JVM tests, all passing: `evidence/jvm-unit-tests-sandbox.log`. They were run by a standalone
Kotlin 2.0.21 compiler (`-Werror` for production sources) and a minimal JUnit-compatible runner, **not** by
the Gradle `test` task, and against Bouncy Castle classes from mid-2021 (≈1.69) rather than the pinned
1.78.1. The tests are ordinary JUnit 4 tests and are expected to run unchanged under Gradle.

| Area | Tests | Status |
|---|---:|---|
| Cryptography (`CryptoTest`, `KdfCalibrationTest`): RFC 9106 and RFC 5869 known answers, cross-checks against the reference C Argon2 and OpenSSL, KDF parameter validation, tag verification on every byte, wrong key/nonce/AAD, password encoding, randomness, calibration | 18 | TESTED |
| CBOR (`CborTest`): RFC 8949 examples, 26 rejected malformed encodings, limits | 5 | TESTED |
| PHV format (`PhvFormatTest`): independent vectors both directions, header layout, round trip, wrong password, wrong DEK, every header byte flipped (both unlock paths), every ciphertext byte flipped, key-slot transplant, every truncation length, trailing data, bad signature, unsupported versions, bad algorithms, invalid KDF parameters rejected before derivation, size limits, reseal, nonce uniqueness, password change | 24 | TESTED |
| Transactional save (`AtomicFileWriterTest`): replace with backup, injected failure at each of 4 steps, failed verification, read-back | 4 | TESTED |
| Schema (`VaultCodecTest`): independent cbor2 vector both directions, encrypted round trip, 14 malformed payloads, reference integrity, migration pipeline | 6 | TESTED |
| Vault operations (`VaultOpsTest`): CRUD, history, history cap, nested groups, search and filters, duplicates, multiple vaults | 7 | TESTED |
| Autofill matching (`AutofillMatcherTest`): domain rules, package rules, URL helpers | 3 | TESTED |
| Generator (`PasswordGeneratorTest`): classes, exclusions, custom sets, errors, uniqueness, chi-square uniformity, passphrases, strength | 7 | TESTED |
| Instrumentation (`DeviceTests`): persistence across lock/reopen on Android crypto, wrong password and tamper rejection, locked mutations, password change, import never overwrites, Keystore AES-GCM, biometric invalidation path, no INTERNET permission and backup disabled | 8 | WRITTEN, not run |

Self-generated round trips are not counted as cryptographic verification. Independent verification is the
published RFC vectors plus `tools/phv_reference.py` (different language, different crypto libraries).

Not automated: BiometricPrompt, real autofill into other apps, clipboard timing, auto-lock timing, SAF pickers.

## 4. Acceptance criteria

| # | Criterion | Status |
|---:|---|---|
| 1 | Create a new PHV vault | core TESTED; app flow TYPE-CHECKED |
| 2 | Protect it with a master password | core TESTED; app flow TYPE-CHECKED |
| 3 | Unlock an existing vault | core TESTED; app flow TYPE-CHECKED |
| 4 | Create, edit, search, delete credentials | logic TESTED; screens TYPE-CHECKED |
| 5 | Vault genuinely encrypted | TESTED (plaintext absent from file; OpenSSL-compatible AES-256-GCM) |
| 6 | Incorrect master passwords rejected | TESTED |
| 7 | Modified vault files detected | TESTED (every header and ciphertext byte) |
| 8 | Biometric unlock through Android Keystore | TYPE-CHECKED, needs a device |
| 9 | Master-password recovery after biometric invalidation | TYPE-CHECKED, needs a device |
| 10 | Password generation with secure randomness | TESTED |
| 11 | Export encrypted `.phvault` | TYPE-CHECKED |
| 12 | Import encrypted `.phvault` | core TESTED (independent files open); app flow TYPE-CHECKED |
| 13 | Contents survive app restarts | file round trip TESTED; on device WRITTEN |
| 14 | Autofill works with real applications | TYPE-CHECKED, needs a device |
| 15 | Automatic locking | TYPE-CHECKED, needs a device |
| 16 | Failed saves do not destroy the original | TESTED |
| 17 | Automated tests pass | 74 JVM tests TESTED (non-Gradle runner); 8 instrumentation tests not run |
| 18 | Clean Gradle build succeeds | BLOCKED |
| 19 | Installable debug APK | BLOCKED |

PHSPM is **not** functionally complete by its own acceptance criteria until 8, 9, 14, 15, 18 and 19 are
confirmed on the development PC and a device.

## 5. Device checklist (record PASS / FAIL)

1. Install; app starts on the Welcome screen; no crash.
2. Create a vault; note the "creating" time (Argon2id calibration + two derivations).
3. Add three credentials, one group with a subgroup, mark a favorite, search for each.
4. Force-stop the app, reopen, unlock: all data present.
5. Wrong master password is rejected with a message; vault stays locked.
6. Edit a credential twice; history shows both older versions; restore one.
7. Delete a credential; it is gone after relock/unlock.
8. Generator: password and passphrase modes, copy; clipboard is empty after the configured time.
9. Auto-lock: wait past the timeout; screen-off; "when leaving the app".
10. Recent-apps screen shows no vault content; a screenshot attempt is refused.
11. Enable biometric unlock; lock; unlock with fingerprint.
12. Add a new fingerprint in system settings; biometric unlock must fail safely and the master password must work.
13. Change the master password; old one rejected, new one accepted, biometric turned off.
14. Export to Downloads; uninstall-free check: import the exported file as a second vault with the same password.
15. Copy the exported file to a PC and run `python tools/phv_reference.py open <file>`: it decrypts.
16. Flip one byte of an exported copy (hex editor) and import it: rejected.
17. Autofill: set PHSPM as the autofill service; in Chrome open a site saved in the vault; tap "Fill from PHSPM
    vault"; unlock; pick; fields are filled. Repeat in one native app (first time via search + "remember").
18. Settings › Apps › PHSPM › Permissions: no network permission listed.

## 6. Risks most likely to surface on the first real build

1. A Compose/Material3 or Navigation signature that differs from the stub written from memory.
2. Dependency resolution or version pairing (AGP 8.7.3 / Kotlin 2.0.21 / KSP).
3. Duplicate-resource packaging conflicts from the Bouncy Castle jar (two excludes are already in place).
4. Argon2id speed in pure Java on the phone; calibration adapts, and the fallback is 32 MiB.
5. Autofill behaviour differences on MIUI/HyperOS.
