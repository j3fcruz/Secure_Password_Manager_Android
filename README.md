# PatronHubDevs Secured Password Manager (PHSPM)

Offline-first native Android password manager with its own encrypted vault format,
**PatronHubDevs Vault (PHV)**, file extension `.phvault`.

Native format: PHV. KeePass interoperability: KeePass-compatible key files, KDBX 3.1/4.x import and KDBX 4.0
export (own implementation on standard primitives, no KeePass library). No plaintext vault. No network permission.

> **Build status: not yet built.** The environment this project was written in has no Android SDK and cannot
> reach Google Maven, Maven Central or services.gradle.org. The pure-Kotlin core was compiled and tested there
> with a standalone compiler (74 tests pass); the Android app was only type-checked against API stubs.
> No APK exists yet. `docs/VERIFICATION_REPORT.md` lists exactly what is TESTED, WRITTEN and BLOCKED.

## Release 1.3.0 (build 5)

Quick unlock (PIN + biometrics, `docs/QUICK_UNLOCK.md`), new icon and the PatronHubDevs About Signature (see `CHANGELOG.md`). Not built in the authoring sandbox (no Android SDK);
the About logic tests ran on the JVM only (`evidence/about-jvm-tests-sandbox.log`). Build on a machine with the SDK before shipping.

## Build

Requirements: JDK 17 or 21, Android SDK with platform 35, internet access for the first dependency download.

Windows (PowerShell), from the project root:

```powershell
.\gradlew.bat clean test
.\gradlew.bat :app:assembleDebug
# or everything, with logs and the APK checksum written to .\evidence\ :
.\scripts\verify.ps1
```

The debug APK is written to `app\build\outputs\apk\debug\app-debug.apk`.
With a device attached: `.\gradlew.bat :app:connectedDebugAndroidTest`.

Release APK: create `keystore.properties` in the project root (it is git-ignored) with `storeFile`,
`storePassword`, `keyAlias`, `keyPassword`, then `.\gradlew.bat :app:assembleRelease`.

Pinned toolchain: Gradle 8.9, Android Gradle Plugin 8.7.3, Kotlin 2.0.21, KSP 2.0.21-1.0.28,
Compose BOM 2024.10.01, compile/target SDK 35, min SDK 26. All versions are in `gradle/libs.versions.toml`.

## Modules

| Module | Kind | Contents |
|---|---|---|
| `:core` | Kotlin/JVM | password and passphrase generator, strength estimate, EFF word list |
| `:core-crypto` | Kotlin/JVM | Argon2id, HKDF-SHA-256, AES-256-GCM, CSPRNG, password encoding, KDF calibration |
| `:core-vault` | Kotlin/JVM | PHV v1 reader/writer, strict deterministic CBOR codec, transactional file replacement |
| `:core-database` | Kotlin/JVM | PHSPM credential schema, vault operations (CRUD, groups, search, history, duplicates), autofill matching |
| `:app` | Android | everything that needs Android, organised in packages |

Packages inside `:app` (`com.patronhubdevs.phspm`): `security` (session and key lifecycle, Keystore/biometrics,
auto-lock, clipboard), `storage` (vault files, Room metadata registry, SAF, settings), `autofill`
(AutofillService, structure parser, selection activity), `ui` (theme, components, navigation, screens for
vault, generator, backup and settings).

Engineering decisions and why:

- **The security-critical code is plain Kotlin/JVM modules** so it can be tested without a device and reused
  by other PatronHubDevs applications. Feature code is packages in `:app` rather than a dozen Gradle modules.
- **Bouncy Castle** provides Argon2id and HKDF; AES-GCM comes from the platform. It is the only non-AndroidX
  runtime dependency.
- **CBOR codec written in-house** (about 200 lines, no dependency, no compiler plugin). A serialisation
  format is not cryptography; the codec is strict, deterministic and checked against cbor2 and RFC 8949.
- **Room stores only a vault registry** (id, name, timestamps, biometric flag). `exportSchema` is off.
- **Manual dependency container** instead of Hilt: fewer build plugins.
- **Target SDK 35**, not 36: this is the toolchain combination already used in the other PatronHubDevs
  projects. Moving to 36 means raising AGP/Gradle/Kotlin together.
- **Autofill never fills by itself.** The service offers one locked suggestion; the credential is chosen in
  PHSPM's own screen after unlock, and only that one is returned.
- **Master-password change always rotates the DEK** and turns biometric unlock off until re-enabled.

## Documentation

| File | Topic |
|---|---|
| `docs/PHV_FORMAT_SPEC.md` | normative byte-level format |
| `docs/PHV_CRYPTOGRAPHIC_DESIGN.md` | primitives, envelope, nonce lifecycle, rotation |
| `docs/PHV_KEY_MANAGEMENT.md` | key lifecycle, biometrics, memory-hygiene limits |
| `docs/PHV_VERSIONING_AND_MIGRATION.md` | format and schema versioning |
| `docs/PHV_SERIALIZATION_SCHEMA.md` | CBOR profile and credential schema |
| `docs/PHV_TEST_VECTORS.md` | independent test vectors |
| `docs/PHV_THREAT_MODEL.md` | assets, attack surface, threats, MASVS mapping, open findings |
| `docs/PHV_COMPATIBILITY_REPORT.md` | what PHV interoperates with |
| `docs/VERIFICATION_REPORT.md` | evidence, status per feature, device checklist |

`tools/phv_reference.py` is an independent Python implementation of PHV v1. It regenerates the test vectors
and can decrypt a `.phvault` on a PC (`python tools/phv_reference.py open file.phvault`).

## Known limitations

- Not built, not run on a device, not audited, not certified.
- Attachments exist in the schema and survive load/save, but there is no screen for them.
- Autofill does not save new logins and has no inline (keyboard) suggestions.
- No public-suffix list for autofill domain matching.
- Rollback of the vault file to an older version cannot be detected.
- Secrets in memory cannot be reliably erased on Android; see `docs/PHV_KEY_MANAGEMENT.md`.
- Release builds are not minified.
