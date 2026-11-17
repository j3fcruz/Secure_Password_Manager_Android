# PatronHubDevs Secured Password Manager (PHSPM)

**A privacy-focused, offline-first password manager for Android.**

PatronHubDevs Secured Password Manager (PHSPM) is a native Android application designed to securely store, manage, and retrieve credentials using its own encrypted vault format: **PatronHubDevs Vault (PHV)**.

Vault files use the `.phvault` extension and are protected through modern cryptographic primitives and a dedicated key-management architecture.

PHSPM is designed around local data ownership, minimal attack surface, and user-controlled access.

### Security and privacy principles

- **Offline-first:** No network permission or cloud dependency.
- **Encrypted storage:** Credentials are stored in an encrypted PHV vault.
- **Proprietary vault format:** No KDBX or KeePass dependency.
- **No plaintext vault files:** Vault data is encrypted before being written to persistent storage.
- **User-controlled access:** Master-password authentication and optional biometric unlock.
- **Minimal dependencies:** Security-critical functionality is isolated into reusable Kotlin/JVM modules.
- **No advertising or analytics:** No advertising or tracking infrastructure.

> **Current build status: Not yet built in the original development environment.**
>
> The original development environment did not have an Android SDK and could not access Google Maven, Maven Central, or Gradle distribution services. The pure-Kotlin core was compiled and tested using a standalone Kotlin compiler, with 74 tests passing. The Android application was type-checked against API stubs only.
>
> No APK was produced in that environment. Refer to `docs/VERIFICATION_REPORT.md` for the detailed distinction between implemented, tested, and blocked functionality.

---

## 1. Build and Development

### Requirements

| Component | Requirement |
|---|---|
| Operating system | Windows, Linux, or macOS |
| JDK | 17 or 21 |
| Android SDK | Platform 35 |
| Gradle | 8.9 |
| Internet | Required for initial dependency resolution |
| Android device | Optional for local builds; required for device verification |

### Build the project

From the project root:

**Windows PowerShell**

```powershell
.\gradlew.bat clean test
.\gradlew.bat :app:assembleDebug
```

**Linux / macOS**

```bash
./gradlew clean test
./gradlew :app:assembleDebug
```

### Run the verification script

On Windows:

```powershell
.\scripts\verify.ps1
```

The verification script performs the configured build and test checks and writes available logs and APK checksum information to the `evidence/` directory.

### Debug APK

The generated debug APK is located at:

```text
app/build/outputs/apk/debug/app-debug.apk
```

### Android device testing

Connect an Android device with USB debugging enabled:

```powershell
.\gradlew.bat :app:connectedDebugAndroidTest
```

Device testing should be performed separately from JVM unit testing.

### Release APK

Create a `keystore.properties` file in the project root. This file is Git-ignored and must contain the signing configuration:

```properties
storeFile=path/to/release-keystore.jks
storePassword=YOUR_STORE_PASSWORD
keyAlias=YOUR_KEY_ALIAS
keyPassword=YOUR_KEY_PASSWORD
```

Then build:

```powershell
.\gradlew.bat :app:assembleRelease
```

**Release security:** Keep the keystore and credentials outside source control. Maintain secure backups of the signing key.

---

## 2. Technology Stack

| Area | Technology |
|---|---|
| Language | Kotlin |
| Android UI | Jetpack Compose |
| Design system | Material 3 |
| Build system | Gradle Kotlin DSL |
| Android Gradle Plugin | 8.7.3 |
| Kotlin | 2.0.21 |
| KSP | 2.0.21-1.0.28 |
| Compose BOM | 2024.10.01 |
| Compile SDK | 35 |
| Target SDK | 35 |
| Minimum SDK | 26 |
| Database | Room |
| Cryptography | Bouncy Castle and Android platform cryptography |
| Authentication | Master password and Android BiometricPrompt |
| Credential integration | Android Autofill Framework |

Dependency versions are centrally managed in:

```text
gradle/libs.versions.toml
```

---

## 3. Project Architecture

PHSPM separates security-critical functionality from Android-specific application features.

The core modules are independently testable Kotlin/JVM libraries, while Android-dependent functionality resides in the application module.

| Module | Type | Responsibilities |
|---|---|---|
| `:core` | Kotlin/JVM | Password and passphrase generation, strength estimation, EFF word list |
| `:core-crypto` | Kotlin/JVM | Argon2id, HKDF-SHA-256, AES-256-GCM, secure random generation, password encoding, KDF calibration |
| `:core-vault` | Kotlin/JVM | PHV v1 reader/writer, deterministic CBOR codec, transactional file replacement |
| `:core-database` | Kotlin/JVM | Credential schema, CRUD operations, groups, search, history, duplicate detection, Autofill matching |
| `:app` | Android | User interface, session management, Android Keystore integration, biometrics, storage, settings, and Autofill service |

### Android application packages

Application namespace:

```text
com.patronhubdevs.phspm
```

| Package | Responsibility |
|---|---|
| `security` | Session management, cryptographic key lifecycle, Keystore integration, biometrics, auto-lock, clipboard handling |
| `storage` | Vault file management, Room metadata registry, Storage Access Framework, application settings |
| `autofill` | Android AutofillService, structure parsing, credential selection activity |
| `ui` | Material 3 theme, reusable components, navigation, vault screens, password generator, backup and settings screens |

### Architectural decisions

**Security-critical Kotlin/JVM modules**

Cryptographic and vault-processing logic is isolated from Android UI components. This improves testability and allows potential reuse across other PatronHubDevs applications.

**Cryptographic implementation**

Bouncy Castle provides Argon2id and HKDF. AES-GCM uses the Android platform cryptographic provider. Bouncy Castle is the only non-AndroidX runtime dependency.

**Deterministic CBOR serialization**

The PHV serialization codec is implemented in-house, without a serialization compiler plugin or additional CBOR runtime dependency. It follows a strict deterministic encoding profile and is checked against `cbor2` and RFC 8949.

**Metadata-only Room database**

Room maintains the vault registry, including vault identifiers, names, timestamps, and biometric configuration. It does not serve as the primary credential store.

**Manual dependency container**

A manual dependency container avoids the additional build configuration and plugin overhead of a dependency-injection framework.

**Android SDK 35**

The project targets SDK 35 to maintain consistency with the selected Gradle and Android Gradle Plugin toolchain. Upgrading to SDK 36 should be treated as a coordinated toolchain update.

---

## 4. PatronHubDevs Vault (PHV)

PHV is the native encrypted storage format developed for PHSPM.

| Property | Specification |
|---|---|
| Format name | PatronHubDevs Vault |
| Format identifier | PHV |
| File extension | `.phvault` |
| Format version | PHV v1 |
| Serialization | Deterministic CBOR profile |
| Key derivation | Argon2id |
| Key derivation support | HKDF-SHA-256 |
| Authenticated encryption | AES-256-GCM |
| Storage model | Encrypted vault file |
| Compatibility | Native PHV implementation |

PHV is a proprietary format and is not intended to provide KDBX or KeePass compatibility.

The normative format specification and cryptographic design are documented separately.

---

## 5. Security Features

PHSPM incorporates several layers of protection:

- Argon2id-based master-password key derivation.
- AES-256-GCM authenticated encryption.
- HKDF-SHA-256 for key derivation.
- Cryptographically secure random number generation.
- Android Keystore integration.
- Optional biometric authentication.
- Session and key lifecycle management.
- Automatic vault locking.
- Clipboard protection.
- Transactional vault file replacement.
- Integrity verification during vault processing.
- Explicit key rotation when changing the master password.

### Key rotation

Changing the master password rotates the Data Encryption Key (DEK). Biometric unlock is disabled after the rotation and must be explicitly enabled again.

### Autofill security

PHSPM integrates with the Android Autofill Framework.

The service does not automatically submit credentials. It presents a locked suggestion, requires the user to unlock PHSPM, and returns only the credential explicitly selected by the user.

---

## 6. Independent Reference Implementation

The project includes:

```text
tools/phv_reference.py
```

This Python implementation independently handles PHV v1 reference operations.

It can:

- Regenerate PHV test vectors.
- Open and decrypt compatible `.phvault` files on a PC.
- Support cross-implementation verification of the vault format.

Example:

```bash
python tools/phv_reference.py open file.phvault
```

Use this tool only with vault files you own and are authorized to access. Protect decrypted output as sensitive information.

---

## 7. Technical Documentation

The `docs/` directory contains the project's engineering and security documentation.

| Document | Description |
|---|---|
| `PHV_FORMAT_SPEC.md` | Normative PHV binary format specification |
| `PHV_CRYPTOGRAPHIC_DESIGN.md` | Cryptographic primitives, encryption envelope, nonce lifecycle, and key rotation |
| `PHV_KEY_MANAGEMENT.md` | Key lifecycle, biometric authentication, and memory-hygiene limitations |
| `PHV_VERSIONING_AND_MIGRATION.md` | Vault format and schema versioning strategy |
| `PHV_SERIALIZATION_SCHEMA.md` | CBOR profile and credential data schema |
| `PHV_TEST_VECTORS.md` | Independent cryptographic and serialization test vectors |
| `PHV_THREAT_MODEL.md` | Assets, attack surfaces, threats, security controls, MASVS mapping, and open findings |
| `PHV_COMPATIBILITY_REPORT.md` | PHV compatibility and interoperability information |
| `VERIFICATION_REPORT.md` | Verification evidence, implementation status, blocked items, and device-testing checklist |

---

## 8. Known Limitations and Outstanding Work

PHSPM is still subject to development and verification limitations.

| Area | Current limitation |
|---|---|
| Build verification | No verified APK from the original development environment |
| Device verification | Physical-device testing has not been completed |
| Security assessment | No independent security audit or certification |
| Attachments | Attachment data is supported by the schema and survives load/save, but no attachment-management UI exists |
| Autofill | Does not save newly submitted logins |
| Autofill suggestions | No inline keyboard suggestions |
| Domain matching | No Public Suffix List integration |
| Rollback protection | Restoring an older valid vault file cannot currently be detected |
| Memory protection | Reliable erasure of secrets from Android process memory cannot be guaranteed |
| Release optimization | Release builds are not minified |

These limitations must be addressed or clearly disclosed before making stronger product-security claims.

---

## 9. Project Status

<escape>**Development status:** Implementation and verification are separate milestones.</escape>

- **Implemented:** Features and modules present in the source code.
- **Tested:** Functionality supported by recorded test evidence.
- **Blocked:** Verification that requires unavailable infrastructure, Android tooling, or physical-device access.
- **Not verified:** Functionality that has not yet been independently demonstrated.

Consult `docs/VERIFICATION_REPORT.md` for the authoritative status of each feature.

PHSPM must not be described as production-audited, certified, or fully device-verified until the corresponding evidence exists.

---

## 10. Product Information

**Product:** PatronHubDevs Secured Password Manager  
**Abbreviation:** PHSPM  
**Vault format:** PatronHubDevs Vault (PHV)  
**File extension:** `.phvault`  
**Platform:** Android  
**Developer:** PatronHubDevs IT Services  
**Application ID:** `com.patronhubdevs.phspm`

**Product philosophy:** Local ownership. Strong encryption. Minimal exposure. User-controlled security.

---

*PatronHubDevs — Building practical, privacy-focused software.*
