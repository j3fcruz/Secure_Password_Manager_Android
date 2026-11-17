# PHV Compatibility Report

## What PHV is compatible with

| Counterpart | Status | Evidence |
|---|---|---|
| PHSPM Kotlin reader ↔ PHSPM Kotlin writer | compatible | round-trip tests (JVM) |
| Kotlin implementation ↔ independent Python reference (`tools/phv_reference.py`) | compatible in both directions, byte-identical output for identical inputs | `opensFilesWrittenByIndependentReferenceImplementation`, `writesByteIdenticalFilesToIndependentReferenceImplementation`, `encodesByteIdenticallyToIndependentEncoder` |
| Argon2id vs RFC 9106 §5.3 and the reference C implementation | matches | `argon2idMatchesRfc9106Vector`, `argon2idMatchesReferenceImplementation` |
| HKDF-SHA-256 vs RFC 5869 A.1 and OpenSSL | matches | `hkdfMatchesRfc5869Case1`, `hkdfWithoutSaltMatchesOpenSsl` |
| AES-256-GCM vs OpenSSL | matches | `gcmMatchesOpenSsl` |
| Android (Conscrypt AES-GCM, ART) ↔ desktop JVM | **not yet verified** | instrumentation test `vaultSurvivesLockAndReopenWithAndroidCryptoProvider` is written, not run |
| Bouncy Castle 1.78.1 (the version the Gradle build pins) | **not yet verified**; local runs used the Bouncy Castle classes of mid-2021 (≈1.69) because Maven Central was unreachable | same API; `./gradlew test` on a networked machine settles it |

## What PHV is deliberately not compatible with

KDBX / KeePass / KeePassDX, and every other password manager's database or export format. PHSPM has no
import or export for them and no dependency on their libraries. There is no plaintext (CSV/JSON) export.

## Portability

A `.phvault` file contains everything needed to open it except the master password. It does not depend on
the device, the Android Keystore, the app installation or the Room database. Biometric enrolment is
per-device and is not carried by the file.

## Requirements for a second implementation

Argon2id v1.3 with arbitrary m/t/p, HKDF-SHA-256, AES-256-GCM with AAD, Unicode NFC normalisation, and a CBOR
library that can emit deterministic encoding (or the ~200-line codec in `core-vault`). The Python reference
is 60 lines of format code and can serve as a template.

## Forward compatibility

Version-1 readers reject every other `format_version` and every non-zero flag, and PHSPM schema-1 readers
reject newer schemas, always without modifying the file.
