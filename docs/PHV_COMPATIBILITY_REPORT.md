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

## KeePass interoperability (added 2026-11-17)

The earlier rule "no KDBX" was reversed by the product owner. PHV remains the native format; KeePass support is an
import/export bridge implemented in `core-vault/kdbx` and `core-database/KdbxConverter.kt` on Bouncy Castle and JCA
primitives, without any KeePass library.

| Capability | Status | Evidence |
|---|---|---|
| KeePass key files (XML 2.0 .keyx, XML 1.0 .key, 32-byte, 64-hex, any other file hashed) | read and write; PHSPM creates XML 2.0 | `KeePassKeyFileTest`; all key-file kinds in the sample set open |
| Import KDBX 3.1 (AES-256, AES-KDF, Salsa20 inner stream) | yes | real sample `test3.kdbx` read identically to pykeepass |
| Import KDBX 4.0 (AES-256 / ChaCha20; Argon2d / Argon2id / AES-KDF; ChaCha20 inner stream) | yes | 7 real samples read identically to pykeepass |
| Import KDBX 4.1 | accepted (same container; newer XML elements ignored) | not tested: no 4.1 sample |
| Twofish (plugin cipher), KeePass 1.x .kdb | rejected with a clear message | `twofishAndNonKdbxAreReportedClearly` |
| Export KDBX 4.0 (AES-256, Argon2id, gzip, ChaCha20 inner stream) | yes | pykeepass 4.2.0 opens it with the PHSPM-generated .keyx (`evidence/kdbx-crosscheck-sandbox.log`) |
| Opening exports in KeePass / KeePassXC / KeePassDX themselves | **not verified** | to do on a PC/phone |

Field mapping is documented in `KdbxConverter`. Not carried over: KeePass recycle bin, icons, colours, auto-type
settings, and entry custom data other than PHSPM's own. Attachments over 8 MiB stop an import.

Test fixtures `core-database/src/test/resources/kdbx/*.kdbx|key|keyx` come from the pykeepass test suite (GPL-3.0).
They are used only by tests and are not packaged into the app.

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
