# PHSPM / PHV Threat Model

References used as checklists: OWASP MASVS 2.x and MASTG. This is a self-assessment by the developer of the
code. It is not an audit and not a certification.

## Assets

1. Credentials in the vault (passwords, usernames, notes, custom fields, attachments).
2. The master password.
3. The DEK (while unlocked, and its wrapped copies).
4. Vault metadata: vault name, entry count (inferable from file size), timestamps of the file.

## Trust assumptions

The Android OS, its Keystore, the biometric subsystem, Conscrypt and the Bouncy Castle library behave
correctly. The device is not rooted or compromised while the vault is unlocked. The user picks a strong
master password.

## Attack surface

| Surface | Input | Handling |
|---|---|---|
| `.phvault` files (import, SAF) | attacker-controlled bytes | size cap while reading; strict header validation before KDF; AEAD before parsing; strict CBOR + schema validation after decryption |
| Autofill requests | `AssistStructure` from any app | defensive traversal with node/depth caps; web domains trusted only from known browsers; no vault access in the service; explicit user selection; never fills into PHSPM itself |
| `AutofillAuthActivity` | launched via PendingIntent | not exported; structure re-parsed; result contains only the chosen credential |
| Clipboard | other apps can read it (OS-dependent) | marked sensitive; cleared after a timeout and on lock |
| Screen | screenshots, recents, screen recording | `FLAG_SECURE` on both activities |
| Android backup / device transfer | OS-level copies | `allowBackup=false`, extraction rules exclude everything |
| Logs | logcat | the app does not log; error messages are fixed strings |
| Network | — | no INTERNET permission, no network code |
| Exported components | launcher activity, autofill service (guarded by `BIND_AUTOFILL_SERVICE`) | nothing else exported |

## Threats and mitigations

| # | Threat | Mitigation | Residual risk |
|---|---|---|---|
| T1 | Stolen vault file, offline guessing | Argon2id (≥ 19 MiB; device-calibrated, typically 64 MiB × ≥ 3) + AES-256-GCM | weak master password |
| T2 | File modified to corrupt or steer the app | whole header + ciphertext authenticated; no plaintext parsed before authentication | none known beyond denial of service |
| T3 | Hostile file exhausts memory/CPU | limits checked before allocation and before Argon2id; local Argon2 memory ceiling | a file with maximum allowed costs makes one unlock attempt slow |
| T4 | Rollback to an older genuine file | not mitigated (no external state) | attacker with file write access can restore old contents |
| T5 | Lost/stolen phone, locked vault | DEK not in memory; file encrypted; biometric key needs class-3 biometric and is hardware-bound where available | device-level Keystore/biometric weaknesses |
| T6 | Phone used by someone else while vault is unlocked | inactivity lock, lock on screen-off, optional lock on leaving the app | window until the lock fires |
| T7 | Malicious app asks autofill for another site's password | domain matching only for known browsers; apps matched by application id only; the user sees the target and must pick | the user can still manually choose a credential for the wrong app; an impostor app with a stolen application id on a device that allows it |
| T8 | Phishing page in a real browser | host must equal, or be a subdomain of, the saved host | look-alike domains the user saved themselves; sites sharing a registrable domain with untrusted subdomains |
| T9 | Clipboard snooping | sensitive flag, timed clearing | apps reading the clipboard before it is cleared; clipboard history features of keyboards/OS |
| T10 | Screen capture / shoulder surfing | `FLAG_SECURE`; passwords masked by default | cameras, accessibility-service malware |
| T11 | Memory inspection (root, debugger, cold boot) | secrets wiped where the platform allows; short-lived key material | `String`s cannot be wiped; unlocked vault is in memory in plaintext |
| T12 | Crash or power loss during save | write-temp → fsync → read back → verify decrypt → backup → atomic rename | file-system or hardware faults beyond fsync semantics |
| T13 | Biometric bypass replaces master password | biometric copy is device-only, invalidated on new enrolment, never weakens the file's encryption | strength of the device's biometric sensor |
| T14 | Deleted credential recovered | removed from the logical vault after the save | old blocks on flash, the `.bak` of the previous save (until the next save), older exports |
| T15 | Supply chain (dependencies) | few dependencies, no ad/analytics SDKs, versions pinned in the catalog | dependency compromise; no dependency verification metadata yet |

## MASVS mapping (self-assessed)

| Group | How it is addressed | Gaps |
|---|---|---|
| STORAGE | credentials only inside the AEAD payload; Room holds non-sensitive metadata; backups disabled; no logs | vault name and timestamps are visible without the password |
| CRYPTO | standard primitives, maintained libraries, random keys/nonces, independent test vectors | no third-party review |
| AUTH | master password required; biometric via Keystore `CryptoObject`; auto-lock | no attempt throttling beyond Argon2id cost |
| PLATFORM | minimal exported components; `FLAG_SECURE`; SAF instead of storage permissions; autofill restrictions | browser allowlist is static |
| PRIVACY | no network, no identifiers, no telemetry | — |
| CODE | strict parsers, typed errors, unit tests with tamper/fuzz-style cases | release build is not minified/obfuscated; no root/tamper detection (RESILIENCE not targeted) |

## Unresolved findings (known and open)

1. **F-1 Rollback is undetectable** (T4). By design of a portable single-file format.
2. **F-2 Secrets as `String`** in UI state and the decrypted model (T11).
3. **F-3 Clipboard clearing depends on the process staying alive.**
4. **F-4 Autofill domain matching has no public-suffix list**; a credential saved for `example.co.uk` is offered
   on any subdomain of it, and one saved for a shared-hosting parent domain would be offered on sibling sites.
5. **F-5 No unlock-attempt counter or delay** in the UI; guessing through the UI is limited only by KDF time.
6. **F-6 `.bak` keeps the previous version** of the vault (same encryption) until the next save.
7. **F-7 Android build, instrumentation tests and all on-device behaviour are unverified** at the time of
   writing; see VERIFICATION_REPORT.md.
8. **F-8 Bouncy Castle Argon2 is pure Java**: slower than native code, so for the same unlock time the cost
   parameters are lower than a native implementation would allow.
