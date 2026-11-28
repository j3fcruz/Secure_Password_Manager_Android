# Quick unlock (PIN + biometrics)

Master password = the only cryptographic root. PIN and biometrics are device-local conveniences.

| Layer | Biometrics | PIN |
|---|---|---|
| What is stored | DEK sealed by a Keystore key that needs a strong biometric | DEK sealed by Argon2id(PIN, salt) then by a non-exportable Keystore key |
| Where | `files/biometric/<id>.bin` | `files/pin/<id>.pin` (+ `<id>.cnt` attempt counter) |
| Brute force | Keystore/TEE limits | Counted BEFORE each check; delay 30 s (3rd miss), 60 s (4th); 5th miss deletes blob + key |
| Copied app data | useless without the device key | useless without the device key |
| Forced master password | reboot (BOOT_COUNT change), 14 days, clock rollback, master password change, biometric re-enrolment | reboot, 14 days, clock rollback, master password change, 5 wrong PINs |

`security/PinVault.kt` is pure Kotlin (JVM-tested with a software key standing in for the Keystore);
`security/AndroidPin.kt` binds it to the Android Keystore. The PIN must be 6 digits, not a repeat, straight sequence
or repeating pattern. The PIN is never stored, logged or kept in settings.

Residual risks: a rooted device can reset the attempt counter file (the Keystore key still cannot be extracted);
memory remains readable while the vault is unlocked (see About › limitations).
