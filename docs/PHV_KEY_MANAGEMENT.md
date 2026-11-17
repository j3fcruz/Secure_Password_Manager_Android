# PHV / PHSPM Key Management

## Keys and where they live

| Secret | Created | Stored | In memory | Destroyed |
|---|---|---|---|---|
| Master password | by the user | never | while typed (Compose `String`), then a `CharArray` wiped after key derivation | array wiped; the `String` copies are left to the garbage collector |
| Argon2id output, KEK | on unlock / create / password change | never | for the duration of one unwrap or wrap | overwritten immediately |
| DEK | at vault creation and at each password change | only wrapped: in the file (under the KEK) and, optionally, on the device (under the biometric key) | while the vault is unlocked, in `VaultSession` | overwritten on lock |
| Payload key | derived per encrypt/decrypt | never | one operation | overwritten immediately |
| Biometric key | when biometric unlock is enabled | Android Keystore, non-exportable | never leaves the Keystore | deleted on disable, password change, vault removal, or invalidated by the OS |
| Decrypted vault | on unlock | never in plaintext | as Kotlin objects while unlocked | references dropped on lock |

Room holds only: local id, vault UUID, vault name, timestamps, biometric-enabled flag.

## Locking

`VaultSession.lock()` overwrites the DEK and drops the document. It is triggered by the lock button, the
inactivity timer, leaving the app (if so configured), screen-off, and after removing a vault. A save in flight
works on its own copy of the DEK, so a lock during a save can never produce a file encrypted under a wiped key.

## Biometric unlock

1. A 256-bit AES-GCM key is generated in the Android Keystore with `setUserAuthenticationRequired(true)`,
   authentication required for every use, class-3 biometrics only, and
   `setInvalidatedByBiometricEnrollment(true)`.
2. After a successful `BiometricPrompt` bound to that key (`CryptoObject`), the DEK is encrypted with it. The
   result is stored in app-private storage (`files/biometric/<localId>.bin`), bound by AAD to the local vault
   id and the vault UUID.
3. Unlocking reverses this. The DEK that comes out must still authenticate the vault file.

Consequences:
- Nothing biometric is written into the `.phvault` file. An exported vault opens on another device with the
  master password only.
- New fingerprint/face enrolment, a removed key or an unreadable blob → the enrolment is deleted and the
  master password is required.
- After a master-password change the DEK is new, so the old device copy is deleted and biometric unlock has to
  be enabled again.
- Biometric unlock is a convenience with the security of the device's Keystore and biometric sensor. It does
  not strengthen and does not replace the master password.

## No recovery

There is no reset, hint, escrow or backdoor. A forgotten master password means the vault cannot be opened.

## Limits of memory hygiene (honest statement)

- Kotlin/Java `String`s are immutable and cannot be wiped. The master password while it is being typed, every
  credential of the unlocked vault, and anything shown on screen exist as `String`s.
- The garbage collector may copy objects; overwriting an array clears the current copy only.
- Non-ASCII master passwords pass through `java.text.Normalizer`, which creates a `String`.
- The clipboard is outside the app's control once written; clearing is best effort and does not run if the
  process is killed before the timer fires.
- A rooted device, a debugger, malware with accessibility or screen-capture rights, or a memory dump of the
  unlocked app can read secrets. PHSPM does not claim otherwise.
