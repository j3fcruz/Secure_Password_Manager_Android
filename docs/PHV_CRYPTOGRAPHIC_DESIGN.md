# PHV Cryptographic Design

## 1. Principle

PHV is a proprietary container. Its cryptography is not: every primitive is a public standard used through
a maintained library. Nothing in the code base implements a cipher, hash, MAC or KDF by hand.

| Purpose | Primitive | Implementation |
|---|---|---|
| Password hashing | Argon2id v1.3 (RFC 9106) | Bouncy Castle `Argon2BytesGenerator` |
| Key separation | HKDF-SHA-256 (RFC 5869) | Bouncy Castle `HKDFBytesGenerator` |
| Encryption + integrity | AES-256-GCM (NIST SP 800-38D) | platform JCA provider (Conscrypt on Android) |
| Randomness | OS CSPRNG | `java.security.SecureRandom` |
| Device-bound biometric key | AES-256-GCM | Android Keystore (hardware-backed where available) |

## 2. Envelope

```
master password ──Argon2id(salt, m, t, p)──► master ──HKDF("PHV1 key-encryption-key")──► KEK
                                                                                          │ AES-GCM, aad = header[0,80)
random DEK ◄──────────────────────────────── wrapped_dek ◄────────────────────────────────┘
    │
    └─HKDF("PHV1 payload-encryption-key")──► payload key ──AES-GCM, aad = header[0,160)──► payload
```

Why an envelope: the payload is re-encrypted on every save without the master password being present; a
second way in (the device-bound biometric copy of the DEK) can exist without touching the portable file; and
a password change does not depend on the old ciphertext.

Why HKDF after Argon2id and after the DEK: each AES key has exactly one purpose, named in its `info` string.
Future uses of the DEK (for example per-attachment keys) get their own label instead of sharing a key.

## 3. What is authenticated

- The payload tag covers the entire 160-byte header and the ciphertext. Changing any header bit — version,
  algorithm ids, KDF costs, content type, vault id, salt, nonces, wrapped DEK, length — fails authentication.
- The DEK-wrap tag covers header bytes [0, 80), so a key slot cannot be transplanted under a different
  header prefix, and lowering the KDF costs in the header cannot produce a valid unwrap.
- Splicing the key slot of vault B into vault A (same password) is rejected: A's payload tag does not cover
  B's slot bytes. Covered by test `keySlotTransplantFromAnotherVaultIsRejected`.

Not protected: rollback. An attacker who can write the file can replace it with an older, genuine version of
the same vault. Detecting that needs state outside the file, which a portable format cannot carry.

## 4. Argon2id parameters

- Acceptance window (read and write): memory 19 MiB – 1 GiB, iterations 2 – 64, parallelism 1 – 16. The lower
  bound is the weakest OWASP-recommended Argon2id setting (19 MiB, t = 2, p = 1).
- Default when no benchmark is available: 64 MiB, t = 3, p = 1.
- PHSPM benchmarks the device at vault creation and at every master-password change
  (`KdfCalibration.calibrate`): one pass at 64 MiB is timed and the iteration count is set so an unlock takes
  about one second, never below t = 3. If 64 MiB is too slow or cannot be allocated, 32 MiB is used.
- p = 1 because the Bouncy Castle implementation fills lanes sequentially; a higher p would not make an
  honest unlock faster.
- A reader also applies a local memory ceiling (PHSPM: half of the large-heap budget, at most 256 MiB) so a
  hostile file cannot make it allocate 1 GiB.

Argon2id slows guessing; it does not rescue a weak master password.

## 5. Nonce lifecycle

| Key | Nonce | How often the key encrypts |
|---|---|---|
| KEK | `wrap_nonce`, 96 random bits | exactly once: a new salt, hence a new KEK, is generated whenever a DEK is wrapped |
| payload key | `payload_nonce`, 96 random bits | once per save |

With random 96-bit nonces, the probability of a repeat under one payload key stays below 2⁻³² for up to 2³²
saves (NIST SP 800-38D limit). A vault saved once a second would take over a century to reach that. The DEK,
and therefore the payload key, is replaced on every master-password change. The writer additionally refuses
to emit the same nonce as the previous file.

## 6. Key rotation and KDF upgrades

Changing the master password writes a new file with a new DEK, salt, nonces and freshly benchmarked KDF
costs. The same operation with an unchanged password is the KDF-upgrade path. Old exported copies remain
decryptable with the old password; rotation cannot reach copies the app does not control.

## 7. Failure handling

- Any AEAD failure yields no plaintext. Errors are typed (`PhvException`) and carry no secret material.
- KEK, master output, payload key and password bytes are overwritten after use (best effort, see
  PHV_KEY_MANAGEMENT.md).
- Parameters are validated before Argon2id runs; tests assert this by timing.

## 8. Not done, on purpose

No custom ciphers, no compression before encryption, no unauthenticated modes, no key files, no
"security questions", no recovery key, no password reset.
