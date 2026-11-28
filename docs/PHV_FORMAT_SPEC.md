# PatronHubDevs Vault (PHV) — File Format Specification, versions 1 and 2

Status: normative. Owner: PatronHubDevs. File extension: `.phvault`. Format identifier: `PHV`.

A PHV file is one fixed-size header followed by one AEAD ciphertext. The header says how to derive the
key and is authenticated in full; the ciphertext holds an application-defined payload.

## 1. Conventions

- All integers are unsigned and big-endian.
- Offsets and lengths are in bytes. `[a, b)` is the half-open byte range from `a` to `b`.
- "MUST reject" means the reader stops, releases no plaintext and reports the listed error.

## 2. File layout

| Offset | Size | Field | Value / rule |
|---:|---:|---|---|
| 0 | 8 | magic | `89 50 48 56 0D 0A 1A 0A` (`\x89PHV\r\n\x1A\n`) |
| 8 | 2 | format_version | `1`, or `2` when a key file is required |
| 10 | 2 | header_length | `160` in version 1 |
| 12 | 1 | kdf_id | `1` = Argon2id, version 1.3 (0x13) |
| 13 | 1 | aead_id | `1` = AES-256-GCM, 96-bit nonce, 128-bit tag |
| 14 | 2 | flags | version 1: `0`; version 2: `0x0001` (KEY_FILE). Anything else MUST be rejected |
| 16 | 4 | kdf_memory_kib | Argon2 memory in KiB, 19 456 … 1 048 576 |
| 20 | 4 | kdf_iterations | Argon2 passes, 2 … 64 |
| 24 | 4 | kdf_parallelism | Argon2 lanes, 1 … 16 |
| 28 | 4 | content_type | application payload type, non-zero (section 7) |
| 32 | 16 | vault_id | random identifier (UUID bytes) of the vault |
| 48 | 32 | kdf_salt | random |
| 80 | 12 | wrap_nonce | random |
| 92 | 48 | wrapped_dek | AES-256-GCM(KEK) of the 32-byte DEK: 32 bytes ciphertext, 16 bytes tag |
| 140 | 12 | payload_nonce | random, new for every write |
| 152 | 8 | payload_length | length of the payload ciphertext including its 16-byte tag |
| 160 | payload_length | payload | AES-256-GCM(payload key) ciphertext, then 16-byte tag |

The file ends exactly at `160 + payload_length`.

Limits: plaintext payload ≤ 64 MiB (67 108 864 bytes); `payload_length` ≤ 67 108 880; file ≤ 67 109 040 bytes;
header is exactly 160 bytes.

## 3. Keys

```
password_bytes = UTF-8( NFC( master password ) )
master         = Argon2id(password_bytes, kdf_salt, m = kdf_memory_kib, t = kdf_iterations,
                          p = kdf_parallelism, version = 0x13, output = 32 bytes)
KEK (v1)       = HKDF-SHA-256(ikm = master, salt = kdf_salt, info = "PHV1 key-encryption-key", L = 32)
KEK (v2)       = HKDF-SHA-256(ikm = master || K_file, salt = kdf_salt, info = "PHV2 key-encryption-key", L = 32)
DEK            = 32 random bytes
payload_key    = HKDF-SHA-256(ikm = DEK, salt = none, info = "PHV1 payload-encryption-key", L = 32)
```

`K_file` is the 32-byte key a KeePass-compatible key file stands for, computed exactly as KeePass 2.x does: XML
version 2.0 → hex `Data` (its `Hash` attribute, the first 4 bytes of SHA-256 of the key, MUST match); XML version 1.0
→ base64 `Data`; a 32-byte file → the file; a 64-character hexadecimal file → decoded; any other file → SHA-256 of
the file. Because the version and flags are inside the authenticated range `[0, 80)`, the key-file requirement
cannot be removed from a file without failing authentication.

The `info` strings are ASCII without a terminator. "salt = none" is the RFC 5869 default (HashLen zero bytes).

## 4. Authenticated encryption

```
wrapped_dek = AES-256-GCM-Encrypt(key = KEK,         nonce = wrap_nonce,    aad = file[0, 80),  plaintext = DEK)
payload     = AES-256-GCM-Encrypt(key = payload_key, nonce = payload_nonce, aad = file[0, 160), plaintext = P)
```

`file[0, 80)` is everything up to and including `kdf_salt`. `file[0, 160)` is the whole header. Every header
byte is therefore authenticated by the payload tag, and everything that influences key derivation is also
authenticated by the DEK wrap.

## 5. Reading — required order

A reader MUST perform these steps in order and MUST NOT derive a key or allocate payload-sized memory before
step 12 has passed.

1. File size > limit → `ResourceLimitExceeded`.
2. The first `min(size, 8)` bytes differ from the magic → `InvalidSignature`.
3. Size < 12 → `Truncated`.
4. `format_version` = 0 → `MalformedHeader`; any other value than 1 or 2 → `UnsupportedVersion`. A reader MUST NOT
   attempt to interpret an unknown version.
5. `header_length` ≠ 160 → `MalformedHeader`.
6. Size < 160 → `Truncated`.
7. `kdf_id` ≠ 1 or `aead_id` ≠ 1 → `UnsupportedAlgorithm`.
8. `flags` not equal to the value required for the version → `MalformedHeader`.
   Version 2 without a key file → `KeyFileRequired` (before any key derivation).
9. KDF parameters outside the ranges of section 2 → `InvalidKdfParameters`; above the reader's local memory
   limit → `ResourceLimitExceeded`.
10. `content_type` = 0 → `MalformedHeader`.
11. `payload_length` < 16 → `MalformedHeader`; > 67 108 880 → `ResourceLimitExceeded`.
12. Size < 160 + `payload_length` → `Truncated`; size > that → `MalformedHeader` (trailing data).
13. Derive the KEK; decrypt `wrapped_dek`. Tag failure → `WrongPasswordOrCorruptKeySlot`.
14. Derive the payload key; decrypt the payload. Tag failure → `PayloadAuthenticationFailed`.
15. Hand the plaintext to the application, which validates it against its own schema.

A wrong password and a damaged key slot are indistinguishable by design (step 13).

## 6. Master password encoding

The password is normalised to Unicode NFC and encoded as UTF-8. No trimming, case folding or terminator.
Unpaired surrogates are rejected. The empty password is technically valid; applications SHOULD refuse it.

## 7. Content types

| Value | Meaning |
|---|---|
| `0x00000000` | invalid |
| `0x50485350` (`"PHSP"`) | PHSPM credential vault, deterministic CBOR (see PHV_SERIALIZATION_SCHEMA.md) |

Other PatronHubDevs applications register their own value. A reader that does not know a content type MUST
NOT guess at the payload.

## 8. Writing

- New vault, master-password change, KDF upgrade: generate a new DEK, salt, wrap nonce and payload nonce;
  write a complete new file. `vault_id` is kept across password changes.
- Saving modified contents: keep bytes `[0, 140)` unchanged (same key slot), draw a new random
  `payload_nonce`, re-encrypt. A writer MUST NOT reuse a payload nonce with the same DEK.
- Replacement on disk MUST be transactional: write a temporary file, flush to storage, read it back, verify it
  decrypts to the intended contents, then atomically rename it over the original.

## 9. Test vectors

See PHV_TEST_VECTORS.md and `tools/phv_reference.py`.
