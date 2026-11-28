# Key files and KeePass compatibility (2026-11-17)

## Decisions (product owner)

- Key file: optional per vault (password alone, or password + key file).
- KeePass: import and export .kdbx.
- Key files: KeePass-compatible; PHSPM creates KeePass XML 2.0 (.keyx) files.

## Behaviour

| Action | With a key file |
|---|---|
| Create vault | "Also require a key file": create a new .keyx (saved where you choose) or choose an existing KeePass key file. Vault is written as PHV version 2. |
| Unlock | The remembered key file is preselected; it can be changed. Password and key file are both required. |
| Biometric unlock | Unchanged: it releases the device copy of the vault key, so the key file is not asked for on that device. |
| Change master password | Uses the remembered key file; the vault keeps requiring it. |
| Export .phvault | Unchanged byte copy. The screen warns that the key file is not inside the export. |
| Export .kdbx | Confirm the master password; the KDBX opens in KeePass with the same password and the same key file. |
| Import .phvault | Choose the key file if the vault uses one. |
| Import .kdbx | Password and/or key file as in KeePass. Becomes a new PHV vault with the same password and key file. |

The app stores only the key file's location (a document URI with persisted read permission), never its contents.
If the permission is lost, the user is asked to choose the file again.

## Security notes

- A key file adds a second factor only if it is stored separately from the vault and its exports.
- KeePass hashes the password's UTF-8 without Unicode normalisation; PHV normalises to NFC. Passwords that differ
  only in normalisation behave differently in the two formats; ASCII passwords are unaffected.
- KDBX import enforces limits before key derivation (file 64 MiB, XML 128 MiB, Argon2 memory per device limit,
  AES-KDF ≤ 200 000 000 rounds). XML with a DOCTYPE is rejected.
- KDBX export uses Argon2id with the same device-calibrated cost as new PHV vaults.

## Verification status

See `docs/PHV_COMPATIBILITY_REPORT.md`. Not yet verified: opening exports in KeePass, KeePassXC and KeePassDX on a
real machine, the Android UI flows, the Room 1→2 migration on an existing install.
