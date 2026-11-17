# PHV Versioning and Migration

There are two independent version numbers.

| Number | Where | Covers | Current |
|---|---|---|---|
| `format_version` | file header, offset 8 | container layout, algorithms, key schedule | 1 |
| `schemaVersion` | payload, key 0 | the application's data model | 1 (PHSPM) |

## Container format

- Readers accept exactly the versions they implement. Version 0 is malformed; anything else unknown is
  `UnsupportedVersion`. No fallback, no best-effort parsing.
- `header_length` lets a future version have a longer header; in version 1 it must be 160.
- `flags` is reserved (must be 0) so that version 1 readers reject files using features they do not know.
- New algorithms get new `kdf_id` / `aead_id` values. Because both ids are authenticated, an attacker cannot
  downgrade a file to a weaker registered algorithm without failing authentication.
- A change to layout, key schedule, AAD ranges or `info` strings requires a new `format_version`.

Upgrading a file to a future format: open with the old reader path, write with the new writer through the
transactional save. The previous file stays as `.bak` until the next successful save.

## KDF parameter upgrades

Costs are per file. Changing the master password (or re-entering the same one in that flow) re-benchmarks the
device and rewrites the vault with a new DEK and salt. Readers accept any costs inside the version-1 window,
so files created on faster or slower devices remain interoperable.

## Payload schema (PHSPM)

- Version-1 readers reject unknown keys and missing keys. Any change to the data model therefore increments
  `schemaVersion`.
- A newer `schemaVersion` than the app supports is rejected with a clear message; the file is not modified.
- An older version is migrated in memory by a chain of `SchemaMigration(fromVersion)` steps
  (`VaultCodec.MIGRATIONS`), each transforming the decoded CBOR tree by exactly one version. A missing step or
  a step that does not advance the version aborts the load. The migrated document is written back only on the
  next save, through the transactional path, so a failed migration cannot damage the file.
- Schema 1 is the first schema, so the migration list is empty. The mechanism itself is exercised by
  `schemaMigrationPipelineRunsRegisteredStepsInOrder` with a test-only step.

## Compatibility promise

Within `format_version` 1 and schema 1: any conforming writer's files open in any conforming reader. No
promise is made across versions other than explicit rejection or documented migration.
