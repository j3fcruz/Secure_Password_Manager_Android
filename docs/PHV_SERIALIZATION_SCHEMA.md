# PHSPM Payload Schema (content type "PHSP"), schema version 1

The plaintext inside a PHSPM vault is one CBOR data item (RFC 8949) in deterministic form.

## CBOR profile

Allowed: unsigned and negative integers within the signed 64-bit range, byte strings, UTF-8 text strings,
arrays, maps, `true`, `false`, `null`. Map keys are unsigned integers (or text, in the metadata map only).

Required: definite lengths; shortest-form integers and lengths; map keys strictly ascending by their encoded
bytes (which also forbids duplicates); valid UTF-8; no trailing bytes.

Rejected: tags, floats, indefinite lengths, other simple values, nesting deeper than 16, more than 4 000 000
items, declared lengths exceeding the remaining input.

Timestamps are milliseconds since the Unix epoch (UTC). UUIDs are 16-byte strings (big-endian).
Every map below must contain exactly the listed keys.

## Vault (root map)

| Key | Type | Meaning |
|---:|---|---|
| 0 | uint | schema version = 1 |
| 1 | bytes(16) | vault UUID; must equal `vault_id` in the PHV header |
| 2 | text | vault name |
| 3 | int | created |
| 4 | int | last modified |
| 5 | uint | PHV format version the vault was created with |
| 6 | array of Group | max 10 000 |
| 7 | array of Entry | max 100 000 |
| 8 | map text → text | custom metadata |

## Group

| Key | Type | Meaning |
|---:|---|---|
| 0 | bytes(16) | group UUID |
| 1 | text | name |
| 2 | bytes(16) or null | parent group (null = top level) |
| 3 | int | created |
| 4 | int | last modified |

## Entry

| Key | Type | Meaning |
|---:|---|---|
| 0 | bytes(16) | entry UUID |
| 1 | text | title |
| 2 | text | username |
| 3 | text | password |
| 4 | text | website URL |
| 5 | text | email |
| 6 | text | notes |
| 7 | text | category |
| 8 | bytes(16) or null | group |
| 9 | array of text | tags |
| 10 | array of CustomField | |
| 11 | int | created |
| 12 | int | last modified |
| 13 | int or null | expiry |
| 14 | bool | favorite |
| 15 | array of HistoryItem | oldest first, max 20 |
| 16 | array of Attachment | max 100, each ≤ 8 MiB |
| 17 | array of text | Android application ids for autofill |

CustomField: `{0: name (text), 1: value (text), 2: protected (bool)}`.
Attachment: `{0: file name (text), 1: MIME type (text), 2: data (bytes)}`.

HistoryItem (content of the entry before a change):
`{0: title, 1: username, 2: password, 3: url, 4: email, 5: notes, 6: category, 7: tags, 8: custom fields,
9: expiry or null, 10: modified}`.

## Integrity rules checked after decoding

Group and entry UUIDs are unique; every parent and every entry's group exists; the group hierarchy has no
cycles; text fields are at most 1 000 000 characters.

## Notes

- The schema belongs to PHSPM. Other applications using the PHV container define their own content type.
- Attachments are part of the schema and are preserved on load/save. PHSPM 1.0.0 has no screen for adding or
  viewing them.
