# PatronHubDevs APK Integrity Identity Standard v1 — PHSPM

## 1. Architecture (one responsibility per piece)
| Responsibility | Piece |
|---|---|
| Release metadata, checksum, certificate, scheme detection, schema validation | `tools/apk_identity.py` (stdlib only) |
| Manifest + report generation (final signed APK only) | `tools/make_release_manifest.py`, run by Gradle task `generateReleaseManifest` after `assembleRelease` |
| Independent verification | `tools/verify_apk.py` (`verify_apk.ps1` wrapper on Windows) |
| About presentation | `about/IntegrityCollector.kt`, `about/ReleaseIntegrity.kt`, `about/ApkSignatureScheme.kt`, `ui/screens/ReleaseIntegrityCard.kt` |
| Public identity config | `release-identity.properties` (official certificate SHA-256, channel) |

## 2. Canonical manifest schema v1 (exactly 13 fields, keys sorted, UTF-8, LF)
`apkFileName`, `apkSha256`, `apkSizeBytes`(int), `applicationName`, `buildTimestampUtc` (`YYYY-MM-DDTHH:MM:SSZ`),
`packageId`, `publisher` (= `PatronHubDevs IT Services`), `releaseChannel` (stable|beta|internal), `schemaVersion` (= 1, int),
`signatureScheme` (v1|v2|v3|v3.1, most advanced present), `signingCertSha256`, `versionCode`(int), `versionName`.
Hashes are 64 lowercase hex digits. No extra, missing or retyped fields are accepted by the verifier.

## 3. Release workflow
1. `keystore.properties` (never committed): `storeFile`, `storePassword`, `keyAlias`, `keyPassword`.
2. `release-identity.properties`: set `officialCertSha256` (`keytool -list -v -keystore release.jks -alias <alias>`, the `SHA256:` line).
3. `gradlew :app:assembleRelease` → signed `app/build/outputs/apk/release/app-release.apk`, then automatically
   `app/build/release/{app-release.apk (unchanged copy), release-manifest.json, release-report.txt, app-release.apk.sha256}`.
   Requirements: Python 3 on PATH (`-PpythonCmd=py` to override) and Android SDK build-tools (apksigner; found via `local.properties` `sdk.dir` or `ANDROID_HOME`).
4. The generator refuses unsigned APKs, APKs whose signature does not verify, and multiple signers. Metadata
   (package, version) is read from the APK's own binary manifest; the timestamp is the real UTC build time.
Credentials are never passed to the generator and never logged.

## 4. Identifying the signing certificate / hashing
The certificate SHA-256 is the digest of the signer's DER certificate (what `apksigner verify --print-certs` prints). The APK SHA-256 is
the digest of the final signed file bytes. They are different objects: one identifies the file, the other the publisher key.

## 5. Verify an APK independently
```
python tools/verify_apk.py --apk app-release.apk --manifest release-manifest.json --expected-cert <publisher cert sha256>
.\\tools\\verify_apk.ps1 -Apk app-release.apk -Manifest release-manifest.json
```
Checks, in order: manifest present → valid schema → pinned manifest/cert (optional) → APK valid → hash → size → file name
(`--allow-renamed` to skip) → cryptographic signature (apksigner; jarsigner fallback = v1 only) → certificate → scheme → package → version.
Statuses: `VERIFIED — HASH AND SIGNATURE MATCH`, `HASH MISMATCH`, `SIGNATURE MISMATCH`, `MANIFEST MISSING`, `INVALID APK`, plus
`INVALID MANIFEST`, `SIZE MISMATCH`, `FILENAME MISMATCH`, `SIGNATURE SCHEME MISMATCH`, `PACKAGE MISMATCH`, `VERSION MISMATCH`, `MANIFEST UNTRUSTED`.
Exit code 0 only for VERIFIED.

## 6. Trust model and manifest distribution
A manifest next to an APK proves nothing: whoever swaps the APK can swap the manifest. Publish the manifest on an authenticated
PatronHubDevs channel (the official website over HTTPS, a signed release tag) that is separate from the APK download, and publish
the **publisher certificate SHA-256** (and ideally the manifest's own SHA-256) there too. Users then run `--expected-cert` /
`--manifest-sha256` so a forged, self-consistent manifest is rejected. Detached manifest signatures (e.g. minisign/GPG) are
recommended but not implemented here.

## 7. About screen: manual manifest import and installed-app verification
- **IMPORT RELEASE MANIFEST** opens the Android system picker (`ACTION_OPEN_DOCUMENT` via `ActivityResultContracts.OpenDocument`, MIME
  `application/json` plus the usual `.json` fall-backs). No storage permission is requested; the original file is never modified or deleted.
- Flow: read (max 64 KB) → strict JSON parse → schema v1 validation (exactly 13 fields, types, formats, `schemaVersion` = 1, no unknown
  fields) → **preview** (all 13 values) → **Import** or **Cancel**. Invalid files are never stored (`INVALID RELEASE MANIFEST` + reason).
  A valid manifest for another package can be imported for inspection but is flagged INCOMPATIBLE and can never verify this app.
- Storage (`about/ManifestStore.kt`): one envelope file in the app's private `files/integrity/` (original JSON bytes + file name, import time,
  SHA-256 of the JSON), replaced atomically; a rejected replacement keeps the previous manifest; a damaged file is reported as
  `INVALID RELEASE MANIFEST — stored copy unusable` and can be removed. Replace / Remove / View imported manifest are available.
- **Verify installed application** (`ReleaseManifestCheck.verify`) reports separately: APPLICATION ID MATCH/MISMATCH, VERSION MATCH/MISMATCH,
  SIGNING CERTIFICATE MATCH / SIGNATURE MISMATCH (certificate SHA-256 from PackageManager signing info, never hard-coded),
  APK HASH MATCH/MISMATCH (SHA-256 and size of the installed base APK read from its real path), INCOMPLETE VERIFICATION where something
  could not be checked. Overall: `VERIFIED — HASH AND SIGNATURE MATCH`, `PARTIALLY VERIFIED — APK HASH NOT VERIFIED`, `HASH MISMATCH`,
  `SIGNATURE MISMATCH`, `APPLICATION ID MISMATCH`, `VERSION MISMATCH`, `INCOMPLETE VERIFICATION`.
- **Split APKs:** only the base APK is hashed; a single-APK manifest cannot cover an install with splits, so such installs are never
  reported as fully verified. A hash mismatch is not automatically tampering (repackaging/splitting by a store or installer is possible).
- **Authenticity:** `MANIFEST AUTHENTICITY NOT VERIFIED` is always displayed. A JSON file proves nothing about who issued it; a forged
  manifest with the right publisher name and an attacker certificate would parse cleanly. Detached manifest signatures (a `.sig` verified with a
  public key embedded in the app) are **not implemented**: they need a manifest-signing key pair that does not exist yet.
  Use `verify_apk.py --expected-cert / --manifest-sha256` with values from an official page.
- The app cannot contain its own final APK hash (circular); only the imported manifest supplies it. A locally computed hash is shown for
  convenience, not as proof.

## 8. Troubleshooting
- "Release manifest skipped": no signed APK (missing `keystore.properties`) → build is unsigned.
- "no verifier available": install Android SDK build-tools or pass `--apksigner`.
- Python not found on Windows: install Python 3 or build with `-PpythonCmd=py`.
- FILENAME MISMATCH after a browser renamed the file: use `--allow-renamed`.

## 9. Reuse in another PatronHubDevs app
Copy `tools/{apk_identity,make_release_manifest,verify_apk}.py|ps1`, `release-identity.properties`, the `generateReleaseManifest`
block of `app/build.gradle.kts` (change `--app-name`), and the `about/*Integrity*`, `ApkSignatureScheme.kt` and card files.

## 10. Test evidence
`python tools/test_integrity.py` (needs a JDK): 18 tests on controlled stand-in archives (real binary-XML manifest, JAR-signed by
keytool/jarsigner). apksigner and v2/v3 signatures are **not** exercised in the sandbox; v2/v3 detection is tested on synthetic signing blocks.
