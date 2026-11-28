#!/usr/bin/env python3
"""PatronHubDevs independent APK verification utility (Python 3 standard library + Android SDK apksigner).

    python tools/verify_apk.py --apk app-release.apk --manifest release-manifest.json [--expected-cert SHA256]
                               [--manifest-sha256 SHA256] [--apksigner PATH] [--allow-renamed]

The manifest MUST come from an authenticated PatronHubDevs channel, independent of the APK download. VERIFIED is
reported only when the APK hash, size, file name, cryptographic signature, signing certificate, package and version
all match. Exit code 0 only for VERIFIED.

Statuses: VERIFIED — HASH AND SIGNATURE MATCH | HASH MISMATCH | SIGNATURE MISMATCH | MANIFEST MISSING | INVALID APK
Extra (reported instead of silently passing): INVALID MANIFEST, SIZE MISMATCH, FILENAME MISMATCH,
SIGNATURE SCHEME MISMATCH, APPLICATION ID MISMATCH, VERSION MISMATCH, MANIFEST UNTRUSTED
"""
import argparse, json, os, sys, zipfile

import apk_identity as ai

VERIFIED = "VERIFIED — HASH AND SIGNATURE MATCH"
HASH_MISMATCH = "HASH MISMATCH"
SIGNATURE_MISMATCH = "SIGNATURE MISMATCH"
MANIFEST_MISSING = "MANIFEST MISSING"
INVALID_APK = "INVALID APK"
INVALID_MANIFEST = "INVALID MANIFEST"
SIZE_MISMATCH = "SIZE MISMATCH"
FILENAME_MISMATCH = "FILENAME MISMATCH"
SCHEME_MISMATCH = "SIGNATURE SCHEME MISMATCH"
PACKAGE_MISMATCH = "APPLICATION ID MISMATCH"
VERSION_MISMATCH = "VERSION MISMATCH"
MANIFEST_UNTRUSTED = "MANIFEST UNTRUSTED"


def verify(manifest_path, apk, apksigner=None, expected_cert=None, manifest_sha256=None, allow_renamed=False, sdk_dir=None):
    if not manifest_path or not os.path.isfile(manifest_path):
        return MANIFEST_MISSING, "manifest file not found"
    if manifest_sha256 is not None:
        pinned = ai.norm_sha256(manifest_sha256)
        if not pinned or ai.sha256_file(manifest_path) != pinned:
            return MANIFEST_UNTRUSTED, "manifest SHA-256 does not match the pinned value"
    try:
        with open(manifest_path, encoding="utf-8") as f:
            m = json.load(f)
    except (ValueError, OSError) as e:
        return INVALID_MANIFEST, f"not valid JSON: {e}"
    problems = ai.validate_manifest(m)
    if problems:
        return INVALID_MANIFEST, "; ".join(problems)
    if expected_cert is not None:
        pin = ai.norm_sha256(expected_cert)
        if not pin:
            return INVALID_MANIFEST, "--expected-cert is not a SHA-256 value"
        if pin != m["signingCertSha256"]:
            return SIGNATURE_MISMATCH, "manifest certificate differs from the expected publisher certificate"
    if not os.path.isfile(apk) or not zipfile.is_zipfile(apk):
        return INVALID_APK, "not a ZIP/APK file"
    with zipfile.ZipFile(apk) as z:
        if "AndroidManifest.xml" not in z.namelist():
            return INVALID_APK, "no AndroidManifest.xml"
    got = ai.sha256_file(apk)
    if got != m["apkSha256"]:
        return HASH_MISMATCH, f"expected {m['apkSha256']}\n   actual   {got}"
    size = os.path.getsize(apk)
    if size != m["apkSizeBytes"]:
        return SIZE_MISMATCH, f"expected {m['apkSizeBytes']} bytes, actual {size}"
    if not allow_renamed and os.path.basename(apk) != m["apkFileName"]:
        return FILENAME_MISMATCH, f"expected {m['apkFileName']}, actual {os.path.basename(apk)} (use --allow-renamed if you renamed it)"
    ok, certs, tool = ai.verify_signature(apk, apksigner, sdk_dir)
    if not certs:
        return INVALID_APK, f"signing certificate could not be read (unsigned APK, or apksigner/keytool unavailable; tool: {tool})"
    if certs != [m["signingCertSha256"]]:
        return SIGNATURE_MISMATCH, f"expected {m['signingCertSha256']}\n   actual   {', '.join(certs)}"
    if not ok:
        return INVALID_APK, f"the APK signature does not verify cryptographically (tool: {tool})"
    schemes = ai.detect_signature_schemes(apk)
    if ai.best_signature_scheme(schemes) != m["signatureScheme"]:
        return SCHEME_MISMATCH, f"manifest says {m['signatureScheme']}, APK has {sorted(schemes) or 'none'}"
    ident = ai.read_manifest_identity(apk)
    if ident is None:
        return INVALID_APK, "AndroidManifest.xml could not be parsed"
    if ident[0] != m["packageId"]:
        return PACKAGE_MISMATCH, f"expected {m['packageId']}, APK is {ident[0]}"
    if ident[1] != m["versionCode"] or ident[2] != m["versionName"]:
        return VERSION_MISMATCH, f"expected {m['versionName']} ({m['versionCode']}), APK is {ident[2]} ({ident[1]})"
    return VERIFIED, f"{m['applicationName']} {m['versionName']} ({m['versionCode']}), channel {m['releaseChannel']}, signature {tool}"


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--apk", required=True)
    p.add_argument("--manifest", required=True)
    p.add_argument("--expected-cert", help="trusted publisher certificate SHA-256 (independent of the manifest)")
    p.add_argument("--manifest-sha256", help="pinned SHA-256 of the manifest file from the official release page")
    p.add_argument("--apksigner")
    p.add_argument("--allow-renamed", action="store_true")
    a = p.parse_args(argv)
    status, detail = verify(a.manifest, a.apk, a.apksigner, a.expected_cert, a.manifest_sha256, a.allow_renamed)
    print(status)
    print("  " + detail)
    return 0 if status == VERIFIED else 1


if __name__ == "__main__":
    sys.exit(main())
