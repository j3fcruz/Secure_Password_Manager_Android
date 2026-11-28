#!/usr/bin/env python3
"""Generate the PatronHubDevs APK Integrity Manifest (schema v1) and a human-readable release report for a FINAL,
SIGNED release APK. Everything is read from the APK itself; nothing secret is read or written.

    python tools/make_release_manifest.py --apk app/build/outputs/apk/release/app-release.apk \
        --app-name "PatronHubDevs Secured Password Manager" --channel stable --out-dir app/build/release

Fails (exit 1, nothing written) when the APK is unsigned, its signature does not verify, or its identity cannot be read.
"""
import argparse, datetime, json, os, shutil, sys

import apk_identity as ai


def build_manifest(apk, app_name, channel, apksigner=None, sdk_dir=None, now=None):
    if not os.path.isfile(apk):
        raise SystemExit(f"APK not found: {apk}")
    name = os.path.basename(apk)
    if "unsigned" in name.lower():
        raise SystemExit(f"Refusing an unsigned APK name: {name}. Hash only the final signed APK.")
    schemes = ai.detect_signature_schemes(apk)
    scheme = ai.best_signature_scheme(schemes)
    if not scheme:
        raise SystemExit("The APK carries no v1/v2/v3 signature; it is not a signed release.")
    ok, certs, tool = ai.verify_signature(apk, apksigner, sdk_dir)
    if not ok:
        raise SystemExit(f"Signature verification failed or no verifier available (tool: {tool}). "
                         "Install Android SDK build-tools (apksigner) or set ANDROID_HOME.")
    if len(certs) != 1:
        raise SystemExit(f"Expected exactly one signing certificate, found {len(certs)}.")
    ident = ai.read_manifest_identity(apk)
    if not ident or not ident[0] or ident[1] is None or ident[2] is None:
        raise SystemExit("Could not read package, versionCode and versionName from the APK's AndroidManifest.xml.")
    now = now or datetime.datetime.now(datetime.timezone.utc)
    manifest = {
        "apkFileName": name,
        "apkSha256": ai.sha256_file(apk),            # computed on the final signed bytes
        "apkSizeBytes": os.path.getsize(apk),
        "applicationName": app_name,
        "buildTimestampUtc": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "packageId": ident[0],
        "publisher": ai.PUBLISHER,
        "releaseChannel": channel,
        "schemaVersion": ai.SCHEMA_VERSION,
        "signatureScheme": scheme,
        "signingCertSha256": certs[0],
        "versionCode": ident[1],
        "versionName": ident[2],
    }
    problems = ai.validate_manifest(manifest)
    if problems:
        raise SystemExit("Generated manifest is invalid: " + "; ".join(problems))
    return manifest, sorted(schemes), tool


def canonical_json(manifest):
    return json.dumps(manifest, sort_keys=True, indent=2, ensure_ascii=False) + "\n"


def report_text(m, schemes, tool):
    return (
        "PatronHubDevs Release Integrity Report\n"
        "======================================\n"
        f"Publisher         : {m['publisher']}\n"
        f"Application       : {m['applicationName']}\n"
        f"Package ID        : {m['packageId']}\n"
        f"Version           : {m['versionName']} (code {m['versionCode']})\n"
        f"Release channel   : {m['releaseChannel']}\n"
        f"Build (UTC)       : {m['buildTimestampUtc']}\n"
        f"APK file          : {m['apkFileName']}\n"
        f"APK size          : {m['apkSizeBytes']} bytes\n"
        f"APK SHA-256       : {m['apkSha256']}\n"
        f"Signing cert SHA-256: {m['signingCertSha256']}\n"
        f"Signature schemes : {', '.join(schemes)} (reported: {m['signatureScheme']}); verified with {tool}\n\n"
        "The APK SHA-256 identifies the file; the certificate SHA-256 identifies the publisher key. They are different\n"
        "objects. Publish this manifest on an official channel independent of the APK download, then verify with\n"
        "tools/verify_apk.py. A manifest stored next to an APK is not trusted merely because both exist.\n"
    )


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--apk", required=True)
    p.add_argument("--app-name", required=True)
    p.add_argument("--channel", default="stable", choices=ai.CHANNELS)
    p.add_argument("--out-dir", required=True)
    p.add_argument("--apksigner")
    p.add_argument("--sdk-dir")
    a = p.parse_args(argv)
    manifest, schemes, tool = build_manifest(a.apk, a.app_name, a.channel, a.apksigner, a.sdk_dir)
    os.makedirs(a.out_dir, exist_ok=True)
    # release/<apk, unchanged name>, release-manifest.json, release-report.txt, <apk>.sha256
    shutil.copyfile(a.apk, os.path.join(a.out_dir, manifest["apkFileName"]))
    manifest_path = os.path.join(a.out_dir, "release-manifest.json")
    with open(manifest_path, "w", encoding="utf-8", newline="\n") as f:
        f.write(canonical_json(manifest))
    with open(os.path.join(a.out_dir, "release-report.txt"), "w", encoding="utf-8", newline="\n") as f:
        f.write(report_text(manifest, schemes, tool))
    with open(os.path.join(a.out_dir, manifest["apkFileName"] + ".sha256"), "w", encoding="utf-8", newline="\n") as f:
        f.write(f"{manifest['apkSha256']}  {manifest['apkFileName']}\n")
    print(f"Release manifest: {manifest_path}")
    print(f"APK SHA-256     : {manifest['apkSha256']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
