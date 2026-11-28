"""PatronHubDevs APK Integrity Identity Standard v1 - shared, dependency-free helpers (Python 3.8+ stdlib only).

Used by make_release_manifest.py (generation) and verify_apk.py (independent verification)."""
import glob, hashlib, os, re, shutil, struct, subprocess, zipfile

PUBLISHER = "PatronHubDevs IT Services"
SCHEMA_VERSION = 1
CHANNELS = ("stable", "beta", "internal")
SCHEMES = ("v1", "v2", "v3", "v3.1")
# Mandatory manifest fields and their JSON types. Schema v1 is closed: no extra, missing or retyped fields.
FIELDS = {
    "apkFileName": str, "apkSha256": str, "apkSizeBytes": int, "applicationName": str, "buildTimestampUtc": str,
    "packageId": str, "publisher": str, "releaseChannel": str, "schemaVersion": int, "signatureScheme": str,
    "signingCertSha256": str, "versionCode": int, "versionName": str,
}
HEX64 = re.compile(r"^[0-9a-f]{64}$")
TIMESTAMP = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")


def norm_sha256(v):
    v = re.sub(r"[^0-9a-fA-F]", "", v or "").lower()
    return v if HEX64.match(v) else None


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def validate_manifest(m):
    """Return a list of problems (empty = valid schema v1)."""
    if not isinstance(m, dict):
        return ["manifest is not a JSON object"]
    problems = []
    for k in sorted(set(FIELDS) - set(m)):
        problems.append(f"missing field: {k}")
    for k in sorted(set(m) - set(FIELDS)):
        problems.append(f"unexpected field: {k}")
    for k, t in FIELDS.items():
        if k in m and (not isinstance(m[k], t) or isinstance(m[k], bool)):
            problems.append(f"wrong type for {k}: expected {t.__name__}")
    if problems:
        return problems
    if m["schemaVersion"] != SCHEMA_VERSION:
        problems.append(f"unsupported schemaVersion {m['schemaVersion']}")
    if m["publisher"] != PUBLISHER:
        problems.append("publisher is not " + PUBLISHER)
    if m["releaseChannel"] not in CHANNELS:
        problems.append("releaseChannel must be stable, beta or internal")
    if m["signatureScheme"] not in SCHEMES:
        problems.append("signatureScheme must be one of " + ", ".join(SCHEMES))
    for k in ("apkSha256", "signingCertSha256"):
        if not HEX64.match(m[k]):
            problems.append(f"{k} must be 64 lowercase hexadecimal digits")
    if not TIMESTAMP.match(m["buildTimestampUtc"]):
        problems.append("buildTimestampUtc must look like 2026-01-31T12:00:00Z")
    if m["apkSizeBytes"] <= 0 or m["versionCode"] < 0:
        problems.append("apkSizeBytes must be > 0 and versionCode >= 0")
    for k in ("apkFileName", "applicationName", "packageId", "versionName"):
        if not m[k].strip():
            problems.append(f"{k} is empty")
    return problems


# ---- signature scheme detection (reads the APK itself) ---------------------------------------------------------
_SIG_BLOCK_MAGIC = b"APK Sig Block 42"
_BLOCK_IDS = {0x7109871A: "v2", 0xF05368C0: "v3", 0x1B93AD61: "v3.1"}


def _signing_block_ids(path):
    with open(path, "rb") as f:
        f.seek(0, 2)
        size = f.tell()
        tail = min(size, 65535 + 22)
        f.seek(size - tail)
        data = f.read(tail)
        eocd = data.rfind(b"PK\x05\x06")
        if eocd < 0:
            return []
        cd_offset = struct.unpack_from("<I", data, eocd + 16)[0]
        if cd_offset < 24:
            return []
        f.seek(cd_offset - 24)
        footer = f.read(24)
        if footer[8:] != _SIG_BLOCK_MAGIC:
            return []
        block_size = struct.unpack_from("<Q", footer, 0)[0]
        start = cd_offset - block_size - 8
        if start < 0 or block_size < 24:
            return []
        f.seek(start)
        pairs = f.read(block_size - 24 + 8)
        ids, pos = [], 8   # skip the leading size field
        while pos + 12 <= len(pairs):
            length = struct.unpack_from("<Q", pairs, pos)[0]
            if length < 4 or pos + 8 + length > len(pairs):
                break
            ids.append(struct.unpack_from("<I", pairs, pos + 8)[0])
            pos += 8 + length
        return ids


def detect_signature_schemes(path):
    """Schemes present in the APK: any of v1, v2, v3, v3.1 (v4 lives in a separate .idsig file)."""
    found = set()
    for i in _signing_block_ids(path):
        if i in _BLOCK_IDS:
            found.add(_BLOCK_IDS[i])
    try:
        with zipfile.ZipFile(path) as z:
            names = [n.upper() for n in z.namelist()]
            if any(n.startswith("META-INF/") and n.endswith(".SF") for n in names) and \
               any(n.startswith("META-INF/") and n.endswith((".RSA", ".DSA", ".EC")) for n in names):
                found.add("v1")
    except zipfile.BadZipFile:
        pass
    return found


def best_signature_scheme(schemes):
    for s in ("v3.1", "v3", "v2", "v1"):
        if s in schemes:
            return s
    return None


# ---- binary AndroidManifest.xml (AXML) identity -----------------------------------------------------------------
def _read_string_pool(b, off):
    _, hdr, size = struct.unpack_from("<HHI", b, off)
    count, _styles, flags, strings_start = struct.unpack_from("<IIII", b, off + 8)
    utf8 = bool(flags & 0x100)
    offsets = struct.unpack_from(f"<{count}I", b, off + hdr)
    out = []
    for o in offsets:
        p = off + strings_start + o
        if utf8:
            n = b[p]; p += 1
            if n & 0x80:
                p += 1
            n = b[p]; p += 1
            if n & 0x80:
                n = ((n & 0x7F) << 8) | b[p]; p += 1
            out.append(b[p:p + n].decode("utf-8", "replace"))
        else:
            n = struct.unpack_from("<H", b, p)[0]; p += 2
            if n & 0x8000:
                n = ((n & 0x7FFF) << 16) | struct.unpack_from("<H", b, p)[0]; p += 2
            out.append(b[p:p + 2 * n].decode("utf-16-le", "replace"))
    return out


def read_manifest_identity(apk):
    """(packageId, versionCode, versionName) from the APK's binary AndroidManifest.xml; None if unreadable."""
    try:
        with zipfile.ZipFile(apk) as z:
            b = z.read("AndroidManifest.xml")
        if struct.unpack_from("<H", b, 0)[0] != 0x0003:
            return None
        strings, off = [], 8
        while off + 8 <= len(b):
            ctype, hdr, size = struct.unpack_from("<HHI", b, off)
            if size < 8:
                return None
            if ctype == 0x0001:
                strings = _read_string_pool(b, off)
            elif ctype == 0x0102:
                name_idx = struct.unpack_from("<I", b, off + 20)[0]
                if strings[name_idx] == "manifest":
                    attr_start, attr_size, attr_count = struct.unpack_from("<HHH", b, off + 24)
                    values = {}
                    for i in range(attr_count):
                        a = off + 16 + attr_start + i * attr_size
                        _ns, nm, raw, _sz, _r0, dtype, data = struct.unpack_from("<IIIHBBI", b, a)
                        if raw != 0xFFFFFFFF:
                            value = strings[raw]
                        elif dtype == 0x03:
                            value = strings[data]
                        else:
                            value = data
                        values[strings[nm]] = value
                    vc = values.get("versionCode")
                    return values.get("package"), (vc if isinstance(vc, int) else None), values.get("versionName")
            off += size
    except (KeyError, zipfile.BadZipFile, struct.error, IndexError):
        return None
    return None


# ---- signature verification via Android SDK tools ----------------------------------------------------------------
def find_apksigner(explicit=None, sdk_dir=None):
    if explicit:
        return explicit
    found = shutil.which("apksigner") or shutil.which("apksigner.bat")
    if found:
        return found
    roots = [sdk_dir, os.environ.get("ANDROID_HOME"), os.environ.get("ANDROID_SDK_ROOT")]
    for root in filter(None, roots):
        cands = sorted(glob.glob(os.path.join(root, "build-tools", "*", "apksigner*")), reverse=True)
        cands = [c for c in cands if c.endswith(("apksigner", "apksigner.bat"))]
        if cands:
            return cands[0]
    return None


def verify_signature(apk, apksigner=None, sdk_dir=None):
    """(ok, [cert sha256...], tool). Cryptographic verification: apksigner (v1-v4) or, as a fallback, jarsigner
    (v1/JAR signatures only). Certificates come from the same tool run."""
    tool = find_apksigner(apksigner, sdk_dir)
    if tool:
        r = subprocess.run([tool, "verify", "--print-certs", apk], capture_output=True, text=True)
        certs = sorted({c.lower() for c in re.findall(r"certificate SHA-256 digest:\s*([0-9a-fA-F]{64})", r.stdout)})
        return (r.returncode == 0 and bool(certs)), certs, "apksigner"
    jarsigner, keytool = shutil.which("jarsigner"), shutil.which("keytool")
    if jarsigner and keytool:
        v = subprocess.run([jarsigner, "-verify", apk], capture_output=True, text=True)
        r = subprocess.run([keytool, "-printcert", "-jarfile", apk], capture_output=True, text=True)
        certs = sorted({norm_sha256(c) for c in re.findall(r"SHA256:\s*([0-9A-Fa-f:]{95})", r.stdout)} - {None})
        return (v.returncode == 0 and "jar verified" in v.stdout and bool(certs)), certs, "jarsigner (v1 only)"
    return False, [], "none"
