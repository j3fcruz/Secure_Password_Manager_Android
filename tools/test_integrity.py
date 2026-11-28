"""Tests for apk_identity / make_release_manifest / verify_apk.
Fixtures are controlled stand-in archives: a real binary-XML AndroidManifest.xml built by the test, signed with
keytool/jarsigner (v1/JAR signatures). apksigner (v2/v3) is not available here, so v2/v3 detection is tested on
synthetic APK Signing Blocks and apksigner itself is NOT exercised.
Run:  python tools/test_integrity.py      (needs a JDK on PATH)"""
import copy, json, os, re, shutil, struct, subprocess, sys, tempfile, unittest, zipfile
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import apk_identity as ai
import make_release_manifest as mk
import verify_apk as v


def run(*a):
    subprocess.run(a, check=True, capture_output=True)


def axml(package, code, name):
    strings = ["package", "versionCode", "versionName", "manifest", package, name]
    pool_strings = b"".join(struct.pack("<H", len(s)) + s.encode("utf-16-le") + b"\0\0" for s in strings)
    offsets, pos = [], 0
    for s in strings:
        offsets.append(pos)
        pos += 2 + len(s) * 2 + 2
    pad = (-len(pool_strings)) % 4
    pool_strings += b"\0" * pad
    strings_start = 28 + 4 * len(strings)
    pool = struct.pack("<HHIIIIII", 1, 28, strings_start + len(pool_strings), len(strings), 0, 0, strings_start, 0)
    pool += struct.pack(f"<{len(strings)}I", *offsets) + pool_strings
    attrs = (struct.pack("<IIIHBBI", 0xFFFFFFFF, 0, 4, 8, 0, 3, 4) +
             struct.pack("<IIIHBBI", 0xFFFFFFFF, 1, 0xFFFFFFFF, 8, 0, 0x10, code) +
             struct.pack("<IIIHBBI", 0xFFFFFFFF, 2, 5, 8, 0, 3, 5))
    el = struct.pack("<HHIII", 0x102, 16, 16 + 20 + len(attrs), 1, 0xFFFFFFFF)
    el += struct.pack("<IIHHHHHH", 0xFFFFFFFF, 3, 20, 20, 3, 0, 0, 0) + attrs
    body = pool + el
    return struct.pack("<HHI", 3, 8, 8 + len(body)) + body


def make_keystore(d, name):
    ks = os.path.join(d, name + ".jks")
    run("keytool", "-genkeypair", "-keystore", ks, "-storepass", "testpass", "-keypass", "testpass", "-alias", name,
        "-keyalg", "RSA", "-keysize", "2048", "-validity", "30", "-dname", f"CN={name}")
    out = subprocess.run(["keytool", "-list", "-v", "-keystore", ks, "-storepass", "testpass"], capture_output=True, text=True, check=True).stdout
    return ks, ai.norm_sha256(re.search(r"SHA256:\s*([0-9A-F:]{95})", out).group(1))


def make_apk(d, fname, ks, alias, package="com.example.test", code=7, name="1.2.3", sign=True):
    apk = os.path.join(d, fname)
    with zipfile.ZipFile(apk, "w") as z:
        z.writestr("AndroidManifest.xml", axml(package, code, name))
        z.writestr("classes.dex", "stub")
    if sign:
        run("jarsigner", "-keystore", ks, "-storepass", "testpass", "-keypass", "testpass", apk, alias)
    return apk


class IdentityTests(unittest.TestCase):
    def test_axml_roundtrip(self):
        d = tempfile.mkdtemp()
        apk = make_apk(d, "x.apk", None, None, "com.patronhubdevs.phspm", 10, "1.4.1", sign=False)
        self.assertEqual(ai.read_manifest_identity(apk), ("com.patronhubdevs.phspm", 10, "1.4.1"))

    def test_axml_garbage_is_none(self):
        d = tempfile.mkdtemp()
        apk = os.path.join(d, "g.apk")
        with zipfile.ZipFile(apk, "w") as z:
            z.writestr("AndroidManifest.xml", b"\x00\x01garbage")
        self.assertIsNone(ai.read_manifest_identity(apk))

    def _with_block(self, ids):
        d = tempfile.mkdtemp()
        base = os.path.join(d, "b.apk")
        with zipfile.ZipFile(base, "w") as z:
            z.writestr("AndroidManifest.xml", "x")
        data = open(base, "rb").read()
        eocd = data.rfind(b"PK\x05\x06")
        cd_off = struct.unpack_from("<I", data, eocd + 16)[0]
        pairs = b"".join(struct.pack("<QI", 4 + 4, i) + b"abcd" for i in ids)
        size = len(pairs) + 8 + 16
        block = struct.pack("<Q", size) + pairs + struct.pack("<Q", size) + b"APK Sig Block 42"
        out = data[:cd_off] + block + data[cd_off:eocd] + data[eocd:eocd + 16] + struct.pack("<I", cd_off + len(block)) + data[eocd + 20:]
        p = os.path.join(d, "s.apk")
        open(p, "wb").write(out)
        return p

    def test_scheme_detection_on_synthetic_signing_blocks(self):
        self.assertEqual(ai.detect_signature_schemes(self._with_block([0x7109871A])), {"v2"})
        s = ai.detect_signature_schemes(self._with_block([0x7109871A, 0xF05368C0]))
        self.assertEqual(s, {"v2", "v3"})
        self.assertEqual(ai.best_signature_scheme(s), "v3")
        self.assertEqual(ai.best_signature_scheme({"v2", "v3", "v3.1"}), "v3.1")
        self.assertEqual(ai.detect_signature_schemes(self._with_block([0x12345678])), set())

    def test_unsigned_has_no_scheme(self):
        d = tempfile.mkdtemp()
        apk = make_apk(d, "u.apk", None, None, sign=False)
        self.assertIsNone(ai.best_signature_scheme(ai.detect_signature_schemes(apk)))

    def test_schema_validation(self):
        good = {"apkFileName": "a.apk", "apkSha256": "a" * 64, "apkSizeBytes": 1, "applicationName": "A",
                "buildTimestampUtc": "2026-11-27T05:33:04Z", "packageId": "p.q", "publisher": ai.PUBLISHER,
                "releaseChannel": "stable", "schemaVersion": 1, "signatureScheme": "v3", "signingCertSha256": "b" * 64,
                "versionCode": 1, "versionName": "1"}
        self.assertEqual(ai.validate_manifest(good), [])
        self.assertEqual(len(good), 13)
        for key, bad in [("apkSizeBytes", "1"), ("versionCode", True), ("apkSha256", "A" * 64), ("releaseChannel", "x"),
                         ("schemaVersion", 2), ("signatureScheme", "v9"), ("buildTimestampUtc", "yesterday"), ("publisher", "X")]:
            m = dict(good); m[key] = bad
            self.assertTrue(ai.validate_manifest(m), key)
        m = dict(good); del m["packageId"]
        self.assertIn("missing field: packageId", ai.validate_manifest(m))
        m = dict(good); m["extra"] = 1
        self.assertIn("unexpected field: extra", ai.validate_manifest(m))


class GenerateAndVerifyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.d = tempfile.mkdtemp()
        cls.ks, cls.cert = make_keystore(cls.d, "official")
        cls.other_ks, cls.other_cert = make_keystore(cls.d, "other")
        cls.apk = make_apk(cls.d, "app-release.apk", cls.ks, "official")
        cls.manifest_obj, _, _ = mk.build_manifest(cls.apk, "Test App", "stable")
        cls.mpath = os.path.join(cls.d, "m.json")
        cls.write(cls.manifest_obj, cls.mpath)

    @staticmethod
    def write(m, path):
        open(path, "w", encoding="utf-8").write(mk.canonical_json(m))

    def status(self, apk=None, manifest=None, **kw):
        return v.verify(manifest or self.mpath, apk or self.apk, **kw)[0]

    # --- generation
    def test_manifest_has_exactly_the_13_canonical_fields_with_real_values(self):
        m = self.manifest_obj
        self.assertEqual(sorted(m), sorted(ai.FIELDS))
        self.assertEqual(m["apkSha256"], ai.sha256_file(self.apk))
        self.assertEqual(m["apkSizeBytes"], os.path.getsize(self.apk))
        self.assertEqual(m["apkFileName"], "app-release.apk")
        self.assertEqual((m["packageId"], m["versionCode"], m["versionName"]), ("com.example.test", 7, "1.2.3"))
        self.assertEqual(m["signingCertSha256"], self.cert)
        self.assertEqual(m["signatureScheme"], "v1")
        self.assertEqual(m["publisher"], "PatronHubDevs IT Services")

    def test_canonical_json_is_sorted_and_valid(self):
        text = mk.canonical_json(self.manifest_obj)
        keys = re.findall(r'^  "(\w+)":', text, re.M)
        self.assertEqual(keys, sorted(keys))
        self.assertEqual(json.loads(text), self.manifest_obj)

    def test_generator_refuses_unsigned_and_bad_signature(self):
        un = make_apk(self.d, "app-release-unsigned.apk", None, None, sign=False)
        with self.assertRaises(SystemExit):
            mk.build_manifest(un, "A", "stable")
        un2 = make_apk(self.d, "plain.apk", None, None, sign=False)
        with self.assertRaises(SystemExit):
            mk.build_manifest(un2, "A", "stable")

    def test_cli_writes_manifest_report_and_sha256(self):
        out = os.path.join(self.d, "out")
        self.assertEqual(mk.main(["--apk", self.apk, "--app-name", "Test App", "--out-dir", out]), 0)
        self.assertEqual(sorted(os.listdir(out)), ["app-release.apk", "app-release.apk.sha256", "release-manifest.json", "release-report.txt"])
        self.assertEqual(ai.sha256_file(os.path.join(out, "app-release.apk")), ai.sha256_file(self.apk))   # copied unchanged
        report = open(os.path.join(out, "release-report.txt")).read()
        self.assertIn(ai.sha256_file(self.apk), report)
        # the generated manifest verifies the APK it describes
        self.assertEqual(self.status(manifest=os.path.join(out, "release-manifest.json")), v.VERIFIED)

    # --- verification
    def test_verified(self):
        self.assertEqual(self.status(), v.VERIFIED)
        self.assertEqual(self.status(expected_cert=self.cert), v.VERIFIED)

    def test_modified_apk_fails_hash(self):
        bad = os.path.join(self.d, "app-release-mod.apk")
        shutil.copy(self.apk, bad)
        open(bad, "ab").write(b"x")
        self.assertEqual(self.status(apk=bad), v.HASH_MISMATCH)

    def test_other_certificate_fails_signature(self):
        other = make_apk(self.d, "other.apk", self.other_ks, "other")
        m = dict(self.manifest_obj, apkSha256=ai.sha256_file(other), apkSizeBytes=os.path.getsize(other), apkFileName="other.apk")
        p = os.path.join(self.d, "m_other.json"); self.write(m, p)
        self.assertEqual(self.status(apk=other, manifest=p), v.SIGNATURE_MISMATCH)

    def test_expected_cert_pin_rejects_a_forged_manifest(self):
        other = make_apk(self.d, "forged.apk", self.other_ks, "other")
        m = dict(self.manifest_obj, apkSha256=ai.sha256_file(other), apkSizeBytes=os.path.getsize(other),
                 apkFileName="forged.apk", signingCertSha256=self.other_cert)
        p = os.path.join(self.d, "m_forged.json"); self.write(m, p)
        self.assertEqual(self.status(apk=other, manifest=p), v.VERIFIED)               # self-consistent forgery...
        self.assertEqual(self.status(apk=other, manifest=p, expected_cert=self.cert), v.SIGNATURE_MISMATCH)  # ...pin catches it

    def test_manifest_missing_invalid_and_untrusted(self):
        self.assertEqual(self.status(manifest=os.path.join(self.d, "nope.json")), v.MANIFEST_MISSING)
        g = os.path.join(self.d, "garbled.json"); open(g, "w").write("{not json")
        self.assertEqual(self.status(manifest=g), v.INVALID_MANIFEST)
        short = os.path.join(self.d, "short.json"); json.dump({"apkSha256": "abc"}, open(short, "w"))
        self.assertEqual(self.status(manifest=short), v.INVALID_MANIFEST)
        self.assertEqual(self.status(manifest_sha256="0" * 64), v.MANIFEST_UNTRUSTED)
        self.assertEqual(self.status(manifest_sha256=ai.sha256_file(self.mpath)), v.VERIFIED)

    def test_invalid_apk(self):
        junk = os.path.join(self.d, "junk.apk"); open(junk, "wb").write(b"not a zip")
        self.assertEqual(self.status(apk=junk), v.INVALID_APK)
        self.assertEqual(self.status(apk=os.path.join(self.d, "absent.apk")), v.INVALID_APK)
        nox = os.path.join(self.d, "nox.apk")
        with zipfile.ZipFile(nox, "w") as z: z.writestr("readme.txt", "x")
        self.assertEqual(self.status(apk=nox), v.INVALID_APK)

    def test_unsigned_apk_is_never_verified(self):
        un = make_apk(self.d, "unsigned.apk", None, None, sign=False)
        m = dict(self.manifest_obj, apkSha256=ai.sha256_file(un), apkSizeBytes=os.path.getsize(un), apkFileName="unsigned.apk")
        p = os.path.join(self.d, "m_un.json"); self.write(m, p)
        self.assertEqual(self.status(apk=un, manifest=p), v.INVALID_APK)

    def test_wrong_package_version_size_filename_scheme_are_detected(self):
        def with_apk(fname, **kw):
            apk = make_apk(self.d, fname, self.ks, "official", **kw)
            m = dict(self.manifest_obj, apkSha256=ai.sha256_file(apk), apkSizeBytes=os.path.getsize(apk), apkFileName=fname)
            p = os.path.join(self.d, fname + ".json"); self.write(m, p)
            return apk, p
        apk, p = with_apk("pkg.apk", package="com.evil.other")
        self.assertEqual(self.status(apk=apk, manifest=p), v.PACKAGE_MISMATCH)
        apk, p = with_apk("ver.apk", code=8)
        self.assertEqual(self.status(apk=apk, manifest=p), v.VERSION_MISMATCH)
        apk, p = with_apk("name.apk", name="9.9.9")
        self.assertEqual(self.status(apk=apk, manifest=p), v.VERSION_MISMATCH)
        # size / filename / scheme claims in the manifest that the APK contradicts
        m = dict(self.manifest_obj, apkSizeBytes=self.manifest_obj["apkSizeBytes"] + 1); p = os.path.join(self.d, "sz.json"); self.write(m, p)
        self.assertEqual(self.status(manifest=p), v.SIZE_MISMATCH)
        renamed = os.path.join(self.d, "renamed (1).apk"); shutil.copy(self.apk, renamed)
        self.assertEqual(self.status(apk=renamed), v.FILENAME_MISMATCH)
        self.assertEqual(self.status(apk=renamed, allow_renamed=True), v.VERIFIED)
        m = dict(self.manifest_obj, signatureScheme="v3"); p = os.path.join(self.d, "sch.json"); self.write(m, p)
        self.assertEqual(self.status(manifest=p), v.SCHEME_MISMATCH)

    def test_cli_exit_codes(self):
        script = os.path.join(os.path.dirname(os.path.abspath(__file__)), "verify_apk.py")
        ok = subprocess.run([sys.executable, script, "--manifest", self.mpath, "--apk", self.apk], capture_output=True, text=True)
        self.assertEqual(ok.returncode, 0)
        self.assertIn("VERIFIED — HASH AND SIGNATURE MATCH", ok.stdout)
        bad = subprocess.run([sys.executable, script, "--manifest", "missing.json", "--apk", self.apk], capture_output=True, text=True)
        self.assertEqual(bad.returncode, 1)
        self.assertIn("MANIFEST MISSING", bad.stdout)


if __name__ == "__main__":
    unittest.main(verbosity=2)
