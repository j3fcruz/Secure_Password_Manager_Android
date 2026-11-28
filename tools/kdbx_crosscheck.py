#!/usr/bin/env python3
"""Opens a PHSPM-written KDBX with pykeepass (independent implementation) using the PHSPM-generated .keyx key file,
prints what it sees, then writes a database with pykeepass for PHSPM to read back.
  python3 tools/kdbx_crosscheck.py DIR   (DIR contains phspm.kdbx and phspm.keyx)"""
import sys, pathlib
from pykeepass import PyKeePass, create_database
d = pathlib.Path(sys.argv[1])
kp = PyKeePass(d / "phspm.kdbx", "TEST-ONLY export", d / "phspm.keyx")
print("pykeepass opened PHSPM export:", kp.version, kp.encryption_algorithm, kp.kdf_algorithm)
for e in sorted(kp.entries, key=lambda e: e.title):
    print(" entry", "/".join(e.group.path), e.title, e.username, e.password, e.url, repr(e.notes), e.tags,
          dict(e.custom_properties), [(a.filename, a.data) for a in e.attachments], "history", len(e.history), "expires", e.expires)
try:
    PyKeePass(d / "phspm.kdbx", "TEST-ONLY export")
    print("ERROR: opened without key file")
except Exception as ex:
    print("without key file:", type(ex).__name__)
db = create_database(d / "py.kdbx", password="py-pass", keyfile=d / "phspm.keyx")
g = db.add_group(db.root_group, "PyGroup")
db.add_entry(g, "py entry", "carol", "py-secret")
db.add_entry(db.root_group, "py root", "dave", "secret-2")
db.save()
print("pykeepass wrote py.kdbx")
