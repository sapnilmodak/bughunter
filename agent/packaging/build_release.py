#!/usr/bin/env python3
"""Reproducible agent release builder + signer.

  python build_release.py --channel stable --platform linux --key release_ed25519.pem --out dist/
  python build_release.py --channel stable --platform linux --verify-only --out dist/      # rebuild and compare with the existing artifact (reproducibility check)

Produces dist/anaveshak-agent-<version>.tar.gz and dist/anaveshak-agent-<version>.manifest.json (the exact manifest the control plane verifies) with an Ed25519 signature over its canonical
JSON in dist/anaveshak-agent-<version>.manifest.sig. The archive is byte-for-byte reproducible: sorted entries, zero timestamps, fixed ownership/modes, gzip header mtime 0. The signing key is
read from a PEM file you control; this script never generates or stores a key for you (use a key that lives in your KMS/HSM export or an offline machine).
"""
import argparse
import base64
import gzip
import hashlib
import io
import json
import os
import re
import sys
import tarfile

HERE = os.path.dirname(os.path.abspath(__file__))
PKG_DIR = os.path.join(os.path.dirname(HERE), "anaveshak_agent")


def version() -> str:
    src = open(os.path.join(PKG_DIR, "__init__.py"), encoding="utf-8").read()
    m = re.search(r'^VERSION = "(\d+\.\d+\.\d+)"', src, re.M)
    if not m:
        sys.exit('anaveshak_agent/__init__.py must contain: VERSION = "MAJOR.MINOR.PATCH"')
    return m.group(1)


def build_archive() -> bytes:
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.PAX_FORMAT) as tf:
        names = []
        for root, dirs, files in os.walk(PKG_DIR):
            dirs[:] = sorted(d for d in dirs if d != "__pycache__")
            for f in sorted(files):
                if f.endswith((".pyc", ".pyo")):
                    continue
                names.append(os.path.join(root, f))
        for path in sorted(names):
            rel = "anaveshak_agent/" + os.path.relpath(path, PKG_DIR).replace(os.sep, "/")
            data = open(path, "rb").read()
            ti = tarfile.TarInfo(rel)
            ti.size, ti.mtime, ti.uid, ti.gid, ti.uname, ti.gname, ti.mode = len(data), 0, 0, 0, "", "", 0o644
            tf.addfile(ti, io.BytesIO(data))
    gz = io.BytesIO()
    with gzip.GzipFile(fileobj=gz, mode="wb", mtime=0, compresslevel=9) as g:
        g.write(raw.getvalue())
    return gz.getvalue()


def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, default=str).encode()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--channel", choices=("stable", "canary"), required=True)
    ap.add_argument("--platform", choices=("linux", "windows", "container"), required=True)
    ap.add_argument("--min-agent-version", default=None)
    ap.add_argument("--key", help="Ed25519 private key (PEM) of a release publisher trusted by the control plane")
    ap.add_argument("--out", required=True)
    ap.add_argument("--verify-only", action="store_true")
    a = ap.parse_args()
    v = version()
    data = build_archive()
    sha = hashlib.sha256(data).hexdigest()
    base = os.path.join(a.out, f"anaveshak-agent-{v}")
    if a.verify_only:
        old = open(base + ".tar.gz", "rb").read()
        same = hashlib.sha256(old).hexdigest() == sha
        print(f"rebuilt sha256 {sha}\nexisting     {hashlib.sha256(old).hexdigest()}\nreproducible: {same}")
        return 0 if same else 1
    if not a.key:
        sys.exit("--key is required (this script never creates signing keys)")
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    key = serialization.load_pem_private_key(open(a.key, "rb").read(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        sys.exit("the release key must be an Ed25519 private key")
    man = {"format": "anaveshak-agent-release/1", "version": v, "channel": a.channel, "platform": a.platform, "artifact_sha256": sha, "artifact_size": len(data), "min_agent_version": a.min_agent_version}
    os.makedirs(a.out, exist_ok=True)
    open(base + ".tar.gz", "wb").write(data)
    open(base + ".manifest.json", "wb").write(json.dumps(man, indent=2, sort_keys=True).encode())
    open(base + ".manifest.sig", "w").write(base64.b64encode(key.sign(canonical(man))).decode())
    pub = key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    print(json.dumps({"artifact": base + ".tar.gz", "sha256": sha, "size": len(data), "version": v, "manifest": base + ".manifest.json", "signature": base + ".manifest.sig",
                      "publisher_public_key_pem": pub}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
