"""External anchors for signed custody checkpoints.

WHY: the custody chain and its signing key both live on the application host / database. Someone who can rewrite the whole table AND reach the signing key can forge a
consistent chain. A signed checkpoint copied to a store that such a person cannot also rewrite breaks that: the forged chain would no longer match the anchored heads.

WHAT THE BACKENDS GIVE YOU (be honest about it, `describe()` reports it):
* S3Anchor  - an Object-Locked bucket, ideally in a DIFFERENT account/credential domain than the application's evidence bucket (EVIDENCE_ANCHOR_S3_* credentials). Objects cannot
              be overwritten or deleted before their retain-until date even by the writer. Strongest option implemented here.
* DirAnchor - files created O_EXCL and chmod 0444 in a directory you should mount from a different host/volume with write access held by a different principal. If it is just a
              sibling directory the same service account can chmod/replace, it only protects against accidental change, and `describe()` says `independent: false`.
* none      - checkpoints are signed and chained in the database only. The verifier reports ANCHOR_UNVERIFIED; nothing is ever called fully verified in that state.
"""
from __future__ import annotations

import hashlib
import os
import stat
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional


class AnchorError(Exception):
    pass


class NullAnchor:
    kind = "none"
    independent = False

    def put(self, key: str, body: bytes) -> str:
        raise AnchorError("no external anchor is configured")

    def get(self, ref: str) -> bytes:
        raise AnchorError("no external anchor is configured")

    def list(self, prefix: str) -> List[str]:
        return []

    def describe(self) -> Dict[str, Any]:
        return {"kind": "none", "configured": False, "independent": False, "immutability_enforced": False,
                "note": "no external anchor: the custody chain is protected only by the database and the application signing key"}


class DirAnchor:
    kind = "dir"

    def __init__(self, root: str, independent: bool = False):
        self.root = os.path.abspath(root)
        self.independent = independent
        os.makedirs(self.root, exist_ok=True)

    def _p(self, key: str) -> str:
        if ".." in key.split("/") or key.startswith("/") or "\\" in key:
            raise AnchorError("invalid anchor key")
        return os.path.join(self.root, *key.split("/"))

    def put(self, key: str, body: bytes) -> str:
        p = self._p(key)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        try:
            fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o444)
        except FileExistsError:
            if open(p, "rb").read() != body:
                raise AnchorError("an anchor with this key already exists with different content")
            return key
        with os.fdopen(fd, "wb") as f:
            f.write(body)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(p, stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH)
        return key

    def get(self, ref: str) -> bytes:
        try:
            with open(self._p(ref), "rb") as f:
                return f.read()
        except FileNotFoundError:
            raise AnchorError("anchored checkpoint is missing")

    def list(self, prefix: str) -> List[str]:
        base = self._p(prefix.rstrip("/"))
        out: List[str] = []
        if os.path.isdir(base):
            for n in sorted(os.listdir(base)):
                out.append(f"{prefix.rstrip('/')}/{n}")
        return out

    def describe(self) -> Dict[str, Any]:
        return {"kind": "dir", "configured": True, "independent": self.independent, "immutability_enforced": False, "root": self.root,
                "note": ("directory flagged as independent (separate principal/volume)" if self.independent else
                         "directory anchor: read-only bit only; it is independent of the database but NOT of an attacker with host filesystem access")}


class S3Anchor:
    kind = "s3"
    independent = True

    def __init__(self, client: Any, bucket: str, mode: str = "COMPLIANCE", retention_days: int = 3650, prefix: str = "anchors/"):
        if mode not in ("COMPLIANCE", "GOVERNANCE"):
            raise AnchorError("lock mode must be COMPLIANCE or GOVERNANCE")
        self.client, self.bucket, self.mode, self.days, self.prefix = client, bucket, mode, retention_days, prefix
        self._checked: Optional[Dict[str, Any]] = None

    def _check(self) -> Dict[str, Any]:
        if self._checked is not None:
            return self._checked
        info: Dict[str, Any] = {"immutability_enforced": False}
        try:
            cfg = self.client.get_object_lock_configuration(Bucket=self.bucket).get("ObjectLockConfiguration", {})
            ver = self.client.get_bucket_versioning(Bucket=self.bucket).get("Status") == "Enabled"
            info = {"object_lock_enabled": cfg.get("ObjectLockEnabled") == "Enabled", "versioning_enabled": ver}
            info["immutability_enforced"] = bool(info["object_lock_enabled"] and ver)
        except Exception as exc:
            info["note"] = f"could not verify Object Lock configuration: {type(exc).__name__}"
        self._checked = info
        return info

    def put(self, key: str, body: bytes) -> str:
        if not self._check()["immutability_enforced"]:
            raise AnchorError("anchor bucket is not Object-Lock enabled: refusing to claim an anchor")
        k = self.prefix + key
        until = datetime.fromtimestamp(time.time() + self.days * 86400, tz=timezone.utc)
        try:
            self.client.put_object(Bucket=self.bucket, Key=k, Body=body, ChecksumSHA256=__import__("base64").b64encode(hashlib.sha256(body).digest()).decode(), ObjectLockMode=self.mode,
                                   ObjectLockRetainUntilDate=until)
        except Exception as exc:
            raise AnchorError(f"anchor write failed: {type(exc).__name__}")
        return k

    def get(self, ref: str) -> bytes:
        try:
            return self.client.get_object(Bucket=self.bucket, Key=ref)["Body"].read()
        except Exception as exc:
            raise AnchorError(f"anchored checkpoint unavailable: {type(exc).__name__}")

    def list(self, prefix: str) -> List[str]:
        try:
            out: List[str] = []
            for page in self.client.get_paginator("list_objects_v2").paginate(Bucket=self.bucket, Prefix=self.prefix + prefix):
                out += [o["Key"] for o in page.get("Contents", [])]
            return sorted(out)
        except Exception as exc:
            raise AnchorError(f"anchor listing failed: {type(exc).__name__}")

    def describe(self) -> Dict[str, Any]:
        c = self._check()
        return {"kind": "s3", "configured": True, "independent": True, "bucket": self.bucket, "mode": self.mode, **c,
                "note": ("Object-Locked anchor bucket" if c.get("immutability_enforced") else "anchor bucket is NOT Object-Lock enabled: not a trustworthy anchor")}


def default_anchor():
    kind = os.getenv("EVIDENCE_ANCHOR", "none").lower()
    if kind == "s3":
        import boto3
        c = boto3.client("s3", region_name=os.getenv("EVIDENCE_ANCHOR_S3_REGION") or None, endpoint_url=os.getenv("EVIDENCE_ANCHOR_S3_ENDPOINT") or None,
                         aws_access_key_id=os.getenv("EVIDENCE_ANCHOR_S3_KEY") or None, aws_secret_access_key=os.getenv("EVIDENCE_ANCHOR_S3_SECRET") or None)
        return S3Anchor(c, os.environ["EVIDENCE_ANCHOR_S3_BUCKET"], os.getenv("EVIDENCE_ANCHOR_S3_LOCK_MODE", "COMPLIANCE"), int(os.getenv("EVIDENCE_ANCHOR_RETENTION_DAYS", "3650")))
    if kind == "dir":
        return DirAnchor(os.environ["EVIDENCE_ANCHOR_DIR"], os.getenv("EVIDENCE_ANCHOR_INDEPENDENT", "false").lower() == "true")
    return NullAnchor()
