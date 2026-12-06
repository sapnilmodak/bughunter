"""Content-addressed blob stores + manifest signer.

IMMUTABILITY - WHAT IS AND IS NOT GUARANTEED (also in docs/phase4/IMMUTABLE_EVIDENCE.md):
* LocalStore: blobs are named by their SHA-256, created with O_EXCL (never overwritten) and chmod 0444. That is an OS convention, NOT write-once storage: anyone with
  filesystem write access (root/Administrator, the service account itself) can chmod and replace a file. What you get is tamper-EVIDENCE: every read and the scheduled
  integrity job re-hash the bytes and compare with the digest in the (append-only, hash-chained, DB-trigger-protected) metadata. `immutability_enforced` is always False.
* S3Store: uses S3 Object Lock (COMPLIANCE or GOVERNANCE mode) with a per-object retain-until date. This is a storage-level control, but ONLY if the bucket was created
  with Object Lock enabled (which also enables versioning). `verify_bucket()` checks that and `immutability_enforced` is True only when the check passes. COMPLIANCE mode
  cannot be shortened by any user including the root account; GOVERNANCE mode can be bypassed by principals holding s3:BypassGovernanceRetention. Not exercised against a real
  S3/MinIO endpoint in this repo's tests (stub client only).
"""
from __future__ import annotations

import base64
import hashlib
import os
import stat
import time
from datetime import datetime, timezone
from typing import Any, Dict, Optional

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from siorf.campaigns.chain import canonical as canonical


class StoreError(Exception):
    pass


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def scope_tag(scope: str) -> str:
    """Opaque, fixed-length tag for a tenant/workspace. Blob keys are namespaced by it so that identical bytes stored by two tenants are two separate objects: no cross-tenant
    deduplication (which would reveal that another tenant holds the same bytes and would couple their retention and deletion)."""
    return hashlib.sha256(b"anaveshak-evidence-scope|" + scope.encode()).hexdigest()[:24]


class LocalStore:
    kind = "local"
    immutability_enforced = False
    supports_legal_hold = False

    def __init__(self, root: str):
        self.root = os.path.abspath(root)
        os.makedirs(self.root, exist_ok=True)

    def _path(self, sha: str) -> str:
        tag = None
        if ":" in sha:                                                   # "<scope tag>:<sha256>" for tenant-scoped blobs
            tag, sha = sha.split(":", 1)
            if len(tag) != 24 or any(c not in "0123456789abcdef" for c in tag):
                raise StoreError("invalid scope tag")
        if len(sha) != 64 or any(c not in "0123456789abcdef" for c in sha):
            raise StoreError("invalid digest")
        return os.path.join(self.root, *(["t", tag] if tag else []), sha[:2], sha[2:4], sha)

    def extend_retention(self, key: str, until: float) -> Dict[str, Any]:
        return {"supported": False, "extended": 0, "note": "local store has no storage-level retention"}

    def set_legal_hold(self, key: str, on: bool) -> Dict[str, Any]:
        return {"supported": False, "applied": 0, "note": "local store has no storage-level legal hold"}

    def retention_state(self, key: str) -> Optional[Dict[str, Any]]:
        return None

    def put(self, sha: str, data: bytes, retain_until: Optional[float] = None, scope: Optional[str] = None) -> Dict[str, Any]:
        if sha256_hex(data) != sha:
            raise StoreError("content does not match its digest")
        key = f"{scope_tag(scope)}:{sha}" if scope else sha
        p = self._path(key)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        try:
            fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o444)
        except FileExistsError:
            if sha256_hex(self.get(key)) != sha:                      # same name, different bytes => someone altered the stored blob
                raise StoreError("stored blob for this digest is corrupted/tampered; refusing to dedupe onto it")
            return {"key": key, "lock_mode": None, "deduplicated": True}
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(p, stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH)
        return {"key": key, "lock_mode": None, "deduplicated": False}

    def get(self, key: str) -> bytes:
        try:
            with open(self._path(key), "rb") as f:
                return f.read()
        except FileNotFoundError:
            raise StoreError("blob missing from storage")

    def exists(self, key: str) -> bool:
        return os.path.exists(self._path(key))

    def delete(self, key: str) -> None:
        p = self._path(key)
        if os.path.exists(p):
            os.chmod(p, stat.S_IWUSR | stat.S_IRUSR)
            os.remove(p)

    def verify_bucket(self) -> Dict[str, Any]:
        return {"backend": "local", "immutability_enforced": False, "mode": None,
                "note": "OS-level read-only bit only; tamper-evident via hashing, not write-once. Use the S3 Object Lock backend for storage-enforced retention."}


class S3Store:
    kind = "s3"

    def __init__(self, client: Any, bucket: str, mode: str = "COMPLIANCE", default_retention_days: int = 365, prefix: str = "evidence/"):
        if mode not in ("COMPLIANCE", "GOVERNANCE"):
            raise StoreError("lock mode must be COMPLIANCE or GOVERNANCE")
        self.client, self.bucket, self.mode, self.days, self.prefix = client, bucket, mode, default_retention_days, prefix
        self._checked: Optional[Dict[str, Any]] = None

    @property
    def immutability_enforced(self) -> bool:
        return bool(self.verify_bucket()["immutability_enforced"])

    supports_legal_hold = True

    def _key(self, sha: str, scope: Optional[str] = None) -> str:
        if scope:
            return f"{self.prefix}t/{scope_tag(scope)}/{sha[:2]}/{sha}"
        return f"{self.prefix}{sha[:2]}/{sha}"

    def _versions(self, key: str) -> list:
        listing = self.client.list_object_versions(Bucket=self.bucket, Prefix=key)
        return [v for v in listing.get("Versions", []) if v["Key"] == key]

    def extend_retention(self, key: str, until: float) -> Dict[str, Any]:
        """Move the Object Lock retain-until date of EVERY stored version of `key` forward to `until` (never backwards; the provider refuses shortening in COMPLIANCE mode and
        this method does not try). Raises StoreError if the provider refuses, so callers never record a retention the storage does not enforce."""
        when = datetime.fromtimestamp(until, tz=timezone.utc)
        n = 0
        try:
            for v in self._versions(key):
                cur = None
                try:
                    cur = self.client.get_object_retention(Bucket=self.bucket, Key=key, VersionId=v["VersionId"]).get("Retention", {}).get("RetainUntilDate")
                except Exception:
                    cur = None
                if cur is not None and cur >= when:
                    continue
                self.client.put_object_retention(Bucket=self.bucket, Key=key, VersionId=v["VersionId"], Retention={"Mode": self.mode, "RetainUntilDate": when})
                n += 1
        except Exception as exc:
            raise StoreError(f"storage refused to extend retention: {type(exc).__name__}")
        return {"supported": True, "extended": n}

    def set_legal_hold(self, key: str, on: bool) -> Dict[str, Any]:
        """Set (or clear) the S3 legal hold on every version of `key`: while ON the provider refuses deletion of those versions regardless of the retain-until date."""
        n = 0
        try:
            for v in self._versions(key):
                self.client.put_object_legal_hold(Bucket=self.bucket, Key=key, VersionId=v["VersionId"], LegalHold={"Status": "ON" if on else "OFF"})
                n += 1
        except Exception as exc:
            raise StoreError(f"storage refused legal hold change: {type(exc).__name__}")
        return {"supported": True, "applied": n, "status": "ON" if on else "OFF"}

    def retention_state(self, key: str) -> Optional[Dict[str, Any]]:
        """What the STORAGE says about the object right now (not what our database says)."""
        try:
            h = self.client.head_object(Bucket=self.bucket, Key=key)
        except Exception as exc:
            return {"present": False, "error": type(exc).__name__}
        ru = h.get("ObjectLockRetainUntilDate")
        return {"present": True, "mode": h.get("ObjectLockMode"), "retain_until": ru.timestamp() if ru else None, "legal_hold": h.get("ObjectLockLegalHoldStatus"), "version_id": h.get("VersionId")}

    def verify_bucket(self) -> Dict[str, Any]:
        if self._checked is not None:
            return self._checked
        info: Dict[str, Any] = {"backend": "s3", "bucket": self.bucket, "mode": self.mode, "immutability_enforced": False}
        try:
            cfg = self.client.get_object_lock_configuration(Bucket=self.bucket).get("ObjectLockConfiguration", {})
            enabled = cfg.get("ObjectLockEnabled") == "Enabled"
            ver = self.client.get_bucket_versioning(Bucket=self.bucket).get("Status") == "Enabled"
            info.update({"object_lock_enabled": enabled, "versioning_enabled": ver, "immutability_enforced": bool(enabled and ver)})
            if not (enabled and ver):
                info["note"] = "bucket lacks Object Lock/versioning: objects are NOT write-once"
        except Exception as exc:
            info["note"] = f"could not verify Object Lock configuration: {type(exc).__name__}"
        self._checked = info
        return info

    def put(self, sha: str, data: bytes, retain_until: Optional[float] = None, scope: Optional[str] = None) -> Dict[str, Any]:
        if sha256_hex(data) != sha:
            raise StoreError("content does not match its digest")
        until_ts = retain_until or (time.time() + self.days * 86400)
        until = datetime.fromtimestamp(until_ts, tz=timezone.utc)
        key = self._key(sha, scope)
        try:
            self.client.head_object(Bucket=self.bucket, Key=key)
            exists = True
        except Exception:
            exists = False
        if exists:                                                       # same tenant, same bytes: reuse, but the new retention must really apply to the stored object
            ext = self.extend_retention(key, until_ts)
            return {"key": key, "lock_mode": self.mode, "deduplicated": True, "retention_extended": ext.get("extended", 0)}
        self.client.put_object(Bucket=self.bucket, Key=key, Body=data, ChecksumSHA256=base64.b64encode(bytes.fromhex(sha)).decode(), ObjectLockMode=self.mode,
                               ObjectLockRetainUntilDate=until)
        return {"key": key, "lock_mode": self.mode, "deduplicated": False}

    def get(self, key: str) -> bytes:
        try:
            return self.client.get_object(Bucket=self.bucket, Key=key)["Body"].read()
        except Exception as exc:
            raise StoreError(f"blob unavailable: {type(exc).__name__}")

    def exists(self, key: str) -> bool:
        try:
            self.client.head_object(Bucket=self.bucket, Key=key)
            return True
        except Exception:
            return False

    def delete(self, key: str) -> None:
        """Delete EVERY version of the object. A plain delete on a versioned bucket would only add a delete marker (and succeed even under Object Lock), leaving the
        locked bytes in place while the platform believed they were gone; deleting each VersionId makes S3 enforce the retain-until date (AccessDenied)."""
        listing = self.client.list_object_versions(Bucket=self.bucket, Prefix=key)
        found = [v for v in listing.get("Versions", []) + listing.get("DeleteMarkers", []) if v["Key"] == key]
        if not found:
            return
        for v in found:
            self.client.delete_object(Bucket=self.bucket, Key=key, VersionId=v["VersionId"])


def default_store(root: Optional[str] = None):
    if os.getenv("EVIDENCE_STORE", "local").lower() == "s3":
        import boto3
        return S3Store(boto3.client("s3", region_name=os.getenv("EVIDENCE_S3_REGION") or None, endpoint_url=os.getenv("EVIDENCE_S3_ENDPOINT") or None),
                       os.environ["EVIDENCE_S3_BUCKET"], os.getenv("EVIDENCE_S3_LOCK_MODE", "COMPLIANCE"), int(os.getenv("EVIDENCE_RETENTION_DAYS", "365")))
    return LocalStore(root or os.getenv("EVIDENCE_STORE_DIR", os.path.join("storage", "evidence")))


class Signer:
    """Ed25519 manifest signer. The private key lives on the application host (or in a mounted secret): anyone who controls that host can mint valid signatures, so the
    signature proves 'issued by this deployment's key', not independence from the operator. Use EVIDENCE_SIGNING_KEY_FILE pointing at a KMS-backed/secret-mounted key."""

    def __init__(self, key: Ed25519PrivateKey):
        self._key = key
        pub = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        self.key_id = hashlib.sha256(pub).hexdigest()[:16]
        self.public_pem = key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()

    @classmethod
    def load(cls, path: Optional[str] = None) -> "Signer":
        path = path or os.getenv("EVIDENCE_SIGNING_KEY_FILE") or os.path.join("storage", "keys", "evidence_ed25519.pem")
        if os.path.exists(path):
            with open(path, "rb") as f:
                return cls(serialization.load_pem_private_key(f.read(), password=None))
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        key = Ed25519PrivateKey.generate()
        pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(pem)
        return cls(key)

    def sign(self, data: bytes) -> str:
        return base64.b64encode(self._key.sign(data)).decode()


def verify_signature(public_pem: str, data: bytes, signature_b64: str) -> bool:
    try:
        pub = serialization.load_pem_public_key(public_pem.encode())
        assert isinstance(pub, Ed25519PublicKey)
        pub.verify(base64.b64decode(signature_b64), data)
        return True
    except Exception:
        return False


