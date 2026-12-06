"""Agent device identity.

* A P-256 private key is generated ON THE DEVICE and never leaves it (only a CSR is sent). It is stored as an owner-only (0600) PKCS#8 file in the agent's state directory. Windows/macOS key
  stores (DPAPI, TPM, Keychain) are platform features NOT implemented here, and no claim to the contrary is made.
* The control plane issues a certificate bound to the registered asset; the agent signs every request and result with the key of that certificate and presents the certificate for mTLS.
* A key file readable by group/other is refused (POSIX), so a mis-installed agent fails loudly instead of running with an exposed key.
* Rotation = generate a NEW key, enroll again with a renewal token and a new CSR; the old certificate is superseded by the control plane. Private keys are never logged or serialized elsewhere.
"""
from __future__ import annotations

import base64
import datetime as dt
import os
import socket
import stat
from typing import Any, Dict, Optional

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from anaveshak_agent.protocol import cert_not_after, cert_not_before
from anaveshak_agent.state import StateStore


class IdentityError(Exception):
    pass


class IdentityManager:
    def __init__(self, store: StateStore, clock=None):
        self.store = store
        self.clock = clock or (lambda: dt.datetime.now(dt.timezone.utc).timestamp())
        self.key_path = os.path.join(store.dir, "agent.key")
        self.cert_path = os.path.join(store.dir, "agent.crt")
        self.ca_path = os.path.join(store.dir, "ca.crt")

    # ------------------------------------------------------------------ key
    def key_exists(self) -> bool:
        return os.path.exists(self.key_path)

    def check_key_permissions(self) -> None:
        if os.name != "posix" or not self.key_exists():
            return
        mode = stat.S_IMODE(os.stat(self.key_path).st_mode)
        if mode & 0o077:
            raise IdentityError(f"private key file {self.key_path} is accessible by group/other (mode {oct(mode)}); refusing to run until it is 0600")

    def generate_key(self, path: Optional[str] = None) -> ec.EllipticCurvePrivateKey:
        key = ec.generate_private_key(ec.SECP256R1())
        pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
        p = path or self.key_path
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(pem)
            f.flush()
            os.fsync(f.fileno())
        if os.name == "posix":
            os.chmod(p, 0o600)
        return key

    def _load_key(self, path: Optional[str] = None) -> ec.EllipticCurvePrivateKey:
        p = path or self.key_path
        self.check_key_permissions()
        try:
            with open(p, "rb") as f:
                k = serialization.load_pem_private_key(f.read(), None)
        except (OSError, ValueError) as exc:
            raise IdentityError(f"cannot load the agent private key: {type(exc).__name__}")
        if not isinstance(k, ec.EllipticCurvePrivateKey):
            raise IdentityError("the agent key must be an EC key")
        return k

    # ------------------------------------------------------------------ enrollment / rotation
    def make_csr(self, rotate: bool = False) -> Dict[str, Any]:
        """CSR for a NEW key when rotating (the new key is staged in a side file until the certificate arrives, so a failed rotation keeps the working identity)."""
        if rotate or not self.key_exists():
            staged = self.key_path + (".next" if rotate and self.key_exists() else "")
            key = self.generate_key(staged)
            staged_path = staged if staged != self.key_path else None
        else:
            key, staged_path = self._load_key(), None
        host = (socket.gethostname() or "agent")[:60]
        csr = x509.CertificateSigningRequestBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)])).sign(key, hashes.SHA256())
        return {"csr_pem": csr.public_bytes(serialization.Encoding.PEM).decode(), "staged_key": staged_path}

    def install_certificate(self, cert_pem: str, ca_pem: str, staged_key: Optional[str] = None) -> None:
        cert = x509.load_pem_x509_certificate(cert_pem.encode())
        key = self._load_key(staged_key) if staged_key else self._load_key()
        if cert.public_key().public_numbers() != key.public_key().public_numbers():
            raise IdentityError("the issued certificate does not match the private key held by this device")
        if staged_key:
            os.replace(staged_key, self.key_path)
        for p, data in ((self.cert_path, cert_pem), (self.ca_path, ca_pem)):
            fd = os.open(p + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
            with os.fdopen(fd, "w") as f:
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
            os.replace(p + ".tmp", p)

    def has_identity(self) -> bool:
        return os.path.exists(self.cert_path) and self.key_exists()

    # ------------------------------------------------------------------ use
    def sign(self, message: bytes) -> str:
        return base64.b64encode(self._load_key().sign(message, ec.ECDSA(hashes.SHA256()))).decode()

    def certificate(self) -> x509.Certificate:
        with open(self.cert_path, "rb") as f:
            return x509.load_pem_x509_certificate(f.read())

    def cert_info(self) -> Dict[str, Any]:
        c = self.certificate()
        now = self.clock()
        na = cert_not_after(c)
        out = {"subject": c.subject.rfc4514_string(), "serial": format(c.serial_number, "x"), "not_before": cert_not_before(c), "not_after": na, "days_remaining": round((na - now) / 86400, 2),
               "key_type": type(c.public_key()).__name__.replace("_", "").replace("PublicKey", "")}
        if os.path.exists(self.ca_path):
            with open(self.ca_path, "rb") as f:
                ca = x509.load_pem_x509_certificate(f.read())
            out["ca_days_remaining"] = round((cert_not_after(ca) - now) / 86400, 2)
        return out
