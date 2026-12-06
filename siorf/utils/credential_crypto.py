"""
Credential Crypto - Fernet encryption for scan-target login credentials.

Auto-auth scan credentials (siorf/api/models.py::AuthCredentials, mode
"auto") are a username/password for the *target being scanned*, supplied
per scan job - not a reusable vault. They must never reach storage
(SQLite/Postgres scan_jobs.config) or a log line in plaintext.

Encryption happens once, at API intake (siorf/api/services/scan_service.py
_build_scan_config), before the credential ever becomes part of a
ScanJob.config that gets persisted. Decryption happens once, in-memory,
immediately before the login attempt
(orchestrator._run_browser_auth_phase / _run_http_auto_auth).
"""

import os
from typing import Optional

from cryptography.fernet import Fernet, InvalidToken

from siorf.utils.logger import Logger

_PLACEHOLDER = "default-placeholder"
_logger = Logger.get_logger(__name__)

# Generated once, at import time, if CREDENTIAL_ENCRYPTION_KEY isn't set -
# mirrors siorf/api/auth/jwt_handler.py's JWT_SECRET_KEY fallback exactly
# (module-level, generated once per process, not per-call - a fresh random
# key per call would make anything encrypted with it undecryptable on the
# very next call). Production still hard-fails via
# Config._validate_production_config() before the app ever accepts traffic,
# so this fallback only ever activates in development.
_dev_fallback_key: Optional[bytes] = None


class CredentialEncryptionError(RuntimeError):
    """Raised when CREDENTIAL_ENCRYPTION_KEY is missing/invalid, or a stored
    credential can't be decrypted with the configured key."""


def _get_fernet() -> Fernet:
    global _dev_fallback_key

    key = os.getenv("CREDENTIAL_ENCRYPTION_KEY")
    if not key or key == _PLACEHOLDER:
        environment = os.getenv("ENVIRONMENT", "development")
        if environment == "production":
            raise CredentialEncryptionError(
                "CREDENTIAL_ENCRYPTION_KEY must be set in production. Generate one with: "
                "python -c \"from cryptography.fernet import Fernet; "
                "print(Fernet.generate_key().decode())\""
            )
        if _dev_fallback_key is None:
            _dev_fallback_key = Fernet.generate_key()
            _logger.warning(
                "CREDENTIAL_ENCRYPTION_KEY not set. Generated a temporary in-memory key for "
                "development - credentials encrypted this process run will NOT be decryptable "
                "after a restart. Set CREDENTIAL_ENCRYPTION_KEY for a stable key."
            )
        return Fernet(_dev_fallback_key)

    try:
        return Fernet(key.encode("ascii") if isinstance(key, str) else key)
    except Exception as exc:
        raise CredentialEncryptionError(
            f"CREDENTIAL_ENCRYPTION_KEY is not a valid Fernet key: {exc}"
        ) from exc


def looks_encrypted(value: str) -> bool:
    """
    Cheap, non-raising check for whether `value` is already Fernet
    ciphertext, used to guard against double-encrypting a credential that
    was already encrypted earlier in the same request/job lifecycle (e.g.
    a resumed/reloaded job). Fernet tokens are urlsafe-base64 and always
    start with a fixed-version byte ("gAAAAA..." for the current Fernet
    version) once encoded - this is a structural sniff, not a decrypt
    attempt, so it works even without CREDENTIAL_ENCRYPTION_KEY configured.
    """
    if not value or not isinstance(value, str):
        return False
    return value.startswith("gAAAAA")


def encrypt_credential(plaintext: str) -> str:
    """Encrypt a single credential value (username or password). Returns
    the original value unchanged if empty, and is idempotent - re-encrypting
    an already-encrypted value is a no-op, so callers don't need to track
    encryption state themselves."""
    if not plaintext:
        return ""
    if looks_encrypted(plaintext):
        return plaintext
    return _get_fernet().encrypt(plaintext.encode("utf-8")).decode("ascii")


def decrypt_credential(ciphertext: str) -> str:
    """Decrypt a single credential value. Tolerates being handed a plaintext
    value (returns it unchanged) so callers don't need to know whether a
    given in-memory job was constructed fresh (plaintext, not yet encrypted)
    or reloaded from storage (already ciphertext)."""
    if not ciphertext:
        return ""
    if not looks_encrypted(ciphertext):
        return ciphertext
    try:
        return _get_fernet().decrypt(ciphertext.encode("ascii")).decode("utf-8")
    except InvalidToken as exc:
        _logger.warning("Failed to decrypt stored credential (invalid key or corrupted value)")
        raise CredentialEncryptionError(
            "Failed to decrypt stored credential (invalid key or corrupted value)"
        ) from exc


def redact(value: Optional[str]) -> str:
    """Fixed-length placeholder for logging - never interpolate a raw
    username/password into a log line; use this instead when a log message
    needs to acknowledge a credential was present."""
    return "<redacted>" if value else "<empty>"
