"""Time-based one-time passwords (RFC 6238 over HMAC-SHA1, 6 digits, 30 s steps),
the parameters every common authenticator app uses. Standard library only; checked
against the RFC test vectors in tests/api/test_identity_mfa_scim.py."""

import base64
import hashlib
import hmac
import secrets
import struct
import time
from typing import Optional
from urllib.parse import quote, urlencode

STEP_SECONDS = 30
DIGITS = 6
# Accept one step either side for clock drift.
WINDOW = 1


def generate_secret() -> str:
    """160-bit secret, base32 without padding."""
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def code_at(secret: str, step: int, digits: int = DIGITS) -> str:
    key = base64.b32decode(secret.upper() + "=" * (-len(secret) % 8))
    digest = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    number = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(number % 10 ** digits).zfill(digits)


def matching_step(secret: str, code: str, after_step: int = 0, now: Optional[float] = None) -> Optional[int]:
    """The time step ``code`` belongs to, if it is newer than ``after_step`` (replay protection)."""
    if len(code) != DIGITS or not (code.isascii() and code.isdigit()):
        return None
    current = int((time.time() if now is None else now) // STEP_SECONDS)
    found = None
    for step in range(current - WINDOW, current + WINDOW + 1):
        if hmac.compare_digest(code_at(secret, step), code) and step > after_step:
            found = step
    return found


def provisioning_uri(secret: str, account: str, issuer: str = "Anaveshak") -> str:
    query = urlencode({"secret": secret, "issuer": issuer, "algorithm": "SHA1",
                       "digits": DIGITS, "period": STEP_SECONDS})
    return f"otpauth://totp/{quote(issuer)}:{quote(account)}?{query}"
