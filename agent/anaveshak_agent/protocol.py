"""Wire protocol shared with the control plane (siorf/agentfleet/signing.py). Kept independent so the agent depends on nothing from the platform."""
from __future__ import annotations

import base64
import hashlib
import json
from typing import Any, Dict, Optional

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

PROTOCOL_VERSION = 1
MAX_ARTIFACT = 50 * 1024 * 1024              # largest release archive (the control plane's registration limit, siorf/agentfleet/updates.py)


def canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, default=str).encode()


def sha256_hex(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def envelope_message(kind: str, payload: Any) -> bytes:
    return b"anaveshak-fleet/1|" + kind.encode() + b"|" + canonical(payload)


def verify_envelope(public_pem: str, env: Any, kind: str) -> bool:
    """True only for a protocol-1 envelope of exactly `kind` whose Ed25519 signature verifies under `public_pem`."""
    try:
        if not isinstance(env, dict) or env.get("v") != PROTOCOL_VERSION or env.get("kind") != kind or not isinstance(env.get("payload"), dict):
            return False
        pub = serialization.load_pem_public_key(public_pem.encode())
        if not isinstance(pub, Ed25519PublicKey):
            return False
        pub.verify(base64.b64decode(env["sig"]), envelope_message(kind, env["payload"]))
        return True
    except Exception:
        return False


def verify_ed25519(public_pem: str, message: bytes, sig_b64: str) -> bool:
    try:
        pub = serialization.load_pem_public_key(public_pem.encode())
        if not isinstance(pub, Ed25519PublicKey):
            return False
        pub.verify(base64.b64decode(sig_b64), message)
        return True
    except Exception:
        return False


def cert_not_before(c: Any) -> float:
    """Epoch seconds; works with cryptography < 42 (naive UTC `not_valid_before`) and >= 42 (`not_valid_before_utc`)."""
    from datetime import timezone
    v = getattr(c, "not_valid_before_utc", None)
    return (v if v is not None else c.not_valid_before.replace(tzinfo=timezone.utc)).timestamp()


def cert_not_after(c: Any) -> float:
    from datetime import timezone
    v = getattr(c, "not_valid_after_utc", None)
    return (v if v is not None else c.not_valid_after.replace(tzinfo=timezone.utc)).timestamp()


def request_message(agent_id: str, ts: float, method: str, path: str, body: bytes) -> bytes:
    return f"anaveshak-fleet-req|{agent_id}|{ts!r}|{method.upper()}|{path}|{sha256_hex(body)}".encode()


def result_message(result: Dict[str, Any]) -> bytes:
    return b"anaveshak-fleet-result|" + canonical({k: v for k, v in result.items() if k != "signature"})


def heartbeat_message(agent_id: str, ts: float, report: Dict[str, Any]) -> bytes:
    """Phase 4B heartbeat: the digest is over json.dumps(report, sort_keys=True) with the default separators."""
    digest = sha256_hex(json.dumps(report, sort_keys=True, default=str).encode())
    return f"anaveshak-heartbeat|{agent_id}|{ts!r}|{digest}".encode()
