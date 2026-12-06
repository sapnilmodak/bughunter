"""Signed envelopes between the control plane and agents.

Wire format (protocol version 1), identical in the agent's `anaveshak_agent/protocol.py` (the agent is standalone and does not import this module):
    canonical(obj)  = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True) as UTF-8
    envelope        = {"v": 1, "kind": <kind>, "payload": {...}, "key_id": <16 hex>, "sig": <base64 Ed25519>}
    signed message  = b"anaveshak-fleet/1|" + kind + b"|" + canonical(payload)          (domain separation: a signed policy can never be replayed as a task)
Agent -> server requests are signed with the ECDSA key of the agent's certificate (the same key that signs 4B heartbeats):
    message = b"anaveshak-fleet-req|<agent_id>|<ts repr>|<METHOD>|<path>|<sha256 hex of body>"
"""
from __future__ import annotations

import base64
import hashlib
import json
from typing import Any, Dict, Optional

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

PROTOCOL_VERSION = 1


def canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, default=str).encode()


def sha256_hex(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def message(kind: str, payload: Any) -> bytes:
    return b"anaveshak-fleet/1|" + kind.encode() + b"|" + canonical(payload)


def sign_envelope(signer: Any, kind: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    """`signer` is a siorf.campaigns.store.Signer (Ed25519). Returns the envelope the agent verifies with the pinned public key."""
    return {"v": PROTOCOL_VERSION, "kind": kind, "payload": payload, "key_id": signer.key_id, "sig": signer.sign(message(kind, payload))}


def verify_envelope(public_pem: str, env: Dict[str, Any], kind: Optional[str] = None) -> bool:
    try:
        if env.get("v") != PROTOCOL_VERSION or (kind and env.get("kind") != kind):
            return False
        pub = serialization.load_pem_public_key(public_pem.encode())
        assert isinstance(pub, Ed25519PublicKey)
        pub.verify(base64.b64decode(env["sig"]), message(env["kind"], env["payload"]))
        return True
    except Exception:
        return False


def request_message(agent_id: str, ts: float, method: str, path: str, body: bytes) -> bytes:
    return f"anaveshak-fleet-req|{agent_id}|{ts!r}|{method.upper()}|{path}|{sha256_hex(body)}".encode()


def result_message(result: Dict[str, Any]) -> bytes:
    """The agent signs the canonical result (without the signature) with its certificate key."""
    return b"anaveshak-fleet-result|" + canonical({k: v for k, v in result.items() if k != "signature"})


def key_fingerprint(public_pem: str) -> str:
    pub = serialization.load_pem_public_key(public_pem.encode())
    raw = pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw) if isinstance(pub, Ed25519PublicKey) else public_pem.encode()
    return hashlib.sha256(raw).hexdigest()
