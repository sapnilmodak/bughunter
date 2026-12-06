"""
Bridge scanner/binary findings to secret probe: extract non-logged credential hints from evidence text.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple

# Patterns for suggesting Authorization header shape only (full values never returned in API)
_BEARER = re.compile(r"\bBearer\s+([A-Za-z0-9_\-\.~\+/=]{20,})", re.I)
_SK_LIVE = re.compile(r"\b(sk_live_[A-Za-z0-9]{20,})\b")
_SK_TEST = re.compile(r"\b(sk_test_[A-Za-z0-9]{20,})\b")
_API_KEY_GENERIC = re.compile(
    r"(?:api[_-]?key|apikey|token|secret)\s*[:=]\s*['\"]?([A-Za-z0-9_\-\.~\+/=]{16,})",
    re.I,
)


def _flatten_evidence(evidence: Any) -> str:
    if evidence is None:
        return ""
    if isinstance(evidence, str):
        return evidence
    if isinstance(evidence, list):
        return " ".join(_flatten_evidence(x) for x in evidence)
    if isinstance(evidence, dict):
        parts = []
        for k, v in evidence.items():
            parts.append(f"{k}={v}")
        return " ".join(parts)
    return str(evidence)


def extract_credential_hints(finding: Dict[str, Any]) -> Dict[str, Any]:
    """
    Returns metadata only — never echoes full secrets in API responses.
    """
    blob = " ".join(
        [
            str(finding.get("description") or ""),
            str(finding.get("evidence") or ""),
            _flatten_evidence(finding.get("evidence")),
            str(finding.get("payload") or ""),
        ]
    )
    hints: Dict[str, Any] = {
        "detected_kind": None,
        "authorization_suggested": False,
        "redacted_tail": None,
    }
    m = _BEARER.search(blob)
    if m:
        hints["detected_kind"] = "bearer"
        hints["authorization_suggested"] = True
        hints["redacted_tail"] = "***" + m.group(1)[-4:]
        return hints
    for label, rx in (("stripe_live", _SK_LIVE), ("stripe_test", _SK_TEST)):
        m2 = rx.search(blob)
        if m2:
            hints["detected_kind"] = label
            hints["authorization_suggested"] = True
            hints["redacted_tail"] = "***" + m2.group(1)[-4:]
            return hints
    m3 = _API_KEY_GENERIC.search(blob)
    if m3:
        hints["detected_kind"] = "generic_api_key"
        hints["authorization_suggested"] = True
        hints["redacted_tail"] = "***" + m3.group(1)[-4:]
    return hints


def build_authorization_header_from_user_secret(
    user_secret: str,
    kind: Optional[str],
) -> str:
    """User supplies full secret in request body only; used immediately for probe then discarded from logs."""
    s = user_secret.strip()
    if kind in ("bearer", None) and not s.lower().startswith("bearer "):
        return f"Bearer {s}"
    if kind == "stripe_live" or kind == "stripe_test":
        return f"Bearer {s}" if not s.startswith("sk_") else f"Bearer {s}"
    return s if ":" in s or s.lower().startswith("basic ") else f"Bearer {s}"
