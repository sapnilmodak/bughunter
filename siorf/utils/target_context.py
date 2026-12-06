"""
Optional scan target context: in-scope host IP / MAC (labels for ops; not used to route traffic).
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any, Dict, List, Optional, Tuple

_MAC_SEP = re.compile(r"^([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})$")
_MAC_NAKED = re.compile(r"^[0-9A-Fa-f]{12}$")


def _normalize_mac(raw: str) -> str:
    t = (raw or "").strip().replace("-", ":").lower()
    if _MAC_NAKED.match(t):
        return ":".join(t[i : i + 2] for i in range(0, 12, 2))
    return t


def validate_mac_str(value: str) -> bool:
    if not (value or "").strip():
        return True
    s = (value or "").strip()
    n = s.replace(":", "").replace("-", "")
    if len(n) == 12 and re.match(r"^[0-9A-Fa-f]{12}$", n):
        return True
    if _MAC_SEP.match(s):
        return len(n) == 12
    return False


def validate_ip_str(value: str) -> bool:
    if not (value or "").strip():
        return True
    try:
        ipaddress.ip_address((value or "").strip())
    except ValueError:
        return False
    return True


def validate_target_context_block(ctx: Any) -> Tuple[bool, List[str]]:
    """
    Returns (ok, error_messages) for config['target_context'].
    """
    errors: List[str] = []
    if ctx is None:
        return True, errors
    if not isinstance(ctx, dict):
        return False, ["target_context must be an object if provided"]
    host_ip = ctx.get("host_ip")
    host_mac = ctx.get("host_mac")
    if host_ip is not None and (not isinstance(host_ip, str) or not (host_ip or "").strip()):
        errors.append("host_ip must be a non-empty string if set")
    elif isinstance(host_ip, str) and (host_ip or "").strip() and not validate_ip_str(host_ip):
        errors.append("host_ip is not a valid IPv4/IPv6 address")
    if host_mac is not None and (not isinstance(host_mac, str) or not (host_mac or "").strip()):
        errors.append("host_mac must be a non-empty string if set")
    elif isinstance(host_mac, str) and (host_mac or "").strip() and not validate_mac_str(host_mac):
        errors.append("host_mac is not a valid MAC address")
    extra = set(ctx.keys()) - {"host_ip", "host_mac", "label"}
    if extra:
        errors.append(f"target_context: unknown fields {sorted(extra)}")
    label = ctx.get("label")
    if label is not None and (not isinstance(label, str) or len(label) > 512):
        errors.append("label must be a string up to 512 characters if set")
    return len(errors) == 0, errors


def normalize_target_context(
    ctx: Optional[Dict[str, Any]],
) -> Optional[Dict[str, Any]]:
    """Return a copy with normalized strings; None if input empty."""
    if not ctx or not isinstance(ctx, dict):
        return None
    out: Dict[str, Any] = {}
    if ctx.get("host_ip") and str(ctx["host_ip"]).strip():
        out["host_ip"] = str(ctx["host_ip"]).strip()
    if ctx.get("host_mac") and str(ctx["host_mac"]).strip():
        out["host_mac"] = _normalize_mac(str(ctx["host_mac"]))
    if ctx.get("label") and str(ctx["label"]).strip():
        out["label"] = str(ctx["label"]).strip()[:512]
    return out or None
