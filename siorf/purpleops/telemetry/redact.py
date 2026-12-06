"""Sensitive-field redaction applied BEFORE anything is stored (events and dead letters alike). By key name (platform secret names plus per-source fields) and by value pattern inside text.
Redaction is best effort: it cannot recognise every secret in free text, so sources should not send secrets in the first place."""
from __future__ import annotations

import re
from typing import Any, Iterable, Tuple

from siorf.integrations.sync import is_secret_key

MASK = "[REDACTED]"
_TEXT = [
    re.compile(r"(?i)\b(authorization\s*[:=]\s*)(?:bearer|basic|token)?\s*[A-Za-z0-9._~+/=-]{8,}"),
    re.compile(r"(?i)\b((?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|client[_-]?secret)\s*[=:]\s*)(\"[^\"]*\"|'[^']*'|[^\s,;&]+)"),
    re.compile(r"(\b[a-z][a-z0-9+.-]*://[^\s/:@]+:)[^\s/@]+(?=@)"),
    re.compile(r"()-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)", re.S),
    re.compile(r"()\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"()\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"),
]


def redact_string(s: str) -> Tuple[str, int]:
    total = 0
    for rx in _TEXT:
        s, n = rx.subn(lambda m: (m.group(1) or "") + MASK, s)
        total += n
    return s, total


def redact(value: Any, extra: Iterable[str] = (), _depth: int = 0) -> Tuple[Any, int]:
    """Returns (copy with secrets masked, number of replacements)."""
    names = {e.lower() for e in extra}
    if _depth > 20:
        return MASK, 1
    if isinstance(value, dict):
        out, n = {}, 0
        for k, v in value.items():
            key = str(k)
            if v not in (None, "") and (key.lower() in names or is_secret_key(key)):
                out[key], n = MASK, n + 1
                continue
            out[key], m = redact(v, names, _depth + 1)
            n += m
        return out, n
    if isinstance(value, list):
        pairs = [redact(v, names, _depth + 1) for v in value]
        return [p[0] for p in pairs], sum(p[1] for p in pairs)
    if isinstance(value, str):
        return redact_string(value)
    return value, 0
