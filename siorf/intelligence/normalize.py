"""Pure normalisation, identity and redaction rules for the Unified Intelligence Core.

No I/O. Everything here is deterministic and unit-tested, because identity resolution mistakes (merging unrelated
assets, or failing to merge identical ones) silently corrupt every downstream conclusion.

Identity policy (documented, versioned by IDENTITY_POLICY_VERSION):
  * An IP address, a hostname and a URL are different kinds of asset and are NEVER merged because they "look related";
    relationships (RESOLVES_TO, HOSTS, ...) express that instead.
  * Two records are the same asset only if they have the same asset type and the same canonical key.
  * Display names are never identifiers.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple
from urllib.parse import urlsplit, urlunsplit

IDENTITY_POLICY_VERSION = 1
SEVERITIES = ("critical", "high", "medium", "low", "info")
_HOST_LABEL = re.compile(r"^(?!-)[a-z0-9_-]{1,63}(?<!-)$")
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
CWE_RE = re.compile(r"^CWE-\d{1,5}$")
DEFAULT_PORTS = {"http": 80, "https": 443}


def normalize_ip(value: Any) -> Optional[str]:
    """Canonical text form of an IPv4/IPv6 address (IPv6 compressed/lowercase; scope id stripped), or None."""
    s = str(value or "").strip().strip("[]")
    if not s:
        return None
    s = s.split("%", 1)[0]
    try:
        return ipaddress.ip_address(s).compressed
    except ValueError:
        return None


def normalize_hostname(value: Any) -> Optional[str]:
    """Lower-cased FQDN without trailing dot; None if it is not a syntactically valid hostname (an IP is not a hostname)."""
    s = str(value or "").strip().lower().rstrip(".")
    if not s or len(s) > 253 or normalize_ip(s):
        return None
    labels = s.split(".")
    return s if all(_HOST_LABEL.match(l) for l in labels) else None


def split_host_port(value: Any) -> Tuple[Optional[str], Optional[int]]:
    """'1.2.3.4:80' / '[::1]:443' / 'example.com:8080' -> (host, port). Bare IPv6 without brackets has no port."""
    s = str(value or "").strip()
    if not s:
        return None, None
    if s.startswith("["):
        host, _, rest = s[1:].partition("]")
        port = rest[1:] if rest.startswith(":") else ""
    elif s.count(":") == 1:
        host, _, port = s.partition(":")
    else:
        host, port = s, ""
    try:
        p = int(port) if port else None
    except ValueError:
        return None, None
    if p is not None and not 0 < p < 65536:
        return None, None
    return host, p


def normalize_url(value: Any) -> Optional[Tuple[str, str]]:
    """Return (canonical_url, origin) for an http(s) URL, or None. Scheme/host lower-cased, default port and fragment
    removed, empty path becomes '/'. Query is preserved verbatim (parameter order can be semantically relevant)."""
    try:
        u = urlsplit(str(value or "").strip())
        port = u.port
    except ValueError:
        return None
    scheme = (u.scheme or "").lower()
    if scheme not in DEFAULT_PORTS or not u.hostname:
        return None
    host = normalize_ip(u.hostname) or normalize_hostname(u.hostname)
    if not host:
        return None
    hostpart = f"[{host}]" if ":" in host else host
    netloc = hostpart if port in (None, DEFAULT_PORTS[scheme]) else f"{hostpart}:{port}"
    url = urlunsplit((scheme, netloc, u.path or "/", u.query, ""))
    return url, f"{scheme}://{netloc}"


def normalize_severity(value: Any) -> str:
    """One of SEVERITIES or 'unknown'. A missing/unrecognised severity is NOT silently treated as low."""
    s = str(value or "").strip().lower()
    aliases = {"informational": "info", "information": "info", "moderate": "medium", "severe": "high", "crit": "critical"}
    s = aliases.get(s, s)
    return s if s in SEVERITIES else "unknown"


def _iter_strings(v: Any) -> Iterable[str]:
    if isinstance(v, str):
        yield v
    elif isinstance(v, (list, tuple, set)):
        for x in v:
            yield from _iter_strings(x)


def extract_refs(finding: Dict[str, Any]) -> Tuple[List[str], List[str], List[str]]:
    """(cves, cwes, invalid) from the conventional fields; values that do not validate are returned, never dropped silently."""
    cves: Set[str] = set()
    cwes: Set[str] = set()
    invalid: List[str] = []
    for key in ("cve", "cves", "cve_id", "cve_ids"):
        for s in _iter_strings(finding.get(key)):
            for tok in re.split(r"[,\s;]+", s.strip().upper()):
                if tok:
                    (cves.add(tok) if CVE_RE.match(tok) else invalid.append(tok))
    for key in ("cwe", "cwes", "cwe_id", "cwe_ids"):
        raw = finding.get(key)
        vals = [str(raw)] if isinstance(raw, int) else list(_iter_strings(raw))
        for s in vals:
            for tok in re.split(r"[,\s;]+", s.strip().upper()):
                if not tok:
                    continue
                tok = f"CWE-{tok}" if tok.isdigit() else tok
                (cwes.add(tok) if CWE_RE.match(tok) else invalid.append(tok))
    return sorted(cves), sorted(cwes), sorted(set(invalid))


# ---- hashing -------------------------------------------------------------------------------------
def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str, ensure_ascii=False)


def content_hash(obj: Any) -> str:
    """SHA-256 over canonical JSON (or raw str/bytes)."""
    data = obj if isinstance(obj, (bytes, bytearray)) else (obj if isinstance(obj, str) else canonical_json(obj)).encode("utf-8")
    return hashlib.sha256(data).hexdigest()


# ---- redaction ------------------------------------------------------------------------------------
REDACTED = "[REDACTED]"
_SENSITIVE_KEYS = ("password", "passwd", "secret", "token", "api_key", "apikey", "api-key", "authorization", "cookie",
                   "private_key", "credential", "session", "bearer")
_PATTERNS: List[Tuple[re.Pattern, str]] = [
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S), "[REDACTED PRIVATE KEY]"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\b"), "[REDACTED JWT]"),
    (re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{8,}"), "Bearer [REDACTED]"),
    (re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), "[REDACTED AWS KEY]"),
    (re.compile(r"(?i)\b((?:password|passwd|secret|token|api[_-]?key|authorization)\s*[=:]\s*)(?:\"[^\"]*\"|'[^']*'|[^\s,;&\"']+)"), r"\1" + REDACTED),
]
MAX_STRING = 4000
MAX_DEPTH = 8


def redact(obj: Any, _depth: int = 0) -> Any:
    """Return a copy with secrets removed: sensitive keys, bearer tokens, JWTs, AWS keys, private keys, key=value secrets.
    Strings are length-capped. Applied BEFORE anything is hashed-for-storage, stored, returned by an API or sent to a model."""
    if _depth > MAX_DEPTH:
        return "[TRUNCATED: depth]"
    if isinstance(obj, dict):
        return {str(k): (REDACTED if any(s in str(k).lower() for s in _SENSITIVE_KEYS) else redact(v, _depth + 1)) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [redact(v, _depth + 1) for v in obj[:500]]
    if isinstance(obj, str):
        s = obj
        for pat, repl in _PATTERNS:
            s = pat.sub(repl, s)
        return s if len(s) <= MAX_STRING else s[:MAX_STRING] + "…[TRUNCATED]"
    return obj
