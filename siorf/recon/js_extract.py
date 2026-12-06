"""
JS bundle static extraction - pure functions (no network) that pull hidden API
endpoints and leaked secrets out of a JavaScript source string.

Single-page apps (React/Next/Vue/Angular) rarely expose their real API surface
in the homepage HTML; the routes live inside the compiled JS bundles. This
module finds them by regex over the bundle text. It is deliberately
network-free so it can be unit-tested with a plain string, and so the same
logic can be reused for any downloaded script.

Secret detection favours high-signal, low-false-positive patterns (provider
key formats, private-key headers, JWTs). A generic "key = long-string"
catch-all is included but marked low confidence and filtered against obvious
placeholders, per the project's zero-noise audit standard.
"""

import math
import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional
from urllib.parse import urlparse

# --------------------------------------------------------------------------- #
# Endpoint extraction
# --------------------------------------------------------------------------- #

# Quoted string argument to a request call: fetch("..."), axios.get("..."),
# axios("..."), $.ajax({url:"..."}), http.post(`...`), request("...").
_CALL_RE = re.compile(
    r"""(?:fetch|axios(?:\.(?:get|post|put|patch|delete|request|head))?|
         \.(?:get|post|put|patch|delete)|request|openapiFetch|\$\.(?:ajax|get|post))
        \s*\(\s*[{\s]*?(?:url\s*:\s*)?["'`]([^"'`]+)["'`]""",
    re.IGNORECASE | re.VERBOSE,
)

# Any quoted string literal that looks like an absolute path to an API/route.
_PATH_LITERAL_RE = re.compile(
    r"""["'`](/(?:api|rest|graphql|v\d|internal|admin|oauth|auth|user|users|
          account|accounts|session|sessions|token|service|services|gateway|
          backend|private|public|mobile|webhook|webhooks|rpc|query|graph)
          (?:/[A-Za-z0-9._~:\-${}]+)*)["'`]""",
    re.IGNORECASE | re.VERBOSE,
)

# baseURL / apiUrl / endpoint assignments pointing at an absolute URL.
_BASEURL_RE = re.compile(
    r"""(?:baseURL|baseUrl|base_url|apiUrl|api_url|apiBase|API_URL|endpoint|
         API_ENDPOINT|VITE_API[A-Z_]*|NEXT_PUBLIC_[A-Z_]*API[A-Z_]*|
         REACT_APP_[A-Z_]*API[A-Z_]*)
        \s*[:=]\s*["'`](https?://[^"'`\s]+|/[^"'`\s]*)["'`]""",
    re.IGNORECASE | re.VERBOSE,
)


def _clean_path(raw: str) -> Optional[str]:
    """Normalise a captured URL/path into a probeable path, or None to skip."""
    raw = raw.strip()
    if not raw or raw in ("/", "#"):
        return None
    # Skip template-literal interpolations we cannot resolve statically; keep
    # the static prefix before the first ${...} if it is a real path.
    if "${" in raw or "{{" in raw:
        prefix = re.split(r"\$\{|\{\{", raw, 1)[0]
        raw = prefix
    if raw.startswith("http://") or raw.startswith("https://"):
        parsed = urlparse(raw)
        raw = parsed.path or "/"
    # Drop query string and fragment - we probe the path only.
    raw = raw.split("?", 1)[0].split("#", 1)[0]
    if not raw.startswith("/"):
        return None
    raw = raw.rstrip("/") or raw
    # Drop static asset paths - not API surface.
    if re.search(r"\.(js|css|map|png|jpe?g|gif|svg|ico|woff2?|ttf|webp|mp4|json)$", raw, re.I):
        # keep .json only if it looks like an API doc, else drop
        if not re.search(r"(swagger|openapi|api-docs|manifest)", raw, re.I):
            return None
    if len(raw) > 256 or " " in raw:
        return None
    return raw


_QUERY_PARAM_RE = re.compile(r"[?&]([A-Za-z_][A-Za-z0-9_\-]{0,40})=")
_AXIOS_PARAMS_RE = re.compile(r"params\s*:\s*\{([^{}]{0,400})\}", re.IGNORECASE)
_OBJ_KEY_RE = re.compile(r"""['"]?([A-Za-z_][A-Za-z0-9_\-]{0,40})['"]?\s*:""")
# FormData / URLSearchParams .append(key, value) / .set(key, value). The
# receiver variable name is arbitrary in real code, so match on the two-arg
# shape instead; the trailing comma keeps it off single-arg Map.set lookups.
_URLSEARCH_RE = re.compile(
    r"""\.(?:append|set)\s*\(\s*["']([A-Za-z_][A-Za-z0-9_\-]{0,40})["']\s*,""",
    re.IGNORECASE,
)

# Param names that are framework noise, not application input.
_PARAM_STOPWORDS = {
    "function", "return", "const", "let", "var", "this", "window", "document",
    "default", "true", "false", "null", "undefined", "key", "ref", "children",
    "className", "style", "type", "name", "id", "value", "data", "props",
}


def extract_params_from_js(text: str, max_params: int = 300) -> List[str]:
    """Mine likely request parameter names from JS source (query strings,
    axios `params:{}` objects, URLSearchParams/FormData calls). Pure, no network;
    reuses bundles already fetched for endpoint discovery so it costs 0 requests."""
    names: List[str] = []
    seen = set()

    def add(name: str, allow_single: bool = False) -> None:
        name = name.strip()
        low = name.lower()
        if not name or name in seen or low in _PARAM_STOPWORDS:
            return
        # Single-char names are real in query strings (?q=) but noise as object
        # keys in minified code, so only explicit param contexts allow them.
        min_len = 1 if allow_single else 2
        if len(name) < min_len or len(name) > 40:
            return
        seen.add(name)
        names.append(name)

    for m in _QUERY_PARAM_RE.findall(text):
        add(m, allow_single=True)
    for m in _URLSEARCH_RE.findall(text):
        add(m, allow_single=True)
    for block in _AXIOS_PARAMS_RE.findall(text):
        for key in _OBJ_KEY_RE.findall(block):
            add(key)

    return names[:max_params]


def extract_endpoints_from_js(text: str, max_paths: int = 400) -> List[str]:
    """Return a de-duplicated, ordered list of API-ish paths found in JS source."""
    found: List[str] = []
    seen = set()

    def add(raw: str) -> None:
        path = _clean_path(raw)
        if path and path not in seen:
            seen.add(path)
            found.append(path)

    for rx in (_CALL_RE, _BASEURL_RE):
        for m in rx.findall(text):
            add(m)
    for m in _PATH_LITERAL_RE.findall(text):
        add(m)

    return found[:max_paths]


# --------------------------------------------------------------------------- #
# Secret extraction
# --------------------------------------------------------------------------- #


@dataclass
class LeakedSecret:
    kind: str
    redacted: str
    source: str = ""
    confidence: str = "medium"  # high | medium | low
    context: str = ""

    def to_dict(self) -> Dict[str, str]:
        return {
            "kind": self.kind,
            "redacted": self.redacted,
            "source": self.source,
            "confidence": self.confidence,
            "context": self.context,
        }


# (kind, confidence, compiled-regex). Patterns are provider-specific and
# high-signal so they do not fire on ordinary code.
_SECRET_PATTERNS = [
    ("aws_access_key_id", "high", re.compile(r"\b(AKIA[0-9A-Z]{16})\b")),
    ("aws_access_key_id", "high", re.compile(r"\b(ASIA[0-9A-Z]{16})\b")),
    ("google_api_key", "high", re.compile(r"\b(AIza[0-9A-Za-z\-_]{35})\b")),
    ("google_oauth_secret", "high", re.compile(r"\b(GOCSPX-[0-9A-Za-z\-_]{28})\b")),
    ("firebase_db_url", "medium", re.compile(r"(https://[a-z0-9.-]+\.firebaseio\.com)", re.I)),
    ("firebase_app_url", "low", re.compile(r"(https://[a-z0-9-]+\.firebaseapp\.com)", re.I)),
    ("slack_token", "high", re.compile(r"\b(xox[baprs]-[0-9A-Za-z-]{10,48})\b")),
    ("slack_webhook", "high", re.compile(r"(https://hooks\.slack\.com/services/[A-Za-z0-9/+_-]{20,})")),
    ("stripe_live_secret", "high", re.compile(r"\b(sk_live_[0-9A-Za-z]{20,})\b")),
    ("stripe_live_publishable", "medium", re.compile(r"\b(pk_live_[0-9A-Za-z]{20,})\b")),
    ("github_token", "high", re.compile(r"\b((?:ghp|gho|ghs|ghu|ghr)_[0-9A-Za-z]{36,})\b")),
    ("github_fine_grained_pat", "high", re.compile(r"\b(github_pat_[0-9A-Za-z_]{40,})\b")),
    ("sendgrid_key", "high", re.compile(r"\b(SG\.[0-9A-Za-z\-_]{22}\.[0-9A-Za-z\-_]{43})\b")),
    ("twilio_sid", "medium", re.compile(r"\b(AC[0-9a-fA-F]{32})\b")),
    ("mailgun_key", "high", re.compile(r"\b(key-[0-9a-f]{32})\b")),
    ("npm_token", "high", re.compile(r"\b(npm_[0-9A-Za-z]{36})\b")),
    ("openai_key", "high", re.compile(r"\b(sk-(?:proj-)?[0-9A-Za-z\-_]{20,})\b")),
    ("private_key", "high", re.compile(r"(-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----)")),
    ("jwt", "medium", re.compile(r"\b(eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})\b")),
    ("basic_auth_url", "high", re.compile(r"\b([a-z]+://[^/\s:@]+:[^/\s:@]{3,}@[^/\s]+)", re.I)),
]

# Generic assignment catch-all: api_key / secret / token / password = "<value>".
_GENERIC_RE = re.compile(
    r"""(?P<name>[A-Za-z0-9_]{0,20}(?:api[_-]?key|apikey|secret|access[_-]?token|
         auth[_-]?token|client[_-]?secret|password|passwd|private[_-]?key)
         [A-Za-z0-9_]{0,12})
        \s*[:=]\s*["'`](?P<val>[^"'`\s]{12,100})["'`]""",
    re.IGNORECASE | re.VERBOSE,
)

_PLACEHOLDER_RE = re.compile(
    r"(your[-_ ]|replace|example|changeme|placeholder|xxxx|<[^>]+>|\.\.\.|dummy|"
    r"sample|test[-_]?key|fake|todo|none|null|undefined|process\.env|import\.meta)",
    re.IGNORECASE,
)


def _shannon(s: str) -> float:
    if not s:
        return 0.0
    freq = {c: s.count(c) for c in set(s)}
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in freq.values())


def _redact(value: str) -> str:
    value = value.strip()
    if len(value) <= 8:
        return value[:2] + "****"
    return f"{value[:4]}…{value[-3:]} (len {len(value)})"


def _context(text: str, idx: int, span: int = 24) -> str:
    start = max(0, idx - span)
    end = min(len(text), idx + span)
    snippet = text[start:end].replace("\n", " ")
    return re.sub(r"\s+", " ", snippet).strip()


def extract_secrets_from_js(
    text: str, source: str = "", max_secrets: int = 200, include_generic: bool = True,
) -> List[LeakedSecret]:
    """Return de-duplicated leaked secrets found in a JS/text blob.

    `include_generic=False` runs only the high-signal provider patterns (AWS,
    Google, Stripe, GitHub, private keys, JWTs, ...) and skips the low-confidence
    `key=value` catch-all - used by callers (binary/APK parsers) that already do
    their own keyword-based pass and only want the provider coverage added."""
    out: List[LeakedSecret] = []
    seen = set()

    def add(kind: str, confidence: str, value: str, idx: int) -> None:
        key = (kind, value)
        if key in seen:
            return
        seen.add(key)
        out.append(LeakedSecret(
            kind=kind,
            redacted=_redact(value),
            source=source,
            confidence=confidence,
            context=_context(text, idx),
        ))

    for kind, confidence, rx in _SECRET_PATTERNS:
        for m in rx.finditer(text):
            value = m.group(1)
            add(kind, confidence, value, m.start(1))
            if len(out) >= max_secrets:
                return out

    if not include_generic:
        return out

    for m in _GENERIC_RE.finditer(text):
        value = m.group("val")
        if _PLACEHOLDER_RE.search(value) or _PLACEHOLDER_RE.search(m.group("name")):
            continue
        # Require some entropy so we skip things like "description" strings.
        if _shannon(value) < 3.0:
            continue
        add(f"generic:{m.group('name').lower()}", "low", value, m.start("val"))
        if len(out) >= max_secrets:
            break

    return out
