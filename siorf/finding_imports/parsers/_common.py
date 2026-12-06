"""Shared helpers for the report parsers.

Everything here treats the input as untrusted: values may have any type, strings may be huge or
contain control characters, and nested structures may be missing.
"""
from __future__ import annotations

import html
import json
import math
import re
from typing import Any, Dict, Iterable, List, Optional

from .. import models
from ..models import ParsedFinding, ParseError, ParseResult

# The contract caps title, text and snippet. These bound the remaining fields.
MAX_TARGET = 2000
MAX_RULE_ID = 300
MAX_LOCATION = 500
MAX_VECTOR = 200
MAX_IDS = 100            # CVEs / CWEs kept per finding
MAX_WARNINGS = 50
MAX_NEEDLES = 500        # secret strings scrubbed from one finding
MAX_RAW = 64 * 1024      # raw characters looked at before cleaning one value

REDACTED = "[REDACTED]"

_CONTROL = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\ud800-\udfff]")
_CVE = re.compile(r"(?<![A-Za-z0-9])CVE-[0-9]{4}-[0-9]{4,19}(?![0-9])", re.IGNORECASE)
_CWE = re.compile(r"(?<![A-Za-z])CWE[-_: ]?([0-9]{1,6})(?![0-9])", re.IGNORECASE)
_BARE_NUMBER = re.compile(r"(?<![A-Za-z0-9_.-])([0-9]{1,6})(?![A-Za-z0-9_.-])")

_SENSITIVE_HEADERS = r"(?:proxy-authorization|authorization|set-cookie2?|cookie|x-api-key|x-auth-token)"
# Anywhere in an excerpt (raw header, JSON dump, curl command): drop the rest of the line, plus
# folded continuation lines. Over-redaction is preferred to leaking a credential.
_HEADER_ANYWHERE = re.compile(
    r"(?<![A-Za-z0-9])(" + _SENSITIVE_HEADERS + r")(\\{0,3}[\"']?[ \t]*[:=])"
    r"[^\r\n]*(?:(?:\r\n|\r|\n)[ \t]+[^\r\n]*)*",
    re.IGNORECASE,
)
# In prose fields only header lines are redacted, so sentences about cookies stay readable.
_HEADER_LINE = re.compile(
    r"^([ \t>]*" + _SENSITIVE_HEADERS + r")([ \t]*:)[^\r\n]*(?:(?:\r\n|\r|\n)[ \t]+[^\r\n]*)*",
    re.IGNORECASE | re.MULTILINE,
)
_URL_USERINFO = re.compile(r"^([A-Za-z][A-Za-z0-9+.-]{0,30}://)[^/?#\s]*@")

_SEVERITY_ALIASES = {
    "critical": "critical",
    "high": "high",
    "medium": "medium",
    "moderate": "medium",
    "low": "low",
    "info": "info",
    "informational": "info",
    "information": "info",
    "unknown": "unknown",
}


# --------------------------------------------------------------------------- value coercion

def as_dict(value: Any) -> Dict[str, Any]:
    return value if isinstance(value, dict) else {}


def as_list(value: Any) -> List[Any]:
    return value if isinstance(value, list) else []


def text(value: Any) -> str:
    """A string for scalar values; empty for null, booleans and containers."""
    if isinstance(value, str):
        return value
    if isinstance(value, bool):
        return ""
    if isinstance(value, (int, float)):
        try:
            return str(value)
        except ValueError:          # integer too long to convert
            return ""
    return ""


def first_text(*values: Any) -> str:
    for value in values:
        result = text(value).strip()
        if result:
            return result
    return ""


def strings(value: Any) -> List[str]:
    """Accept a string or a list of strings (several tools use both)."""
    if isinstance(value, list):
        return [text(item)[:MAX_RAW] for item in value[:1000] if text(item)]
    single = text(value)
    return [single[:MAX_RAW]] if single else []


def join_text(*parts: Any) -> str:
    seen: List[str] = []
    for part in parts:
        value = text(part)[:MAX_RAW].strip()
        if value and value not in seen:
            seen.append(value)
    return "\n\n".join(seen)


def clean(value: Any, limit: int) -> str:
    raw = text(value)[: max(limit * 2, MAX_RAW)]
    return _CONTROL.sub("", raw).strip()[:limit].rstrip()


def one_line(value: Any, limit: int) -> str:
    raw = text(value)[: max(limit * 2, MAX_RAW)]
    return " ".join(_CONTROL.sub("", raw).split())[:limit].rstrip()


def strip_html(value: Any) -> str:
    raw = text(value)[:MAX_RAW]
    if not raw:
        return ""
    raw = re.sub(r"(?i)<br\s{0,20}/?>|</p>|</li>|</div>|</tr>|</h[1-6]>", "\n", raw)
    raw = re.sub(r"(?i)<li(?:\s[^<>]{0,500})?>", "- ", raw)
    raw = re.sub(r"</?[A-Za-z!][^<>]{0,2000}>", "", raw)
    raw = html.unescape(raw)
    # The lookbehind keeps this linear on long runs of blanks.
    raw = re.sub(r"(?<![ \t])[ \t]+\n", "\n", raw)
    return re.sub(r"\n{3,}", "\n\n", raw).strip()


# --------------------------------------------------------------------------- normalisation

def severity_from_word(value: Any) -> str:
    return _SEVERITY_ALIASES.get(text(value).strip().lower()[:40], "unknown")


def severity_from_score(score: float) -> str:
    """CVSS v3 qualitative bands, for sources that state only a numeric severity score above 0."""
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    return "low"


def score(value: Any) -> Optional[float]:
    if isinstance(value, bool) or not isinstance(value, (int, float, str)):
        return None
    if isinstance(value, str):
        value = value.strip()
        if not value or len(value) > 32:
            return None
    try:
        number = float(value)
    except (ValueError, OverflowError):
        return None
    if not math.isfinite(number) or number < 0.0 or number > 10.0:
        return None
    return number


def find_cves(*values: Any) -> List[str]:
    found: Dict[str, None] = {}
    for value in values:
        for item in strings(value):
            for match in _CVE.finditer(item):
                found.setdefault(match.group(0).upper(), None)
                if len(found) >= MAX_IDS:
                    return list(found)
    return list(found)


def find_cwes(*values: Any, bare_numbers: bool = False) -> List[str]:
    """Extract CWE ids. ``bare_numbers`` is only for fields that are defined to hold CWE numbers."""
    found: Dict[str, None] = {}
    for value in values:
        for item in strings(value):
            numbers = [m.group(1) for m in _CWE.finditer(item)]
            if bare_numbers and not numbers:
                numbers = [m.group(1) for m in _BARE_NUMBER.finditer(item)]
            for number in numbers:
                if int(number) > 0:
                    found.setdefault(f"CWE-{int(number)}", None)
                if len(found) >= MAX_IDS:
                    return list(found)
    return list(found)


def redact_headers(value: str) -> str:
    return _HEADER_ANYWHERE.sub(lambda m: f"{m.group(1)}{m.group(2)} {REDACTED}", value)


def redact_header_lines(value: str) -> str:
    return _HEADER_LINE.sub(lambda m: f"{m.group(1)}{m.group(2)} {REDACTED}", value)


def scrub(value: str, secrets: Iterable[str]) -> str:
    for secret in secrets:
        if secret in value:
            value = value.replace(secret, REDACTED)
    return value


def secret_needles(*values: Any) -> List[str]:
    """Strings that must not survive into any output field, longest first."""
    needles = set()
    for value in values:
        raw = text(value)
        for candidate in [raw, raw.strip(), *raw[:MAX_RAW].splitlines()[:50]]:
            candidate = candidate.strip()
            if len(candidate) >= 4:
                needles.add(candidate)
    return sorted(needles, key=len, reverse=True)[:MAX_NEEDLES]


def host_port(host: str, port: int) -> str:
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    return f"{host}:{port}"


# --------------------------------------------------------------------------- result building

class Collector:
    """Builds a ParseResult while enforcing the field caps and the finding limit."""

    def __init__(self, format_id: str, tool: str) -> None:
        self.result = ParseResult(format_id=format_id, tool=tool)
        self._over_limit = 0
        self._ignored: Dict[str, int] = {}

    @property
    def full(self) -> bool:
        return len(self.result.findings) >= models.MAX_FINDINGS

    def warn(self, message: str) -> None:
        warnings = self.result.warnings
        message = one_line(message, 300)
        if message in warnings or len(warnings) >= MAX_WARNINGS - 2:
            return                  # two slots are reserved for the summaries in finish()
        warnings.append(message)

    def skip(self, reason: str) -> None:
        self.result.skipped += 1
        self.warn(reason)

    def ignore(self, reason: str) -> None:
        """An entry that is deliberately not a finding (passed check, suppressed result)."""
        self._ignored[reason] = self._ignored.get(reason, 0) + 1

    def overflow(self, count: int = 1) -> None:
        self._over_limit += count
        self.result.skipped += count

    def add(
        self,
        *,
        title: Any,
        severity: str,
        target: Any,
        target_kind: str,
        rule_id: Any = "",
        description: Any = "",
        remediation: Any = "",
        cves: Optional[List[str]] = None,
        cwes: Optional[List[str]] = None,
        cvss_score: Optional[float] = None,
        cvss_vector: Any = "",
        location: Any = "",
        evidence: Any = "",
        secrets: Iterable[str] = (),
    ) -> None:
        if self.full:
            self.overflow()
            return
        needles = list(secrets)

        def prepared(value: Any) -> str:
            raw = text(value)
            # Scrub before any truncation so a secret cut in half cannot slip through.
            return scrub(raw, needles) if needles else raw

        clean_rule = one_line(prepared(rule_id), MAX_RULE_ID)
        clean_title = one_line(prepared(title), models.MAX_TITLE) or one_line(clean_rule, models.MAX_TITLE)
        clean_target = one_line(
            _URL_USERINFO.sub(r"\1", prepared(target)[:MAX_RAW].strip()), MAX_TARGET
        )
        if not clean_title:
            self.skip("Entry skipped: it has no title or rule id.")
            return
        if not clean_target:
            self.skip("Entry skipped: it does not say what is affected (no target).")
            return
        def prose(value: Any) -> str:
            # Cut to twice the cap before redacting: enough input, and cheap for repeated rule text.
            excerpt = prepared(value)[: 2 * models.MAX_TEXT]
            return clean(redact_header_lines(excerpt), models.MAX_TEXT)

        self.result.findings.append(ParsedFinding(
            title=clean_title,
            severity=severity if severity in models.SEVERITIES else "unknown",
            target=clean_target,
            target_kind=target_kind,
            rule_id=clean_rule,
            description=prose(description),
            remediation=prose(remediation),
            cves=list(cves or [])[:MAX_IDS],
            cwes=list(cwes or [])[:MAX_IDS],
            cvss_score=cvss_score,
            cvss_vector=one_line(prepared(cvss_vector), MAX_VECTOR),
            location=one_line(prepared(location), MAX_LOCATION),
            evidence=clean(redact_headers(prepared(evidence)[:MAX_RAW]), models.MAX_SNIPPET),
        ))

    def finish(self) -> ParseResult:
        if self._ignored:
            summary = ", ".join(f"{count} {reason}" for reason, count in sorted(self._ignored.items()))
            self.result.warnings.append(f"Not imported by design: {summary}.")
        if self._over_limit:
            self.result.warnings.append(
                f"Only the first {models.MAX_FINDINGS} findings were read; "
                f"{self._over_limit} further entries were skipped."
            )
        del self.result.warnings[MAX_WARNINGS:]
        return self.result


# --------------------------------------------------------------------------- decoding

def check_size(data: Any) -> bytes:
    if not isinstance(data, (bytes, bytearray)):
        raise ParseError("The uploaded document must be provided as bytes.")
    if len(data) > models.MAX_UPLOAD_BYTES:
        raise ParseError(f"The file is larger than the {models.MAX_UPLOAD_BYTES} byte upload limit.")
    if not data or not data.strip():
        raise ParseError("The file is empty.")
    return bytes(data)


def decode_text(data: bytes) -> str:
    encoding = "utf-16" if data[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig"
    try:
        return data.decode(encoding)
    except UnicodeError:
        raise ParseError("The file is not valid UTF-8 (or BOM-marked UTF-16) text.") from None


def loads_json(document: str) -> Any:
    try:
        return json.loads(document)
    except RecursionError:
        raise ParseError("The JSON is nested too deeply.") from None
    except json.JSONDecodeError as exc:
        raise ParseError(f"The file is not valid JSON (line {exc.lineno}, column {exc.colno}).") from None
    except ValueError:
        raise ParseError("The file is not valid JSON.") from None


def load_json(data: bytes) -> Any:
    return loads_json(decode_text(data))
