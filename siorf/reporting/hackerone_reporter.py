"""
HackerOne report drafts (Markdown) built from scan findings.

Draft only: this module has no network code and never submits anything. It accepts either the
finding dicts held by the scan service or ``siorf.core.models.Finding`` instances. Anything it
cannot derive from the finding is marked as something the author still has to fill in.
"""

from __future__ import annotations

import json
import re
import shlex
from dataclasses import asdict, dataclass, field, is_dataclass
from typing import Any, Dict, List, Tuple
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from siorf.finding_validation.proof import SENSITIVE_HEADER_NAMES, SENSITIVE_KEY_RE, redact_dict
from siorf.purpleops.telemetry.redact import redact_string

MAX_FINDINGS = 100
_MAX_TEXT = 8000
_MAX_EVIDENCE = 6000
_MAX_URL = 4000
_REDACTED = "REDACTED"

_SEVERITY = {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low",
             "info": "None (informational)", "informational": "None (informational)"}
_HEADER_NAME = re.compile(r"^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,100}$")
_METHOD = re.compile(r"^[A-Z]{1,16}$")
_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
# Credential formats that are unambiguous enough to mask even inside an attack payload.
_TOKENS = re.compile(
    r"\bAKIA[0-9A-Z]{16}\b|\bgh[pousr]_[A-Za-z0-9]{20,}\b|\bsk_(?:live|test)_[A-Za-z0-9]{16,}\b|"
    r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b|\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}|"
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)",
    re.S,
)

# Credential headers quoted inside free text (captured requests and responses).
_HEADER_TEXT = re.compile(r"(?i)\b((?:set-)?cookie|(?:proxy-)?authorization|x-api-key)(\s*:\s*)[^\r\n\"\\]+")

_IMPACT = {
    "xss": "An attacker may run JavaScript in a victim's browser session.",
    "sqli": "An attacker may read or modify database contents.",
    "sql injection": "An attacker may read or modify database contents.",
    "ssrf": "An attacker may make the server send requests to internal resources.",
    "idor": "An attacker may access objects belonging to other users.",
    "rce": "An attacker may execute code on the server.",
}
_REMEDIATION = {
    "xss": "Encode output for its context, validate input and deploy a Content Security Policy.",
    "sqli": "Use parameterised queries and a least-privilege database account.",
    "sql injection": "Use parameterised queries and a least-privilege database account.",
    "ssrf": "Allow-list outbound destinations and block internal address ranges.",
    "idor": "Enforce an ownership check on every object access.",
    "rce": "Never pass user input to an interpreter or shell; patch the affected component.",
}


@dataclass
class HackerOneReport:
    """One finding as the sections of a HackerOne report."""

    title: str
    severity: str
    weakness: str
    description: str
    steps_to_reproduce: List[str]
    impact: str
    proof_of_concept: str
    affected_assets: List[str]
    recommendations: str
    evidence: str = ""
    notes: List[str] = field(default_factory=list)

    def to_markdown(self) -> str:
        lines = [
            f"## {self.title}", "",
            f"**Severity (scanner rating, confirm before submitting):** {self.severity}", "",
            f"**Weakness:** {self.weakness}", "",
            "### Affected assets",
            *([f"- {_inline_code(a)}" for a in self.affected_assets] or ["_Not recorded - add the asset._"]), "",
            "### Description", self.description, "",
            "### Steps to reproduce",
            *[f"{i}. {s}" for i, s in enumerate(self.steps_to_reproduce, 1)], "",
            "### Proof of concept",
        ]
        if self.proof_of_concept:
            lines += ["POSIX shell. Review it before running, and only against assets in scope.", "",
                      _fenced(self.proof_of_concept, "sh")]
        else:
            lines.append("_No HTTP request can be derived from this finding - add your own proof of concept._")
        lines.append("")
        if self.evidence:
            lines += ["### Evidence (redacted, may be truncated)", _fenced(self.evidence, ""), ""]
        lines += ["### Impact", self.impact, "", "### Suggested remediation", self.recommendations, ""]
        if self.notes:
            lines += ["### Before submitting", *[f"- {n}" for n in self.notes], ""]
        return "\n".join(lines)


def _text(value: Any, limit: int = _MAX_TEXT) -> str:
    """Scanner-supplied free text: control characters removed, secrets masked, bounded."""
    if value is None:
        return ""
    if isinstance(value, (dict, list)):
        # Mask string by string: JSON escaping ("\n") would hide token boundaries.
        s = json.dumps(_mask_strings(redact_dict(value)), indent=2, default=str)
    else:
        s = _mask(str(value)).strip()
    return s if len(s) <= limit else s[:limit] + "\n...[truncated]"


def _mask(s: str) -> str:
    s = _CONTROL.sub("", s.replace("\r\n", "\n").replace("\r", "\n"))
    s = _HEADER_TEXT.sub(r"\1\2[REDACTED]", s)
    return _TOKENS.sub("[REDACTED]", redact_string(s)[0])


def _mask_strings(value: Any, depth: int = 0) -> Any:
    if depth > 20:
        return "[REDACTED]"
    if isinstance(value, dict):
        return {k: _mask_strings(v, depth + 1) for k, v in value.items()}
    if isinstance(value, list):
        return [_mask_strings(v, depth + 1) for v in value]
    return _mask(value) if isinstance(value, str) else value


def _one_line(value: Any, limit: int = 300) -> str:
    return " ".join(_text(value, limit).split())


def _inline_code(value: str) -> str:
    return "`" + " ".join(value.split()).replace("`", "%60") + "`"


def _fenced(body: str, lang: str) -> str:
    """A code fence longer than any backtick run in the body, so the body cannot close it."""
    longest = max((len(m) for m in re.findall(r"`{3,}", body)), default=2)
    fence = "`" * (longest + 1)
    return f"{fence}{lang}\n{body}\n{fence}"


def _safe_url(url: str, keep_param: str = "") -> str:
    """Drop URL credentials and mask sensitive query values (the tested parameter is kept)."""
    parts = urlsplit(url)
    netloc = parts.netloc.rsplit("@", 1)[-1]
    pairs = parse_qsl(parts.query, keep_blank_values=True)
    if any(SENSITIVE_KEY_RE.search(k) and k != keep_param for k, _ in pairs):
        pairs = [(k, _REDACTED if SENSITIVE_KEY_RE.search(k) and k != keep_param else v) for k, v in pairs]
        query = urlencode(pairs)
    else:
        query = parts.query
    return _TOKENS.sub(_REDACTED, urlunsplit((parts.scheme, netloc, parts.path, query, parts.fragment)))


class HackerOneReporter:
    """Builds HackerOne-style Markdown drafts from findings."""

    @staticmethod
    def as_dict(finding: Any) -> Dict[str, Any]:
        if is_dataclass(finding) and not isinstance(finding, type):
            return asdict(finding)
        if isinstance(finding, dict):
            return finding
        raise TypeError("finding must be a dict or a Finding dataclass")

    @staticmethod
    def _endpoint(f: Dict[str, Any]) -> str:
        return _CONTROL.sub("", str(f.get("endpoint") or f.get("url") or f.get("file") or "")).strip()

    def build_curl(self, finding: Any) -> str:
        """A shell-safe curl command for the finding, or "" when no HTTP request can be derived."""
        f = self.as_dict(finding)
        url = self._endpoint(f)
        if not re.match(r"^https?://[^\s]+$", url, re.I) or len(url) > _MAX_URL:
            return ""
        method = str(f.get("method") or "GET").upper()
        if not _METHOD.match(method):
            return ""
        param = _CONTROL.sub("", str(f.get("parameter") or ""))
        payload = f.get("payload")
        if isinstance(payload, (dict, list)):
            payload = json.dumps(payload, default=str)
        payload = _TOKENS.sub(_REDACTED, str(payload or "").replace("\x00", ""))
        if len(payload) > _MAX_TEXT:
            return ""

        url = _safe_url(url, param)
        data: List[str] = []
        if payload and method in ("GET", "HEAD") and param:
            parts = urlsplit(url)
            pairs = [(k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True) if k != param]
            url = urlunsplit(parts._replace(query=urlencode(pairs + [(param, payload)])))
        elif payload and method not in ("GET", "HEAD"):
            # "name=value" form: curl takes everything after the first "=" literally (no @file reads).
            data = ["--data-urlencode", f"{param}={payload}"] if param else ["--data-raw", payload]

        args = ["curl", "--globoff", "-i"]
        if method == "HEAD":
            args = ["curl", "--globoff", "--head"]
        elif method != "GET" or data:
            args += ["-X", method]
        for name, value in self._headers(f):
            args += ["-H", f"{name}: {value}"]
        args += data + [url]
        return " ".join(shlex.quote(a) for a in args)

    def _headers(self, f: Dict[str, Any]) -> List[Tuple[str, str]]:
        raw: Any = None
        for source, key in ((f.get("request"), "headers"), (f.get("test_results"), "request_headers")):
            if isinstance(source, dict) and isinstance(source.get(key), dict):
                raw = source[key]
                break
        out: List[Tuple[str, str]] = []
        for name, value in list((raw or {}).items())[:30]:
            name = str(name)
            if not _HEADER_NAME.match(name) or name.lower() in ("host", "content-length"):
                continue
            if name.lower() in SENSITIVE_HEADER_NAMES or SENSITIVE_KEY_RE.search(name):
                value = _REDACTED
            else:
                value = _TOKENS.sub(_REDACTED, " ".join(_CONTROL.sub("", str(value)).split()))[:1000]
            out.append((name, value))
        return out

    def generate_report(self, finding: Any) -> HackerOneReport:
        f = self.as_dict(finding)
        weakness = _one_line(f.get("vulnerability") or f.get("vuln_type") or f.get("type") or f.get("title")) or "Unclassified finding"
        endpoint = self._endpoint(f)
        asset = _safe_url(endpoint) if re.match(r"^https?://", endpoint, re.I) else _one_line(endpoint, 1000)
        param = _one_line(f.get("parameter"), 200)
        method = _one_line(f.get("method") or "GET", 16).upper()
        kind = str(f.get("vuln_type") or weakness).strip().lower()
        poc = self.build_curl(f)

        notes = ["Verify every claim manually and remove internal identifiers.",
                 "Check the program's scope and disclosure rules."]
        title = weakness + (f" in {asset.split('?')[0]}" if asset else "") + (f" (parameter {param})" if param else "")

        description = _text(f.get("description"))
        if not description:
            description = "_The scanner recorded no description - describe the vulnerability here._"
        confidence = f.get("confidence")
        if isinstance(confidence, (int, float)) and not isinstance(confidence, bool) and 0 < confidence <= 1:
            description += f"\n\nScanner confidence: {confidence * 100:.0f}%"

        steps = ["Confirm the asset is in the program's scope and that you are authorised to test it."]
        if poc:
            steps.append("Run the request in the proof of concept below.")
        elif asset:
            steps.append(f"Open {_inline_code(asset)}.")
        if param:
            steps.append(f"The tested parameter is {_inline_code(param)} ({method}).")
        steps.append("Describe the response or behaviour that proves the issue.")

        evidence = f.get("evidence")
        evidence_text = _text(evidence, _MAX_EVIDENCE) if evidence not in (None, "", {}, []) else ""
        if not evidence_text:
            notes.append("No evidence is stored on this finding - attach your own.")
        if f.get("poc_verified") is not True:
            notes.append("The scanner has not marked this finding as exploit-verified.")

        impact = _text(f.get("impact") or f.get("impact_analysis"))
        if not impact:
            generic = _IMPACT.get(kind)
            impact = "_Not established by the scanner - describe the demonstrated impact._"
            if generic:
                impact += f"\n\nTypical impact of this class (not verified here): {generic}"
        remediation = _text(f.get("remediation") or f.get("recommendation")) or _REMEDIATION.get(
            kind, "_No remediation recorded for this finding._")

        severity = str(f.get("severity") or "").lower()
        return HackerOneReport(
            title=title[:250],
            severity=_SEVERITY.get(severity, "Unrated"),
            weakness=weakness,
            description=description,
            steps_to_reproduce=steps,
            impact=impact,
            proof_of_concept=poc,
            affected_assets=[asset] if asset else [],
            recommendations=remediation,
            evidence=evidence_text,
            notes=notes,
        )

    def export(self, scan_id: str, findings: List[Tuple[int, Any]]) -> Dict[str, Any]:
        """Markdown draft for ``(finding_index, finding)`` pairs, at most MAX_FINDINGS of them."""
        total = len(findings)
        included = findings[:MAX_FINDINGS]
        truncated = total > len(included)
        parts = [
            "# Bug bounty submission draft", "",
            f"**Scan ID:** {_inline_code(scan_id)}", "",
            "_Draft only - nothing has been submitted. One HackerOne report should cover one issue._", "",
        ]
        if truncated:
            parts += [f"_Only the first {len(included)} of {total} findings are included. "
                      "Export the others one at a time._", ""]
        if not included:
            parts += ["_This scan has no findings._", ""]
        summaries = []
        for index, finding in included:
            report = self.generate_report(finding)
            parts += [report.to_markdown(), "---", ""]
            summaries.append({"finding_index": index, "title": report.title, "severity": report.severity,
                              "has_poc": bool(report.proof_of_concept)})
        return {"success": True, "markdown": "\n".join(parts), "finding_count": total,
                "included_count": len(included), "truncated": truncated, "findings": summaries}
