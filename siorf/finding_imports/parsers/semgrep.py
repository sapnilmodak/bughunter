"""Semgrep CLI JSON output (--json)."""
from __future__ import annotations

import re

from ..models import ParseError, ParseResult
from ._common import (
    MAX_RAW, Collector, as_dict, find_cves, find_cwes, first_text, join_text, load_json,
    secret_needles, strings, text,
)

# ERROR / WARNING / INFO are the legacy rule severities, equivalent to High / Medium / Low.
_SEVERITY = {
    "critical": "critical", "high": "high", "medium": "medium", "low": "low",
    "error": "high", "warning": "medium", "info": "low",
}
_SECRET_HINT = re.compile(r"secret|credential|password|private[-_ ]?key|api[-_ ]?key|token", re.IGNORECASE)
_SECRET_CWES = {"CWE-259", "CWE-321", "CWE-798"}


def parse(data: bytes) -> ParseResult:
    document = load_json(data)
    results = document.get("results") if isinstance(document, dict) else None
    if not isinstance(results, list):
        raise ParseError("Not Semgrep JSON output: expected an object with a 'results' array.")
    collector = Collector("semgrep", "Semgrep")
    errors = document.get("errors")
    if isinstance(errors, list) and errors:
        collector.warn(f"Semgrep reported {len(errors)} scan errors; coverage may be incomplete.")
    for number, entry in enumerate(results, 1):
        if collector.full:
            collector.overflow(len(results) - number + 1)
            break
        if not isinstance(entry, dict) or "check_id" not in entry:
            collector.skip(f"Result {number} is not a Semgrep result.")
            continue
        try:
            _result(collector, entry)
        except Exception:
            collector.skip(f"Result {number} could not be read.")
    return collector.finish()


def _result(collector: Collector, entry: dict) -> None:
    extra = as_dict(entry.get("extra"))
    if extra.get("is_ignored") is True:
        collector.ignore("results ignored with nosemgrep")
        return
    metadata = as_dict(extra.get("metadata"))
    check_id = text(entry.get("check_id"))
    cwes = find_cwes(metadata.get("cwe"))
    start = as_dict(entry.get("start"))
    end = as_dict(entry.get("end"))
    location = ""
    if type(start.get("line")) is int:
        location = f"line {text(start['line'])}"
        if type(start.get("col")) is int:
            location += f", column {text(start['col'])}"
        if type(end.get("line")) is int and end["line"] != start["line"]:
            location += f" (ends line {text(end['line'])})"

    lines = text(extra.get("lines"))
    if lines.strip() == "requires login":      # placeholder printed by unauthenticated CLI runs
        lines = ""
    message = text(extra.get("message"))
    fix = text(extra.get("fix"))
    hints = " ".join([check_id, *strings(metadata.get("subcategory")), *strings(metadata.get("category")),
                      *strings(metadata.get("technology"))])
    product = text(metadata.get("product")).lower()
    needles = []
    if product == "secrets" or _SECRET_HINT.search(hints[:MAX_RAW]) or _SECRET_CWES.intersection(cwes):
        # The matched code and the captured metavariables contain the secret.
        captured = [as_dict(v).get("abstract_content") for v in list(as_dict(extra.get("metavars")).values())[:50]]
        needles = secret_needles(lines, *captured)
        lines = ""
        fix = ""

    short_name = check_id.rsplit(".", 1)[-1].replace("-", " ").replace("_", " ")
    references = strings(metadata.get("references"))
    collector.add(
        title=first_text(metadata.get("shortDescription"), short_name, message.strip().split("\n", 1)[0]),
        severity=_SEVERITY.get(text(extra.get("severity")).strip().lower()[:40], "unknown"),
        target=entry.get("path"),
        target_kind="file",
        rule_id=check_id,
        description=join_text(message, "References:\n" + "\n".join(references[:20]) if references else ""),
        remediation=f"Suggested fix:\n{fix[:MAX_RAW]}" if fix.strip() else "",
        cves=find_cves(metadata.get("cve"), metadata.get("sca-vuln-database-identifier")),
        cwes=cwes,
        location=location,
        evidence=lines,
        secrets=needles,
    )
