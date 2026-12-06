"""Gitleaks JSON report. The secret itself is never stored."""
from __future__ import annotations

from ..models import ParseError, ParseResult
from ._common import Collector, first_text, load_json, secret_needles, text


def is_record(value) -> bool:
    return isinstance(value, dict) and "RuleID" in value and "File" in value


def parse(data: bytes) -> ParseResult:
    document = load_json(data)
    if not isinstance(document, list):
        raise ParseError("Not a Gitleaks JSON report: expected an array of leaks.")
    if document and not any(is_record(item) for item in document):
        raise ParseError("Not a Gitleaks JSON report: no entry has 'RuleID' and 'File'.")
    collector = Collector("gitleaks", "Gitleaks")
    for number, entry in enumerate(document, 1):
        if collector.full:
            collector.overflow(len(document) - number + 1)
            break
        if not is_record(entry):
            collector.skip(f"Entry {number} is not a Gitleaks leak.")
            continue
        try:
            _leak(collector, entry)
        except Exception:
            collector.skip(f"Entry {number} could not be read.")
    return collector.finish()


def _leak(collector: Collector, entry: dict) -> None:
    # Match and Secret are used only to scrub the other fields. Commit message, author and e-mail
    # are not imported.
    location = []
    start = entry.get("StartLine")
    if type(start) is int and start > 0:
        location.append(f"line {text(start)}")
    column = entry.get("StartColumn")
    if type(column) is int and column > 0:
        location.append(f"column {text(column)}")
    commit = text(entry.get("Commit")).strip()
    if commit:
        location.append(f"commit {commit[:40]}")
    rule = text(entry.get("RuleID"))
    description = text(entry.get("Description"))
    collector.add(
        title=first_text(description, f"Secret detected by rule {rule[:200]}" if rule else ""),
        severity="unknown",             # Gitleaks assigns no severity
        target=entry.get("File"),
        target_kind="file",
        rule_id=rule,
        description=description,
        location=", ".join(location),
        secrets=secret_needles(entry.get("Secret"), entry.get("Match")),
    )
