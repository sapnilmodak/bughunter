"""Nuclei results: JSONL (-jsonl) or a JSON array (-json-export)."""
from __future__ import annotations

import re
from typing import Any, Iterator, Tuple

from ..models import ParseError, ParseResult
from ._common import (
    MAX_RAW, Collector, as_dict, decode_text, find_cves, find_cwes, first_text, join_text, loads_json,
    redact_headers, score, secret_needles, severity_from_word, strings, text,
)

_SECRET_HINT = re.compile(r"token|secret|credential|password|default-login|api-?key|private-?key", re.IGNORECASE)
_HOST_PORT = re.compile(r"^(?:\[[0-9A-Fa-f:.]+\]|[^/\\:\s]+):[0-9]{1,5}$")


def is_record(value: Any) -> bool:
    return isinstance(value, dict) and ("template-id" in value or "templateID" in value)


def parse(data: bytes) -> ParseResult:
    document = decode_text(data)
    collector = Collector("nuclei", "Nuclei")
    seen = 0
    for number, record in _records(document, collector):
        if collector.full:
            collector.overflow()
            continue
        if not is_record(record):
            collector.skip(f"Entry {number} is not a Nuclei result.")
            continue
        seen += 1
        try:
            _record(collector, record)
        except Exception:
            collector.skip(f"Entry {number} could not be read.")
    if not seen and collector.result.skipped and not collector.full:
        raise ParseError("No Nuclei results could be read from the file.")
    return collector.finish()


def _records(document: str, collector: Collector) -> Iterator[Tuple[int, Any]]:
    stripped = document.strip()
    if stripped.startswith("["):
        value = loads_json(stripped)
        if not isinstance(value, list):
            raise ParseError("Expected a JSON array of Nuclei results.")
        yield from enumerate(value, 1)
        return
    # JSON Lines. Only "\n" separates records: U+2028 may appear unescaped inside strings.
    start, number = 0, 0
    length = len(stripped)
    while start < length:
        end = stripped.find("\n", start)
        end = length if end < 0 else end
        line = stripped[start:end].strip()
        start = end + 1
        number += 1
        if not line:
            continue
        if collector.full:
            yield number, None          # counted as overflow without decoding
            continue
        try:
            record = loads_json(line)
        except ParseError:
            collector.skip(f"Line {number} is not valid JSON.")
            continue
        yield number, record


def _record(collector: Collector, record: dict) -> None:
    if record.get("matcher-status") is False:
        collector.ignore("unmatched Nuclei results")
        return
    info = as_dict(record.get("info"))
    classification = as_dict(info.get("classification"))
    template = first_text(record.get("template-id"), record.get("templateID"))
    protocol = text(record.get("type")).lower()[:30]

    target = first_text(record.get("matched-at"), record.get("matched"), record.get("url"), record.get("host"))
    if "://" in target[:40]:
        kind = "url"
    elif protocol == "file":
        kind = "file"
    elif _HOST_PORT.match(target[:600]):
        kind = "service"
    else:
        kind = "host"

    matcher = first_text(record.get("matcher-name"), record.get("matcher_name"))
    extractor = text(record.get("extractor-name"))
    location = "; ".join(p for p in (
        f"matcher {matcher[:150]}" if matcher else "",
        f"extractor {extractor[:150]}" if extractor else "",
    ) if p)

    extracted = strings(record.get("extracted-results"))
    tags = ",".join(strings(info.get("tags")))
    hints = " ".join((template, tags, text(record.get("template-path")) or text(record.get("template"))))
    needles = []
    parts = []
    if _SECRET_HINT.search(hints[:MAX_RAW]):
        # Matched values and traffic of these templates are the credential itself.
        needles = secret_needles(*extracted)
    else:
        if extracted:
            parts.append("Extracted: " + redact_headers("\n".join(extracted)[:MAX_RAW])[:500])
        for key, label in (("request", "Request"), ("response", "Response")):
            value = text(record.get(key))[:MAX_RAW]
            if value:
                parts.append(f"{label}:\n{redact_headers(value)[:700]}")

    references = strings(info.get("reference"))
    collector.add(
        title=first_text(info.get("name"), template),
        severity=severity_from_word(info.get("severity")),
        target=target,
        target_kind=kind,
        rule_id=template,
        description=join_text(info.get("description"), "References:\n" + "\n".join(references[:20]) if references else ""),
        remediation=info.get("remediation"),
        cves=find_cves(classification.get("cve-id")),
        cwes=find_cwes(classification.get("cwe-id")),
        cvss_score=score(classification.get("cvss-score")),
        cvss_vector=classification.get("cvss-metrics"),
        location=location,
        evidence="\n\n".join(parts),
        secrets=needles,
    )
