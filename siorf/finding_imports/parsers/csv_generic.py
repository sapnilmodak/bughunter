"""Generic CSV: columns title, severity, target (required) plus optional detail columns."""
from __future__ import annotations

import csv
import io
import ipaddress
import re
from typing import List, Optional, Tuple

from ..models import ParseError, ParseResult
from ._common import Collector, decode_text, find_cves, find_cwes, score, severity_from_word

REQUIRED = ("title", "severity", "target")
OPTIONAL = ("rule_id", "description", "remediation", "cve", "cwe", "cvss", "location")
_DELIMITERS = (",", ";", "\t")
_HOST_PORT = re.compile(r"^(?:\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9_.-]+):[0-9]{1,5}$")
_FILE_SUFFIX = re.compile(
    r"\.(?:c|cc|cpp|cs|css|go|h|html|java|js|json|jsx|kt|php|properties|py|rb|rs|sh|sql|swift|"
    r"tf|toml|ts|tsx|txt|xml|yaml|yml|env|ini|conf|lock|gradle|jar|dll|exe|so)$",
    re.IGNORECASE,
)


def header_delimiter(document: str) -> Optional[str]:
    """The delimiter under which the first line contains all required column names."""
    first = document[:65536].split("\n", 1)[0].rstrip("\r")
    for delimiter in _DELIMITERS:
        try:
            row = next(csv.reader([first], delimiter=delimiter), [])
        except csv.Error:
            continue
        if set(REQUIRED) <= {cell.strip().lower() for cell in row}:
            return delimiter
    return None


def _target_kind(target: str) -> str:
    """The CSV has no kind column, so it is inferred from the shape of the target."""
    if "://" in target:
        return "url"
    try:
        ipaddress.ip_address(target.strip("[]"))
        return "host"
    except ValueError:
        pass
    if _HOST_PORT.match(target):
        # "app.py:12" is a file with a line number, not a service.
        return "file" if _FILE_SUFFIX.search(target.rsplit(":", 1)[0]) else "service"
    try:
        ipaddress.ip_network(target, strict=False)
        return "host"
    except ValueError:
        pass
    if "/" in target or "\\" in target or _FILE_SUFFIX.search(target):
        return "file"
    return "host"


def parse(data: bytes) -> ParseResult:
    document = decode_text(data)
    if "\x00" in document:
        raise ParseError("The CSV contains NUL bytes; save it as UTF-8 text.")
    delimiter = header_delimiter(document)
    if delimiter is None:
        raise ParseError("The CSV header row must contain the columns: title, severity, target.")
    collector = Collector("csv", "CSV")
    reader = csv.reader(io.StringIO(document, newline=""), delimiter=delimiter)
    try:
        header = [cell.strip().lower() for cell in next(reader)]
        columns: List[Tuple[str, int]] = [
            (name, header.index(name)) for name in REQUIRED + OPTIONAL if name in header
        ]
        for row in reader:
            if not any(cell.strip() for cell in row):
                continue
            if collector.full:
                collector.overflow()
                continue
            _row(collector, columns, len(header), row, reader.line_num)
    except csv.Error:
        raise ParseError(
            f"The CSV cannot be read near line {reader.line_num}: malformed quoting or a field "
            "larger than the allowed size."
        ) from None
    return collector.finish()


def _row(collector: Collector, columns, width: int, row: List[str], line: int) -> None:
    if len(row) > width and any(cell.strip() for cell in row[width:]):
        collector.skip(f"Line {line} has more fields than the header.")
        return
    values = {name: (row[index].strip() if index < len(row) else "") for name, index in columns}
    if not values.get("title") or not values.get("target"):
        collector.skip(f"Line {line} is missing a title or a target.")
        return
    severity = severity_from_word(values.get("severity"))
    if severity == "unknown" and values.get("severity", "").lower() not in ("", "unknown"):
        collector.warn(f"Line {line}: unrecognised severity, imported as unknown.")
    cvss_text = values.get("cvss", "")
    cvss_score, vector = score(cvss_text), ""
    if cvss_score is None and cvss_text:
        if re.match(r"^(?:CVSS:[0-9.]+/|CVSS2#|\(?AV:)", cvss_text):
            vector = cvss_text
        else:
            collector.warn(f"Line {line}: the cvss value is not a score from 0 to 10 or a vector.")
    collector.add(
        title=values["title"],
        severity=severity,
        target=values["target"],
        target_kind=_target_kind(values["target"][:2000]),
        rule_id=values.get("rule_id", ""),
        description=values.get("description", ""),
        remediation=values.get("remediation", ""),
        cves=find_cves(values.get("cve", "")),
        cwes=find_cwes(
            # Split lists such as "79; CWE-89" so each part is read on its own.
            re.split(r"(?<![;,|\s])[;,|\s]+(?=CWE|[0-9])", values.get("cwe", ""), flags=re.IGNORECASE),
            bare_numbers=True,
        ),
        cvss_score=cvss_score,
        cvss_vector=vector,
        location=values.get("location", ""),
    )
