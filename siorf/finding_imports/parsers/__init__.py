"""Parsers that turn third-party security tool reports into ``ParseResult``.

Pure functions: no database, no network. The only exception raised to callers is ``ParseError``.
"""
from __future__ import annotations

from typing import Any, Callable, Dict, List

from ..models import FormatInfo, ParseError, ParseResult
from . import burp, csv_generic, gitleaks, nessus, nuclei, sarif, semgrep, trivy, zap
from ._common import check_size, decode_text, loads_json
from ._xml import root_tag

__all__ = ["FORMATS", "detect_format", "parse"]

FORMATS: List[FormatInfo] = [
    FormatInfo("sarif", "SARIF 2.1.0", (".sarif", ".json")),
    FormatInfo("nessus", "Nessus (.nessus XML v2)", (".nessus", ".xml")),
    FormatInfo("burp", "Burp Suite XML issue export", (".xml",)),
    FormatInfo("zap", "ZAP traditional JSON report", (".json",)),
    FormatInfo("nuclei", "Nuclei JSONL / JSON", (".jsonl", ".ndjson", ".json")),
    FormatInfo("trivy", "Trivy JSON", (".json",)),
    FormatInfo("semgrep", "Semgrep JSON", (".json",)),
    FormatInfo("gitleaks", "Gitleaks JSON", (".json",)),
    FormatInfo("csv", "Generic CSV (title, severity, target)", (".csv",)),
]

_PARSERS: Dict[str, Callable[[bytes], ParseResult]] = {
    "sarif": sarif.parse,
    "nessus": nessus.parse,
    "burp": burp.parse,
    "zap": zap.parse,
    "nuclei": nuclei.parse,
    "trivy": trivy.parse,
    "semgrep": semgrep.parse,
    "gitleaks": gitleaks.parse,
    "csv": csv_generic.parse,
}


def detect_format(filename: str, data: bytes) -> str:
    """Identify the format from the content (the extension only helps with error messages)."""
    try:
        return _detect(filename if isinstance(filename, str) else "", check_size(data))
    except ParseError:
        raise
    except Exception:
        raise ParseError("The file format could not be identified.") from None


def parse(data: bytes, filename: str = "", format_id: str = "auto") -> ParseResult:
    data = check_size(data)
    if format_id == "auto":
        format_id = detect_format(filename, data)
    parser = _PARSERS.get(format_id) if isinstance(format_id, str) else None
    if parser is None:
        raise ParseError("Unsupported report format. Supported: " + ", ".join(_PARSERS) + ".")
    try:
        return parser(data)
    except ParseError:
        raise
    except (RecursionError, MemoryError):
        raise ParseError("The document is too complex to read.") from None
    except Exception:
        # Last line of defence: hostile input must not surface as a server error.
        raise ParseError(f"The document cannot be read as {format_id}.") from None


def _detect(filename: str, data: bytes) -> str:
    head = data[:4096]
    if head[:2] in (b"\xff\xfe", b"\xfe\xff"):
        head = head[: len(head) // 2 * 2].decode("utf-16", "replace").encode("utf-8")
    head = head.removeprefix(b"\xef\xbb\xbf").lstrip()
    if not head:
        head = decode_text(data).lstrip()[:16].encode("utf-8", "replace")
    if head.startswith(b"<"):
        tag = root_tag(data)
        if tag == nessus.ROOT:
            return "nessus"
        if tag == burp.ROOT:
            return "burp"
        if tag == "OWASPZAPReport":
            raise ParseError("ZAP XML reports are not supported; export the traditional JSON report.")
        raise ParseError("Unrecognised XML document.")

    document = decode_text(data)
    stripped = document.strip()
    if stripped.startswith(("{", "[")):
        try:
            value = loads_json(stripped)
        except ParseError as error:
            if _looks_like_nuclei_lines(stripped):
                return "nuclei"
            raise error
        matches = _json_matches(value)
        if len(matches) == 1:
            return matches[0]
        if matches:
            raise ParseError(f"The file matches several formats ({', '.join(matches)}); choose one.")
        if value == []:
            raise ParseError("The report is an empty list, so its format cannot be detected; choose one.")
        raise ParseError("Unrecognised JSON report format.")

    if csv_generic.header_delimiter(document) is not None:
        return "csv"
    if filename.lower().endswith(".csv"):
        raise ParseError("The CSV header row must contain the columns: title, severity, target.")
    raise ParseError("Unrecognised report format.")


def _looks_like_nuclei_lines(document: str) -> bool:
    for line in document[: 4 * 1024 * 1024].split("\n", 20)[:20]:
        try:
            if nuclei.is_record(loads_json(line.strip())):
                return True
        except ParseError:
            continue
    return False


def _json_matches(value: Any) -> List[str]:
    matches: List[str] = []
    if isinstance(value, dict):
        schema = value.get("$schema")
        if isinstance(value.get("runs"), list) and (
            "version" in value or (isinstance(schema, str) and "sarif" in schema.lower())
        ):
            matches.append("sarif")
        sites = value.get("site")
        sites = [sites] if isinstance(sites, dict) else sites
        if isinstance(sites, list) and (
            "@programName" in value or "@version" in value
            or any(isinstance(s, dict) and "alerts" in s for s in sites[:50])
        ):
            matches.append("zap")
        if nuclei.is_record(value):
            matches.append("nuclei")
        if ("SchemaVersion" in value and ("ArtifactName" in value or "Results" in value)) or (
            isinstance(value.get("Results"), list)
            and any(isinstance(r, dict) and "Target" in r for r in value["Results"][:50])
        ):
            matches.append("trivy")
        results = value.get("results")
        if isinstance(results, list):
            if any(isinstance(r, dict) and "check_id" in r and "path" in r for r in results[:50]) or (
                not results and "errors" in value and "paths" in value
            ):
                matches.append("semgrep")
    elif isinstance(value, list):
        sample = value[:50]
        if any(gitleaks.is_record(item) for item in sample):
            matches.append("gitleaks")
        if any(nuclei.is_record(item) for item in sample):
            matches.append("nuclei")
        if any(
            isinstance(item, dict) and "Target" in item
            and any(k in item for k in ("Vulnerabilities", "Misconfigurations", "Secrets", "Class", "Type"))
            for item in sample
        ):
            matches.append("trivy")
    return matches
