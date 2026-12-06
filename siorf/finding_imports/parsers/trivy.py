"""Trivy JSON: vulnerabilities, misconfigurations and secrets (schema 2 and the old top-level array)."""
from __future__ import annotations

from typing import Any, Callable, Dict, Optional, Tuple

from ..models import ParseError, ParseResult
from ._common import (
    Collector, as_dict, as_list, find_cves, find_cwes, first_text, join_text, load_json, score,
    secret_needles, severity_from_word, text,
)

_CVSS_VERSIONS = (("V3Score", "V3Vector"), ("V40Score", "V40Vector"), ("V2Score", "V2Vector"))


def parse(data: bytes) -> ParseResult:
    document = load_json(data)
    artifact = ""
    if isinstance(document, list):                      # pre-0.20 layout
        if document and not any(isinstance(r, dict) and "Target" in r for r in document):
            raise ParseError("Not a Trivy report: no result has a 'Target'.")
        results = document
    elif isinstance(document, dict) and any(k in document for k in ("Results", "SchemaVersion", "ArtifactName")):
        results = document.get("Results")
        artifact = text(document.get("ArtifactName"))
        if results is None:                             # Trivy omits the key when nothing was found
            results = []
        if not isinstance(results, list):
            raise ParseError("Not a Trivy report: 'Results' is not an array.")
    else:
        raise ParseError("Not a Trivy JSON report.")
    collector = Collector("trivy", "Trivy")
    sections: Tuple[Tuple[str, Callable], ...] = (
        ("Vulnerabilities", _vulnerability),
        ("Misconfigurations", _misconfiguration),
        ("Secrets", _secret),
    )
    for result_number, result in enumerate(results, 1):
        if not isinstance(result, dict):
            collector.skip(f"Result {result_number} is not an object.")
            continue
        target = first_text(result.get("Target"), artifact)
        for key, handler in sections:
            entries = result.get(key)
            if entries is None:
                continue
            if not isinstance(entries, list):
                collector.skip(f"Result {result_number}: '{key}' is not an array.")
                continue
            for number, entry in enumerate(entries, 1):
                if collector.full:
                    collector.overflow(len(entries) - number + 1)
                    break
                if not isinstance(entry, dict):
                    collector.skip(f"Result {result_number}, {key} entry {number} is not an object.")
                    continue
                try:
                    handler(collector, entry, target)
                except Exception:
                    collector.skip(f"Result {result_number}, {key} entry {number} could not be read.")
    return collector.finish()


def _cvss(entry: Dict[str, Any]) -> Tuple[Optional[float], str]:
    """Score and vector from one vendor: the severity source, then NVD, GHSA, Red Hat, others."""
    vendors = as_dict(entry.get("CVSS"))
    preferred = [text(entry.get("SeveritySource")), "nvd", "ghsa", "redhat"]
    order = [v for v in preferred if v in vendors] + sorted(v for v in vendors if v not in preferred)
    for vendor in order:
        record = as_dict(vendors.get(vendor))
        for score_key, vector_key in _CVSS_VERSIONS:
            value = score(record.get(score_key))
            vector = text(record.get(vector_key))
            if value is not None or vector:
                return value, vector
    return None, ""


def _vulnerability(collector: Collector, entry: dict, result_target: str) -> None:
    identifier = text(entry.get("VulnerabilityID"))
    package = text(entry.get("PkgName"))
    installed = text(entry.get("InstalledVersion"))
    fixed = text(entry.get("FixedVersion"))
    path = text(entry.get("PkgPath"))
    value, vector = _cvss(entry)
    collector.add(
        title=first_text(entry.get("Title"), f"{identifier} in {package}" if identifier and package else identifier),
        severity=severity_from_word(entry.get("Severity")),
        target=f"{package}@{installed}" if package and installed else package,
        target_kind="package",
        rule_id=identifier,
        description=join_text(entry.get("Description"), entry.get("PrimaryURL")),
        remediation=f"Upgrade {package} to version {fixed[:500]}." if package and fixed else "",
        cves=find_cves(identifier),
        cwes=find_cwes(entry.get("CweIDs")),
        cvss_score=value,
        cvss_vector=vector,
        location=" :: ".join(p for p in (result_target, path) if p),
    )


def _lines(start: Any, end: Any) -> str:
    if type(start) is not int or start <= 0:
        return ""
    if type(end) is int and end > start:
        return f"lines {text(start)}-{text(end)}"
    return f"line {text(start)}"


def _misconfiguration(collector: Collector, entry: dict, result_target: str) -> None:
    status = text(entry.get("Status")).upper()
    if status in ("PASS", "EXCEPTION"):
        collector.ignore("passed or excepted configuration checks")
        return
    cause = as_dict(entry.get("CauseMetadata"))
    code = []
    for line in as_list(as_dict(cause.get("Code")).get("Lines"))[:20]:
        line = as_dict(line)
        if line.get("IsCause") is True:
            code.append(f"{text(line.get('Number'))}: {text(line.get('Content'))[:300]}")
    resource = text(cause.get("Resource"))
    collector.add(
        title=entry.get("Title"),
        severity=severity_from_word(entry.get("Severity")),
        target=result_target,
        target_kind="file",
        rule_id=first_text(entry.get("ID"), entry.get("AVDID")),
        description=join_text(entry.get("Message"), entry.get("Description"), entry.get("PrimaryURL")),
        remediation=entry.get("Resolution"),
        location=", ".join(p for p in (resource, _lines(cause.get("StartLine"), cause.get("EndLine"))) if p),
        evidence="\n".join(code),
    )


def _secret(collector: Collector, entry: dict, result_target: str) -> None:
    # "Match" and "Code" hold the secret (masked or not) and are never copied.
    code_lines = [
        as_dict(line).get("Content")
        for line in as_list(as_dict(entry.get("Code")).get("Lines"))[:20]
        if as_dict(line).get("IsCause") is True
    ]
    category = text(entry.get("Category"))
    collector.add(
        title=first_text(entry.get("Title"), entry.get("RuleID")),
        severity=severity_from_word(entry.get("Severity")),
        target=result_target,
        target_kind="file",
        rule_id=entry.get("RuleID"),
        description=f"Trivy detected a secret ({category[:200]})." if category else "Trivy detected a secret.",
        location=_lines(entry.get("StartLine"), entry.get("EndLine")),
        secrets=secret_needles(entry.get("Match"), *code_lines),
    )
