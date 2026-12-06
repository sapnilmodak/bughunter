"""Nessus .nessus export (NessusClientData_v2)."""
from __future__ import annotations

from typing import Dict, List
from xml.etree.ElementTree import Element

from ..models import ParseResult
from ._common import (
    Collector, find_cves, find_cwes, first_text, host_port, join_text, score, severity_from_word,
)
from ._xml import stream_records

ROOT = "NessusClientData_v2"
_SEVERITY = {"0": "info", "1": "low", "2": "medium", "3": "high", "4": "critical"}
# expat reports prefixed names as written in the file.
_COMPLIANCE = "cm:compliance-"


def parse(data: bytes) -> ParseResult:
    collector = Collector("nessus", "Nessus")
    host: Dict[str, str] = {"name": "", "ip": ""}
    counter = {"items": 0}

    def on_open(tag: str, attrs: Dict[str, str]) -> None:
        if tag == "ReportHost":
            host["name"] = attrs.get("name", "").strip()
            host["ip"] = ""

    def on_record(element: Element) -> None:
        if element.tag == "HostProperties":
            for child in element.findall("tag"):
                if child.get("name") == "host-ip":
                    host["ip"] = (child.text or "").strip()
            return
        counter["items"] += 1
        if collector.full:
            collector.overflow()
            return
        try:
            _item(collector, element, first_text(host["name"], host["ip"]))
        except Exception:
            collector.skip(f"ReportItem {counter['items']} could not be read.")

    stream_records(
        data,
        root=ROOT,
        record_tags=("HostProperties", "ReportItem"),
        on_open=on_open,
        on_record=on_record,
        on_oversize=lambda tag: collector.skip(f"An oversized <{tag}> element was skipped."),
    )
    return collector.finish()


def _item(collector: Collector, item: Element, host: str) -> None:
    # Not findtext(): ElementPath rejects prefixed names such as "cm:compliance-result".
    children: Dict[str, List[str]] = {}
    for child in item:
        children.setdefault(child.tag, []).append(child.text or "")

    def values(name: str) -> List[str]:
        return children.get(name, [])

    def value(name: str) -> str:
        return values(name)[0].strip() if values(name) else ""

    result = value(_COMPLIANCE + "result").upper()
    if result == "PASSED":
        collector.ignore("passed compliance checks")
        return

    attribute = item.get("severity", "").strip()
    if attribute:
        severity = _SEVERITY.get(attribute, "unknown")
    else:
        # risk_factor "None" is Nessus' word for informational.
        risk = value("risk_factor")
        severity = "info" if risk.lower() == "none" else severity_from_word(risk)

    port_text = item.get("port", "").strip()
    port = int(port_text) if port_text.isascii() and port_text.isdigit() and len(port_text) <= 5 else 0
    protocol = item.get("protocol", "").strip()
    service = item.get("svc_name", "").strip()
    if host and port:
        target, kind = host_port(host, port), "service"
    else:
        target, kind = host, "host"
    location = ""
    if port_text or protocol:
        location = f"{port_text or '0'}/{protocol}" + (f" ({service})" if service else "")

    cvss, vector = None, ""
    for prefix in ("cvss3", "cvss4", "cvss"):
        cvss = score(value(f"{prefix}_base_score"))
        vector = value(f"{prefix}_vector")
        if cvss is not None or vector:
            break

    solution = value("solution")
    if solution.lower() == "n/a":
        solution = ""
    compliance_name = value(_COMPLIANCE + "check-name")
    if compliance_name:
        location = join_text(location, compliance_name).replace("\n\n", "; ")
    cwes = find_cwes(values("cwe"), bare_numbers=True)
    for xref in values("xref"):
        if xref.strip().upper().startswith("CWE:"):
            cwes.extend(c for c in find_cwes(xref) if c not in cwes)

    collector.add(
        title=first_text(compliance_name, item.get("pluginName"), value("plugin_name")),
        severity=severity,
        target=target,
        target_kind=kind,
        rule_id=item.get("pluginID", ""),
        description=join_text(
            value("synopsis"), value("description"),
            value(_COMPLIANCE + "info"),
            f"Compliance result: {result}" if result else "",
        ),
        remediation=first_text(value(_COMPLIANCE + "solution"), solution),
        cves=find_cves(values("cve")),
        cwes=cwes,
        cvss_score=cvss,
        cvss_vector=vector,
        location=location,
        evidence=first_text(value("plugin_output"), value(_COMPLIANCE + "actual-value")),
    )
