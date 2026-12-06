"""OWASP ZAP "traditional JSON" report (and the -plus variant)."""
from __future__ import annotations

from ..models import ParseError, ParseResult
from ._common import (
    MAX_RAW, Collector, as_dict, find_cves, find_cwes, first_text, join_text, load_json,
    redact_headers, strip_html, text,
)

_RISK = {"0": "info", "1": "low", "2": "medium", "3": "high"}


def parse(data: bytes) -> ParseResult:
    document = load_json(data)
    sites = document.get("site") if isinstance(document, dict) else None
    if isinstance(sites, dict):
        sites = [sites]
    if not isinstance(sites, list):
        raise ParseError("Not a ZAP JSON report: expected an object with a 'site' array.")
    collector = Collector("zap", "ZAP")
    for site_number, site in enumerate(sites, 1):
        if not isinstance(site, dict) or not isinstance(site.get("alerts"), list):
            collector.skip(f"Site {site_number} has no 'alerts' array.")
            continue
        for number, alert in enumerate(site["alerts"], 1):
            if not isinstance(alert, dict):
                collector.skip(f"Site {site_number}, alert {number} is not an object.")
                continue
            try:
                _alert(collector, alert, text(site.get("@name")))
            except Exception:
                collector.skip(f"Site {site_number}, alert {number} could not be read.")
    return collector.finish()


def _alert(collector: Collector, alert: dict, site_name: str) -> None:
    if text(alert.get("confidence")).strip() == "0":
        collector.ignore("ZAP false-positive alerts")
        return
    severity = _RISK.get(text(alert.get("riskcode")).strip(), "unknown")
    cwe = text(alert.get("cweid")).strip()          # "-1" or "0" mean none
    cwes = find_cwes(f"CWE-{cwe}") if cwe.isascii() and cwe.isdigit() and len(cwe) <= 6 else []
    common = dict(
        title=first_text(alert.get("name"), alert.get("alert")),
        severity=severity,
        rule_id=first_text(alert.get("alertRef"), alert.get("pluginid")),
        description=join_text(strip_html(alert.get("desc")), strip_html(alert.get("otherinfo"))),
        remediation=strip_html(alert.get("solution")),
        cves=find_cves(alert.get("reference")),
        cwes=cwes,
    )
    instances = alert.get("instances")
    if not isinstance(instances, list) or not instances:
        collector.add(target=site_name, target_kind="url", **common)
        return
    for position, instance in enumerate(instances):
        if collector.full:
            collector.overflow(len(instances) - position)
            return
        if not isinstance(instance, dict):
            collector.skip("An alert instance is not an object.")
            continue
        method = text(instance.get("method"))[:20]
        param = text(instance.get("param"))[:300]
        location = " ".join(p for p in (method, f"parameter {param}" if param else "") if p)
        parts = []
        for key, label, limit in (
            ("attack", "Attack", 400),
            ("evidence", "Evidence", 600),
            ("otherinfo", "Other info", 300),
            ("request-header", "Request", 500),
            ("request-body", "Request body", 200),
            ("response-header", "Response", 400),
        ):
            value = text(instance.get(key))[:MAX_RAW].strip()
            if value:
                parts.append(f"{label}: {redact_headers(value)[:limit]}")
        collector.add(
            target=first_text(instance.get("uri"), site_name),
            target_kind="url",
            location=location,
            evidence="\n".join(parts),
            **common,
        )
