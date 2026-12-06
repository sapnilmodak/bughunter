"""Normalize each module's stored ``results`` dict into the single finding
shape ``siorf/attack_graph/graph_builder.build_attack_graph`` and
``siorf/exploitation/chain_planner.ChainPlanner`` already consume:

    {
        "vulnerability": str,
        "type": str,
        "description": str,
        "endpoint": str,          # URL for web/recon, host:ip, or file:line
        "severity": "critical|high|medium|low|info",
        "source_scan_type": str,  # "dast" | "recon" | "binary_analysis" | "code_audit"
        "confidence": float,      # optional, 0..1 - fed to chain confidence
        "source_ref": {...},      # optional, where this finding came from
    }

Pure functions, stdlib only - no DB, no network, no heavy engine imports - so
the aggregation/planning core is unit-testable on any host (the real engines
need native libraries that this project's Windows host blocks; see
run-tests-in-docker). Every reader is defensive: module result dicts vary in
shape across versions, so each field is looked up across its plausible keys
and missing data is skipped, never raised.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

# Source-type tags. Kept distinct from the network-module tags in
# siorf/api/services/cross_module_attack_graph_service.py so a combined
# engagement can carry both without collision.
SRC_DAST = "dast"
SRC_RECON = "recon"
SRC_BINARY = "binary_analysis"
SRC_CODE_AUDIT = "code_audit"

_VALID_SEVERITIES = ("critical", "high", "medium", "low", "info")


def _severity(value: Any, default: str = "info") -> str:
    s = str(value or "").strip().lower()
    return s if s in _VALID_SEVERITIES else default


def _confidence(finding: Dict[str, Any]) -> Optional[float]:
    """Best-effort 0..1 confidence from whatever the producing module stored."""
    raw = finding.get("confidence")
    if isinstance(raw, (int, float)):
        c = float(raw)
        return c / 100.0 if c > 1.0 else max(0.0, min(1.0, c))
    score = finding.get("confidence_score")
    if isinstance(score, (int, float)):
        return max(0.0, min(1.0, float(score) / 100.0))
    return None


def _emit(
    out: List[Dict[str, Any]],
    *,
    vulnerability: str,
    type_: str,
    description: str,
    endpoint: str,
    severity: str,
    source: str,
    confidence: Optional[float] = None,
    source_ref: Optional[Dict[str, Any]] = None,
) -> None:
    row: Dict[str, Any] = {
        "vulnerability": vulnerability or type_ or "finding",
        "type": type_ or "",
        "description": description or "",
        "endpoint": str(endpoint or ""),
        "severity": severity,
        "source_scan_type": source,
    }
    if confidence is not None:
        row["confidence"] = confidence
    if source_ref:
        row["source_ref"] = source_ref
    out.append(row)


# ---------------------------------------------------------------------------
# Web application scan (DAST)
# ---------------------------------------------------------------------------
def normalize_dast_findings(
    findings: List[Dict[str, Any]], scan_id: Optional[str] = None
) -> List[Dict[str, Any]]:
    """`findings` is the list ScanService already returns for a scan. These are
    already close to the target shape; we re-key defensively and tag the source
    so cross-domain chain rules can match them against other modules."""
    out: List[Dict[str, Any]] = []
    for f in findings or []:
        if not isinstance(f, dict):
            continue
        endpoint = (
            f.get("endpoint") or f.get("url") or f.get("location")
            or (f.get("request") or {}).get("url") if isinstance(f.get("request"), dict) else f.get("endpoint")
        )
        vuln = f.get("vulnerability") or f.get("type") or f.get("name") or f.get("title") or ""
        validation = f.get("exploit_validation")
        row_out_len = len(out)
        _emit(
            out,
            vulnerability=str(vuln),
            type_=str(f.get("type") or vuln),
            description=str(f.get("description") or f.get("detail") or ""),
            endpoint=str(endpoint or f.get("endpoint") or ""),
            severity=_severity(f.get("severity"), "medium"),
            source=SRC_DAST,
            confidence=_confidence(f),
            source_ref={"scan_id": scan_id, "finding_id": f.get("id")} if scan_id else None,
        )
        # Preserve live-replay verification so chain confidence trusts it fully
        # (chain_planner._finding_confidence reads exploit_validation.confirmed).
        if isinstance(validation, dict) and len(out) > row_out_len:
            out[-1]["exploit_validation"] = validation
    return out


# ---------------------------------------------------------------------------
# Recon
# ---------------------------------------------------------------------------
def normalize_recon_findings(results: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Turn a recon run's result dict into findings: nuclei hits (real
    vulnerabilities), leaked JS-bundle secrets, and exposed vhosts. Passive
    enumeration (subdomains, ports) is context, not a finding, so it is not
    emitted as a chainable node here."""
    out: List[Dict[str, Any]] = []
    results = results or {}
    target = str(results.get("target") or "")

    for n in results.get("nuclei_findings") or []:
        if not isinstance(n, dict):
            continue
        name = n.get("name") or n.get("template_id") or n.get("template") or "nuclei_finding"
        _emit(
            out,
            vulnerability=str(name),
            type_=str(n.get("template_id") or "nuclei"),
            description=str(n.get("description") or n.get("matcher_name") or ""),
            endpoint=str(n.get("matched_at") or n.get("host") or n.get("url") or target),
            severity=_severity(n.get("severity"), "info"),
            source=SRC_RECON,
        )

    for s in results.get("secrets") or []:
        if not isinstance(s, dict):
            continue
        kind = s.get("type") or s.get("rule") or s.get("detector") or "exposed_secret"
        _emit(
            out,
            vulnerability=f"exposed_secret:{kind}",
            type_="secret",
            description=str(s.get("description") or f"{kind} leaked in client-side bundle"),
            endpoint=str(s.get("source") or s.get("url") or s.get("file") or target),
            severity=_severity(s.get("severity"), "high"),
            source=SRC_RECON,
        )

    for v in results.get("vhosts") or []:
        if not isinstance(v, dict):
            continue
        host = v.get("vhost") or v.get("host") or v.get("name") or ""
        _emit(
            out,
            vulnerability="hidden_vhost_misconfiguration",
            type_="vhost",
            description=f"Virtual host {host} reachable on a root IP but not exposed via DNS.",
            endpoint=str(v.get("ip") or host or target),
            severity=_severity(v.get("severity"), "low"),
            source=SRC_RECON,
        )
    return out


# ---------------------------------------------------------------------------
# Binary / APK analysis
# ---------------------------------------------------------------------------
def _binary_finding_rows(results: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Binary results vary (ELF/PE static, APK deep, dynamic). Collect
    vulnerability-like rows from every location the engine is known to write."""
    rows: List[Dict[str, Any]] = []
    static = results.get("static_analysis") if isinstance(results.get("static_analysis"), dict) else {}
    for key in ("vulnerabilities", "findings", "security_findings"):
        for container in (results, static):
            v = container.get(key)
            if isinstance(v, list):
                rows.extend(x for x in v if isinstance(x, dict))
    return rows


def normalize_binary_findings(
    results: Dict[str, Any], analysis_id: Optional[str] = None
) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    results = results or {}
    pkg = str(results.get("package_name") or results.get("file_name") or results.get("name") or "binary")
    for f in _binary_finding_rows(results):
        vuln = f.get("vulnerability") or f.get("type") or f.get("title") or f.get("name") or "binary_finding"
        # Endpoint for a binary is not a URL; use a stable artifact locator so
        # same-binary findings share a node and chain_planner groups them.
        loc = f.get("location") or f.get("address") or f.get("function") or ""
        _emit(
            out,
            vulnerability=str(vuln),
            type_=str(f.get("type") or vuln),
            description=str(f.get("description") or f.get("detail") or ""),
            endpoint=f"binary://{pkg}" + (f"#{loc}" if loc else ""),
            severity=_severity(f.get("severity"), "medium"),
            source=SRC_BINARY,
            confidence=_confidence(f),
            source_ref={"analysis_id": analysis_id} if analysis_id else None,
        )
    return out


# ---------------------------------------------------------------------------
# Code audit
# ---------------------------------------------------------------------------
def normalize_code_audit_findings(
    results: Dict[str, Any], audit_id: Optional[str] = None
) -> List[Dict[str, Any]]:
    """Code-audit findings are honesty/quality signals (mock verdicts,
    orphaned code, external-LLM usage, leaked keys). They are context in an
    engagement, not web vulnerabilities; the ``code_audit`` tag keeps them
    distinct so they don't masquerade as exploitable nodes. Only findings the
    engine already triaged as worth showing (not 'suppressed') are emitted."""
    out: List[Dict[str, Any]] = []
    results = results or {}
    for f in results.get("findings") or []:
        if not isinstance(f, dict):
            continue
        if str(f.get("confidence_tier") or "").lower() == "suppressed":
            continue
        file_ = str(f.get("file") or "")
        line = f.get("line")
        _emit(
            out,
            vulnerability=str(f.get("rule_id") or f.get("category") or "code_audit_finding"),
            type_=str(f.get("category") or "code_audit"),
            description=str(f.get("description") or ""),
            endpoint=f"file://{file_}" + (f":{line}" if line else ""),
            severity=_severity(f.get("severity"), "low"),
            source=SRC_CODE_AUDIT,
            confidence=_confidence(f),
            source_ref={"audit_id": audit_id, "file": file_, "line": line} if audit_id else None,
        )
    return out
