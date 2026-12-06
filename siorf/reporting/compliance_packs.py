"""
Compliance report packs — OWASP ASVS, PCI DSS, and SOC 2 control templates
with helpers that map SIORF findings (severity + category) into control
language suitable for evidence packs and report templates.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Union

from pydantic import BaseModel, ConfigDict, Field

MAX_MAP_FINDINGS = 1000


class ComplianceFinding(BaseModel):
    """A finding as accepted from API callers. Extra keys are kept for annotate mode."""

    model_config = ConfigDict(extra="allow")

    id: Optional[Union[str, int]] = None
    rule_id: Optional[Union[str, int]] = None
    category: Optional[str] = Field(None, max_length=200)
    severity: Optional[str] = Field(None, max_length=32)
    title: Optional[str] = Field(None, max_length=2000)
    description: Optional[str] = Field(None, max_length=20000)
    # Scanners store evidence either as text or as an object.
    evidence: Optional[Union[str, Dict[str, Any], List[Any]]] = None


class ComplianceMapRequest(BaseModel):
    findings: Optional[List[ComplianceFinding]] = Field(None, max_length=MAX_MAP_FINDINGS)
    finding: Optional[ComplianceFinding] = None
    pack_ids: Optional[List[str]] = Field(None, max_length=10)
    mode: Optional[str] = Field(None, max_length=16)


# ---------------------------------------------------------------------------
# Pack definitions
# ---------------------------------------------------------------------------

_OWASP_ASVS: Dict[str, Any] = {
    "id": "owasp-asvs",
    "name": "OWASP Application Security Verification Standard",
    "version": "4.0",
    "description": "Mapped ASVS controls for injection, authn, crypto, and data protection findings.",
    "controls": [
        {
            "id": "V5.2.1",
            "title": "Input validation",
            "language": "Verify that all untrusted input is validated with a positive allow-list.",
            "categories": ["sql_injection", "xss", "command_injection", "code_injection", "path_traversal", "ssrf", "injection", "sast"],
            "min_severity": "low",
        },
        {
            "id": "V5.3.4",
            "title": "Output encoding",
            "language": "Verify that output encoding is context-aware for XSS sinks.",
            "categories": ["xss", "cross_site_scripting"],
            "min_severity": "low",
        },
        {
            "id": "V2.1.1",
            "title": "Password security",
            "language": "Verify passwords meet length and complexity requirements and are not hardcoded.",
            "categories": ["hardcoded_secret", "weak_crypto", "authentication", "secret"],
            "min_severity": "medium",
        },
        {
            "id": "V6.2.1",
            "title": "Cryptographic algorithms",
            "language": "Verify only approved cryptographic algorithms and key lengths are used.",
            "categories": ["weak_crypto", "insecure_deserialization", "crypto"],
            "min_severity": "medium",
        },
        {
            "id": "V12.1.1",
            "title": "File upload",
            "language": "Verify uploaded files are validated and stored outside the web root where feasible.",
            "categories": ["path_traversal", "unrestricted_upload", "file_upload"],
            "min_severity": "medium",
        },
        {
            "id": "V1.4.1",
            "title": "Access control architecture",
            "language": "Verify trusted enforcement points mediate access to sensitive functions and data.",
            "categories": ["broken_access_control", "idor", "authorization", "privilege_escalation"],
            "min_severity": "medium",
        },
    ],
}

_PCI_DSS: Dict[str, Any] = {
    "id": "pci-dss",
    "name": "PCI DSS",
    "version": "4.0",
    "description": "Payment Card Industry Data Security Standard control mappings for SIORF findings.",
    "controls": [
        {
            "id": "6.2.4",
            "title": "Secure software development",
            "language": "Engineering processes prevent or detect common coding vulnerabilities (injection, XSS, insecure design).",
            "categories": ["sql_injection", "xss", "command_injection", "code_injection", "sast", "injection"],
            "min_severity": "low",
        },
        {
            "id": "6.3.1",
            "title": "Security vulnerabilities identified and managed",
            "language": "Vulnerabilities are identified, ranked by risk, and managed to resolution.",
            "categories": ["*"],
            "min_severity": "medium",
        },
        {
            "id": "6.5.1",
            "title": "Injection flaws",
            "language": "Protect against injection flaws including SQL, OS command, and LDAP injection.",
            "categories": ["sql_injection", "command_injection", "code_injection", "ldap_injection", "injection"],
            "min_severity": "low",
        },
        {
            "id": "8.3.1",
            "title": "Strong authentication",
            "language": "Strong authentication factors and credential handling for access to system components.",
            "categories": ["authentication", "hardcoded_secret", "weak_crypto", "secret"],
            "min_severity": "medium",
        },
        {
            "id": "4.2.1",
            "title": "Strong cryptography during transmission",
            "language": "Strong cryptography and security protocols protect PAN during transmission over open networks.",
            "categories": ["weak_crypto", "crypto", "tls", "transport"],
            "min_severity": "medium",
        },
    ],
}

_SOC2: Dict[str, Any] = {
    "id": "soc2",
    "name": "SOC 2 Trust Services Criteria",
    "version": "2017",
    "description": "SOC 2 (Security / Availability / Confidentiality) control language mapped from findings.",
    "controls": [
        {
            "id": "CC6.1",
            "title": "Logical access security",
            "language": "The entity implements logical access security software, infrastructure, and architectures over protected information assets.",
            "categories": ["broken_access_control", "idor", "authorization", "authentication", "privilege_escalation"],
            "min_severity": "medium",
        },
        {
            "id": "CC6.6",
            "title": "Threats from external parties",
            "language": "The entity implements controls to protect against threats from sources outside its system boundaries.",
            "categories": ["ssrf", "command_injection", "code_injection", "rce", "injection"],
            "min_severity": "medium",
        },
        {
            "id": "CC7.1",
            "title": "Detection of security events",
            "language": "To meet its objectives, the entity uses detection and monitoring procedures to identify changes and anomalies.",
            "categories": ["*"],
            "min_severity": "high",
        },
        {
            "id": "CC8.1",
            "title": "Change management",
            "language": "The entity authorizes, designs, develops, configures, documents, tests, approves, and implements changes.",
            "categories": ["sast", "insecure_deserialization", "weak_crypto", "hardcoded_secret"],
            "min_severity": "low",
        },
        {
            "id": "C1.2",
            "title": "Confidential information disposal / protection",
            "language": "Confidential information is protected during retention and disposal; secrets must not be hardcoded.",
            "categories": ["hardcoded_secret", "secret", "information_disclosure", "sensitive_data"],
            "min_severity": "medium",
        },
    ],
}

_PACKS: Dict[str, Dict[str, Any]] = {
    _OWASP_ASVS["id"]: _OWASP_ASVS,
    _PCI_DSS["id"]: _PCI_DSS,
    _SOC2["id"]: _SOC2,
}

_SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def list_compliance_packs() -> List[Dict[str, Any]]:
    """Return lightweight pack summaries suitable for API / template lists."""
    packs = []
    for pack in _PACKS.values():
        packs.append({
            "id": pack["id"],
            "name": pack["name"],
            "version": pack["version"],
            "description": pack["description"],
            "control_count": len(pack.get("controls") or []),
            "controls": [
                {"id": c["id"], "title": c["title"], "language": c["language"]}
                for c in pack.get("controls") or []
            ],
        })
    return packs


def get_compliance_pack(pack_id: str) -> Optional[Dict[str, Any]]:
    """Return a single pack by id, or None."""
    return _PACKS.get((pack_id or "").lower().strip())


def _normalize_category(value: Any) -> str:
    return str(value or "").strip().lower().replace("-", "_").replace(" ", "_")


def _severity_meets(finding_sev: str, min_sev: str) -> bool:
    return _SEVERITY_RANK.get(finding_sev.lower(), 0) >= _SEVERITY_RANK.get(min_sev.lower(), 0)


def map_finding_to_controls(
    finding: Dict[str, Any],
    pack_ids: Optional[List[str]] = None,
) -> List[Dict[str, Any]]:
    """
    Map a SIORF finding dict to matching compliance controls.

    Matching uses ``category`` (and optionally ``evidence.category`` /
    title keywords) plus a minimum severity gate per control.
    """
    evidence = finding.get("evidence")
    category = _normalize_category(
        finding.get("category")
        or (evidence.get("category") if isinstance(evidence, dict) else None)
        or ""
    )
    severity = str(finding.get("severity") or "info").lower()
    title = str(finding.get("title") or finding.get("description") or "").lower()

    selected = pack_ids or list(_PACKS.keys())
    matches: List[Dict[str, Any]] = []

    for pid in selected:
        pack = _PACKS.get(pid.lower().strip() if isinstance(pid, str) else "")
        if not pack:
            # Allow friendly names
            for candidate in _PACKS.values():
                if candidate["name"].lower() == str(pid).lower() or candidate["id"] in str(pid).lower():
                    pack = candidate
                    break
        if not pack:
            continue

        for control in pack.get("controls") or []:
            cats = [_normalize_category(c) for c in (control.get("categories") or [])]
            if not _severity_meets(severity, str(control.get("min_severity") or "info")):
                continue
            wildcard = "*" in cats
            cat_hit = category in cats if category else False
            # Soft keyword fallback when category is generic (e.g. "SAST")
            keyword_hit = any(
                kw.replace("_", " ") in title
                for kw in cats
                if kw != "*" and len(kw) > 3
            )
            if wildcard or cat_hit or keyword_hit:
                matches.append({
                    "pack_id": pack["id"],
                    "pack_name": pack["name"],
                    "control_id": control["id"],
                    "control_title": control["title"],
                    "control_language": control["language"],
                    "finding_severity": severity,
                    "finding_category": category or None,
                    "match_reason": (
                        "wildcard_severity" if wildcard and not cat_hit
                        else "category" if cat_hit
                        else "keyword"
                    ),
                })

    return matches


def map_findings_to_controls(
    findings: List[Dict[str, Any]],
    pack_ids: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Batch-map findings; returns per-finding mappings plus control rollup."""
    per_finding = []
    rollup: Dict[str, int] = {}
    for f in findings:
        if not isinstance(f, dict):
            continue
        mapped = map_finding_to_controls(f, pack_ids=pack_ids)
        per_finding.append({
            "finding_id": f.get("id") or f.get("rule_id"),
            "title": f.get("title") or f.get("description"),
            "controls": mapped,
        })
        for m in mapped:
            key = f"{m['pack_id']}:{m['control_id']}"
            rollup[key] = rollup.get(key, 0) + 1

    return {
        "findings_mapped": per_finding,
        "control_hit_counts": rollup,
        "packs": list_compliance_packs() if not pack_ids else [
            p for p in list_compliance_packs() if p["id"] in {x.lower() for x in pack_ids}
        ],
    }


def annotate_findings(
    findings: List[Dict[str, Any]],
    pack_ids: Optional[List[str]] = None,
) -> List[Dict[str, Any]]:
    """Attach compliance control mappings to each finding (non-destructive copy)."""
    annotated: List[Dict[str, Any]] = []
    for finding in findings or []:
        if not isinstance(finding, dict):
            continue
        row = dict(finding)
        mapped = map_finding_to_controls(row, pack_ids=pack_ids)
        row["compliance_mappings"] = mapped
        row["compliance_controls"] = mapped
        annotated.append(row)
    return annotated
