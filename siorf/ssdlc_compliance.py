"""Indicative mapping of SSDLC controls to secure-development frameworks.

This is a *coverage view*, not a certification: a requirement is reported
"satisfied" only when every SSDLC control mapped to it has passed, "partial" when
some have, and "gap" when none have. Auditors still judge the evidence itself.

Each requirement lists the ``(phase_id, control_id)`` pairs from
``ssdlc_service.PHASES`` that provide its evidence. Pure functions, no I/O.
"""
from __future__ import annotations

from typing import Any, Dict, List, Tuple

Control = Tuple[str, str]

FRAMEWORKS: Dict[str, Dict[str, Any]] = {
    "nist_ssdf": {
        "name": "NIST SSDF (SP 800-218 v1.1)",
        "requirements": [
            ("PO.1", "Define security requirements for software development", [("requirements", "security_requirements"), ("requirements", "data_classification")]),
            ("PO.2", "Implement roles, responsibilities and authorization", [("requirements", "written_authorization")]),
            ("PO.4", "Define and use criteria for software security checks", [("release", "remediation_gate")]),
            ("PS.2", "Provide a mechanism for verifying software release integrity", [("release", "signed_artifact")]),
            ("PS.3", "Archive and protect each release (incl. SBOM)", [("build", "sca_sbom"), ("release", "release_approval")]),
            ("PW.1", "Design software to meet security requirements and mitigate risks", [("design", "threat_model"), ("design", "trust_boundaries")]),
            ("PW.2", "Review the software design to verify compliance", [("design", "risk_register")]),
            ("PW.4", "Reuse existing, well-secured software", [("build", "sca_sbom")]),
            ("PW.7", "Review and/or analyze human-readable code", [("build", "sast"), ("build", "secrets")]),
            ("PW.8", "Test executable code to identify vulnerabilities", [("verify", "authenticated_testing"), ("verify", "api_authorization")]),
            ("PW.9", "Configure software to have secure settings by default", [("build", "iac_container")]),
            ("RV.1", "Identify and confirm vulnerabilities on an ongoing basis", [("operate", "monitoring"), ("operate", "retest_plan")]),
            ("RV.2", "Assess, prioritize and remediate vulnerabilities", [("release", "remediation_gate")]),
        ],
    },
    "owasp_samm": {
        "name": "OWASP SAMM v2",
        "requirements": [
            ("Design: Security Requirements", "Specify and verify security requirements", [("requirements", "security_requirements"), ("requirements", "data_classification")]),
            ("Design: Threat Assessment", "Identify and assess threats to the application", [("design", "threat_model"), ("design", "risk_register")]),
            ("Design: Security Architecture", "Define trust boundaries and secure design principles", [("design", "trust_boundaries")]),
            ("Implementation: Secure Build", "Build process, dependency and supply-chain controls", [("build", "sca_sbom"), ("build", "iac_container")]),
            ("Implementation: Secure Deployment", "Signed, approved, verifiable releases", [("release", "signed_artifact"), ("release", "release_approval")]),
            ("Implementation: Defect Management", "Track and remediate security defects", [("release", "remediation_gate")]),
            ("Verification: Requirements-driven Testing", "Test against the security requirements", [("verify", "api_authorization"), ("verify", "evidence")]),
            ("Verification: Security Testing", "Automated and authenticated security testing", [("build", "sast"), ("build", "secrets"), ("verify", "authenticated_testing")]),
            ("Operations: Incident Management", "Detect, respond to and learn from incidents", [("operate", "incident_readiness"), ("operate", "monitoring")]),
        ],
    },
    "iso_27001": {
        "name": "ISO/IEC 27001:2022 Annex A (secure development)",
        "requirements": [
            ("A.8.25", "Secure development life cycle", [("requirements", "security_requirements"), ("release", "release_approval")]),
            ("A.8.26", "Application security requirements", [("requirements", "security_requirements"), ("requirements", "data_classification")]),
            ("A.8.27", "Secure system architecture and engineering principles", [("design", "threat_model"), ("design", "trust_boundaries")]),
            ("A.8.28", "Secure coding", [("build", "sast"), ("build", "secrets")]),
            ("A.8.29", "Security testing in development and acceptance", [("verify", "authenticated_testing"), ("verify", "api_authorization")]),
            ("A.8.8", "Management of technical vulnerabilities", [("build", "sca_sbom"), ("release", "remediation_gate")]),
            ("A.8.32", "Change management", [("release", "release_approval"), ("release", "signed_artifact")]),
            ("A.5.24", "Information security incident management planning", [("operate", "incident_readiness")]),
        ],
    },
    "soc2": {
        "name": "SOC 2 Trust Services Criteria (Common Criteria)",
        "requirements": [
            ("CC3.2", "Identifies and assesses risks", [("design", "risk_register"), ("design", "threat_model")]),
            ("CC7.1", "Detects and monitors vulnerabilities and configuration changes", [("build", "sca_sbom"), ("build", "iac_container"), ("operate", "monitoring")]),
            ("CC7.4", "Responds to identified security incidents", [("operate", "incident_readiness")]),
            ("CC8.1", "Authorizes, tests and approves changes", [("verify", "evidence"), ("release", "release_approval"), ("release", "signed_artifact")]),
        ],
    },
    "owasp_llm": {
        "name": "OWASP Top 10 for LLM Applications",
        "requirements": [
            ("LLM01", "Prompt injection", [("ai_ml", "ai_security_tests")]),
            ("LLM03", "Supply chain (models, datasets, dependencies)", [("ai_ml", "framework_inventory"), ("ai_ml", "model_integrity")]),
            ("LLM04", "Data and model poisoning", [("ai_ml", "model_integrity")]),
            ("LLM06", "Excessive agency (tools and permissions)", [("ai_ml", "ai_security_tests")]),
        ],
    },
    "nist_ai_rmf": {
        "name": "NIST AI RMF 1.0",
        "requirements": [
            ("MAP", "Context, intended use and risks are identified", [("ai_ml", "framework_inventory")]),
            ("MEASURE", "Risks are analyzed, assessed and tracked", [("ai_ml", "ai_security_tests"), ("ai_ml", "model_integrity")]),
            ("MANAGE", "Risks are prioritized and responded to", [("release", "remediation_gate"), ("operate", "monitoring")]),
        ],
    },
}


def _status(passed: int, total: int) -> str:
    if total and passed == total:
        return "satisfied"
    return "partial" if passed else "gap"


def evaluate(phases: List[Dict[str, Any]], derived_passed: set[Control] | None = None) -> Dict[str, Any]:
    """Score every framework against the workspace's current control states.

    ``derived_passed`` lets the caller mark controls that are derived at gate time
    (``release:remediation_gate``, ``release:release_approval``) as passed, since
    their stored status is not updated by evidence.
    """
    state: Dict[Control, str] = {}
    for phase in phases:
        for control in phase.get("controls", []):
            state[(phase["id"], control["id"])] = control.get("status", "missing")
    for key in derived_passed or ():
        state[key] = "passed"

    frameworks: List[Dict[str, Any]] = []
    for fid, framework in FRAMEWORKS.items():
        rows = []
        for ref, title, controls in framework["requirements"]:
            passed = [c for c in controls if state.get(c) == "passed"]
            rows.append({
                "ref": ref,
                "title": title,
                "status": _status(len(passed), len(controls)),
                "controls": [f"{p}:{c}" for p, c in controls],
                "missing_controls": [f"{p}:{c}" for p, c in controls if state.get((p, c)) != "passed"],
            })
        satisfied = sum(r["status"] == "satisfied" for r in rows)
        partial = sum(r["status"] == "partial" for r in rows)
        frameworks.append({
            "id": fid,
            "name": framework["name"],
            "total": len(rows),
            "satisfied": satisfied,
            "partial": partial,
            "gap": len(rows) - satisfied - partial,
            "coverage_percent": round(satisfied * 100 / len(rows)) if rows else 0,
            "requirements": rows,
        })
    return {
        "disclaimer": "Indicative control-to-framework mapping for evidence coverage. It is not a certification or audit opinion.",
        "frameworks": frameworks,
    }


def all_controls_known(valid: Dict[str, set]) -> List[str]:
    """Return mapped controls that do not exist in the SSDLC catalog (used by tests)."""
    unknown = []
    for framework in FRAMEWORKS.values():
        for ref, _title, controls in framework["requirements"]:
            for phase, control in controls:
                if control not in valid.get(phase, ()):
                    unknown.append(f"{ref}:{phase}:{control}")
    return unknown
