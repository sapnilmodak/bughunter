"""
Built-in scenario templates (immutable definitions).

Each scenario is an ordered list of phases with MITRE tactic/technique references
for reporting and purple-team alignment. SIORF links artifacts per phase via
binary analysis IDs, and phases with an execution_kind other than "manual" can
be run automatically via POST .../phases/{phase_id}/execute, which dispatches
to an existing safety-gated engine (see siorf/purple_team/phase_executors.py) —
authorized_targets + scope engine gates apply exactly as they do for
siorf/exploitation/poc_runner.py. Phases without an automated executor
(execution_kind="manual") remain operator-driven via PATCH .../phases/{phase_id}.
"""

from __future__ import annotations

from copy import deepcopy
from typing import Any, Dict, List, Optional

from siorf.purple_team.scenarios import get_library_scenario, list_library_scenarios


def _phase(
    phase_id: str,
    title: str,
    tactic_id: str,
    technique_id: Optional[str],
    profile: str,
    description: str,
    execution_kind: str = "manual",
) -> Dict[str, Any]:
    return {
        "phase_id": phase_id,
        "title": title,
        "mitre_tactic_id": tactic_id,
        "mitre_technique_id": technique_id,
        "recommended_analysis_profile": profile,
        "description": description,
        "execution_kind": execution_kind,
    }


_BUILTIN: Dict[str, Dict[str, Any]] = {
    "builtin-enterprise-impact-chain": {
        "scenario_id": "builtin-enterprise-impact-chain",
        "name": "Enterprise impact chain (ransomware-style)",
        "description": (
            "Phased exercise aligned to common enterprise ransomware operations: "
            "delivery, execution, persistence, privilege, lateral spread, impact. "
            "Attach binary analysis per phase to correlate artifacts."
        ),
        "phases": [
            _phase(
                "p1-delivery",
                "Initial access & payload delivery",
                "TA0001",
                "T1566",
                "malware",
                "Phishing or malicious document leading to first-stage payload.",
                execution_kind="exposed_service",
            ),
            _phase(
                "p2-execution",
                "Execution",
                "TA0002",
                "T1204",
                "deep",
                "User execution or scripting engine runs the loader or implant.",
            ),
            _phase(
                "p3-persistence",
                "Persistence",
                "TA0003",
                "T1547",
                "malware",
                "Boot, logon, or service persistence mechanisms.",
            ),
            _phase(
                "p4-privilege",
                "Privilege escalation",
                "TA0004",
                "T1068",
                "exploitability",
                "Local privilege escalation binaries or exploits.",
                execution_kind="exploit_poc",
            ),
            _phase(
                "p5-lateral",
                "Lateral movement",
                "TA0008",
                "T1021",
                "deep",
                "Remote services, credentials, or admin tooling abuse.",
            ),
            _phase(
                "p6-impact",
                "Impact (encryption / destruction)",
                "TA0040",
                "T1486",
                "malware",
                "Encryption, wipers, or destructive payloads.",
            ),
        ],
    },
    "builtin-apt-style-campaign": {
        "scenario_id": "builtin-apt-style-campaign",
        "name": "APT-style targeted campaign",
        "description": (
            "Long-running intrusion pattern: reconnaissance, initial foothold, "
            "command and control, collection, and exfiltration preparation."
        ),
        "phases": [
            _phase(
                "a1-recon",
                "Reconnaissance",
                "TA0043",
                "T1595",
                "quick",
                "External discovery against the organization.",
                execution_kind="recon",
            ),
            _phase(
                "a2-access",
                "Initial access",
                "TA0001",
                "T1190",
                "exploitability",
                "Exploit-facing services or edge systems.",
                execution_kind="exploit_poc",
            ),
            _phase(
                "a3-c2",
                "Command and control",
                "TA0011",
                "T1071",
                "deep",
                "Beaconing, DNS/HTTPS C2, or cloud-backed channels.",
            ),
            _phase(
                "a4-collection",
                "Collection",
                "TA0009",
                "T1005",
                "malware",
                "Data staging from endpoints or servers.",
            ),
            _phase(
                "a5-exfil-prep",
                "Exfiltration preparation",
                "TA0010",
                "T1048",
                "deep",
                "Compress, encrypt, or chunk data prior to exfiltration.",
            ),
        ],
    },
    "builtin-supply-chain-software": {
        "scenario_id": "builtin-supply-chain-software",
        "name": "Supply chain / trusted software abuse",
        "description": (
            "Compromise or abuse of build pipelines, updates, or signed artifacts."
        ),
        "phases": [
            _phase(
                "s1-build",
                "Build / CI tampering",
                "TA0001",
                "T1195",
                "firmware",
                "Pipeline secrets, dependency confusion, or malicious build steps.",
            ),
            _phase(
                "s2-signing",
                "Code signing & distribution",
                "TA0001",
                "T1195",
                "deep",
                "Signed but malicious or subverted update packages.",
            ),
            _phase(
                "s3-deploy",
                "Deployment to targets",
                "TA0008",
                "T1210",
                "malware",
                "Wide rollout via trusted update or package managers.",
            ),
        ],
    },
}


def list_builtin_scenarios() -> List[Dict[str, Any]]:
    """Return copies of built-in templates plus JSON scenario library entries."""
    items = [deepcopy(_BUILTIN[k]) for k in sorted(_BUILTIN.keys())]
    seen = {s["scenario_id"] for s in items}
    for lib in list_library_scenarios():
        sid = lib.get("scenario_id")
        if not sid or sid in seen:
            continue
        seen.add(sid)
        items.append(lib)
    return items


def get_builtin_scenario(scenario_id: str) -> Optional[Dict[str, Any]]:
    """Return a deep copy of a built-in or library scenario, or None."""
    found = _BUILTIN.get(scenario_id)
    if found:
        return deepcopy(found)
    return get_library_scenario(scenario_id)
