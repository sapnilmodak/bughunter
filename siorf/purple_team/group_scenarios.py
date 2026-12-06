"""Turn a synced ATT&CK group into a runnable purple-team scenario.

Reads the group catalog written by siorf.threat_intel.group_sync and emits a
scenario in the exact shape siorf.purple_team.templates uses, so it can be
persisted via PurpleTeamService.create_custom_scenario and executed phase by
phase through the same authorized_targets + scope gates as any other scenario.

Phases are ordered by ATT&CK kill-chain tactic. A technique whose execution_kind
has an automated executor runs via POST .../phases/{id}/execute; the rest stay
operator-driven ("manual"). No technique, name or ID is invented here - every
value traces back to the official feed through the group catalog.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Dict, List, Optional

from siorf.threat_intel.group_sync import DEFAULT_CACHE_PATH
from siorf.purple_team.shellcode_link import annotate_phase

# ATT&CK tactic shortname -> (tactic ID, kill-chain order). Used only to order
# and label phases; the IDs are the real enterprise tactic IDs.
_TACTIC: Dict[str, tuple] = {
    "reconnaissance": ("TA0043", 0),
    "resource-development": ("TA0042", 1),
    "initial-access": ("TA0001", 2),
    "execution": ("TA0002", 3),
    "persistence": ("TA0003", 4),
    "privilege-escalation": ("TA0004", 5),
    "defense-evasion": ("TA0005", 6),
    "credential-access": ("TA0006", 7),
    "discovery": ("TA0007", 8),
    "lateral-movement": ("TA0008", 9),
    "collection": ("TA0009", 10),
    "command-and-control": ("TA0011", 11),
    "exfiltration": ("TA0010", 12),
    "impact": ("TA0040", 13),
}

# ATT&CK tactic shortname -> the blue-team telemetry/signal an analyst should
# expect to see when this phase fires. This is a documented judgment layer (the
# same kind of heuristic the codebase already applies in attack_sync's
# TACTIC_STRIDE_MAP), not a claim pulled from the feed - current ATT&CK STIX no
# longer carries per-technique detection text inline.
_TACTIC_TELEMETRY: Dict[str, str] = {
    "reconnaissance": "Perimeter/WAF and external scan logs; unusual probing from new sources",
    "resource-development": "Threat-intel on newly registered infra, certs and accounts (mostly off-target)",
    "initial-access": "Edge/auth and application access logs; anomalous first-contact events",
    "execution": "Process creation, script-engine and interpreter telemetry (EDR)",
    "persistence": "New credentials, scheduled tasks, services, device/registration changes",
    "privilege-escalation": "Token/role changes, privileged-group membership, trust modifications",
    "defense-evasion": "Log clearing, disabled tooling, anomalous masquerading (watch for gaps)",
    "credential-access": "Authentication/identity provider logs, credential-store access, token issuance",
    "discovery": "Account/host/service enumeration queries; directory and cloud-metadata reads",
    "lateral-movement": "Remote-service auth without interactive logon, token reuse across services",
    "collection": "Bulk reads of mail, files or portals; staging in unusual locations",
    "command-and-control": "Outbound HTTPS/DNS beaconing; proxy/firewall egress logs",
    "exfiltration": "Large or unusual outbound transfers; egress to new destinations",
    "impact": "Service disruption, mass changes, encryption/destruction indicators",
}

# execution_kind -> the analysis profile the phase recommends, matching the
# vocabulary used by the hand-written templates in templates.py.
_PROFILE = {
    "recon": "recon",
    "exposed_service": "deep",
    "initial_access": "deep",
    "exploit_poc": "exploitability",
    "binary_exploit_dev": "exploitability",
    "manual": "manual",
}


class GroupScenarioError(Exception):
    """Raised when a requested group is absent from the synced catalog."""


def _cache_path(catalog_path: Optional[str]) -> Path:
    return Path(catalog_path or os.getenv("SIORF_MITRE_GROUPS_CACHE_PATH", DEFAULT_CACHE_PATH))


def load_group_catalog(catalog_path: Optional[str] = None) -> List[Dict[str, Any]]:
    """Return the synced group list, or [] if nothing has been synced yet."""
    path = _cache_path(catalog_path)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    groups = data.get("groups")
    return groups if isinstance(groups, list) else []


def list_groups(catalog_path: Optional[str] = None) -> List[Dict[str, Any]]:
    """Lightweight summaries for a picker UI (no per-technique detail)."""
    return [
        {
            "group_id": g["group_id"],
            "name": g["name"],
            "aliases": g.get("aliases", []),
            "technique_count": g.get("technique_count", 0),
            "auto_executable": g.get("auto_executable", 0),
            "manual_only": g.get("manual_only", 0),
            "tactics_covered": g.get("tactics_covered", []),
            "software_count": len(g.get("software", [])),
        }
        for g in load_group_catalog(catalog_path)
    ]


def _find_group(group_id: str, catalog_path: Optional[str]) -> Dict[str, Any]:
    gid = (group_id or "").strip().upper()
    for g in load_group_catalog(catalog_path):
        if (g.get("group_id") or "").upper() == gid:
            return g
    raise GroupScenarioError(
        f"{group_id} is not in the synced ATT&CK group catalog "
        "(run siorf.threat_intel.group_sync first, or check the G-ID)"
    )


def _tactic_sort_key(tactics: List[str]) -> int:
    orders = [_TACTIC[t][1] for t in tactics if t in _TACTIC]
    return min(orders) if orders else len(_TACTIC)


def _primary_tactic_id(tactics: List[str]) -> Optional[str]:
    ranked = sorted((t for t in tactics if t in _TACTIC), key=lambda t: _TACTIC[t][1])
    return _TACTIC[ranked[0]][0] if ranked else None


def _expected_detection(tactics: List[str]) -> List[str]:
    """Expected blue-team signal(s) for a phase, ordered by kill-chain tactic."""
    ranked = sorted((t for t in tactics if t in _TACTIC_TELEMETRY), key=lambda t: _TACTIC.get(t, ("", 99))[1])
    out: List[str] = []
    for t in ranked:
        sig = _TACTIC_TELEMETRY[t]
        if sig not in out:
            out.append(sig)
    return out


def build_group_scenario(group_id: str, catalog_path: Optional[str] = None) -> Dict[str, Any]:
    """Build a scenario dict (name/description/phases) for one ATT&CK group.

    Phases are deduplicated by technique_id and ordered by kill-chain tactic.
    Shape matches siorf.purple_team.templates so PurpleTeamService can persist
    it directly.
    """
    group = _find_group(group_id, catalog_path)
    gid = group["group_id"]
    gname = group["name"]

    seen: set = set()
    ordered = sorted(
        group.get("techniques", []),
        key=lambda t: (_tactic_sort_key(t.get("tactics", [])), t["technique_id"]),
    )

    phases: List[Dict[str, Any]] = []
    for idx, tech in enumerate(ordered, start=1):
        tid = tech["technique_id"]
        if tid in seen:
            continue
        seen.add(tid)
        kind = tech.get("execution_kind", "manual")
        tactics = tech.get("tactics", [])
        phase = {
            "phase_id": f"{gid.lower()}-{idx:02d}-{tid.lower().replace('.', '-')}",
            "title": f"{tid} {tech['name']}",
            "mitre_tactic_id": _primary_tactic_id(tactics),
            "mitre_technique_id": tid,
            "recommended_analysis_profile": _PROFILE.get(kind, "manual"),
            "description": f"Emulate {tech['name']} ({tid}) as documented for {gname} ({gid}).",
            "execution_kind": kind,
            # Purple-team enrichment: what the blue team should see, and the
            # documented mitigations to validate against.
            "expected_detection": _expected_detection(tactics),
            "detection_strategies": tech.get("detection_strategies", []),
            "mitigations": tech.get("mitigations", []),
        }
        # Tag binary-exploit/shellcode phases with their capability + requirements.
        phases.append(annotate_phase(phase))

    auto = sum(1 for p in phases if p["execution_kind"] != "manual")
    alias_str = f" (aka {', '.join(group.get('aliases', [])[:3])})" if group.get("aliases") else ""
    return {
        "name": f"{gname} ({gid}) emulation",
        "description": (
            f"Adversary emulation for {gname}{alias_str}, generated from the official "
            f"MITRE ATT&CK group profile: {len(phases)} techniques, {auto} auto-executable, "
            f"{len(phases) - auto} operator-driven. Every target-touching phase is gated by "
            "the authorized-targets allow-list and scope engine."
        ),
        "phases": phases,
        "tooling": group.get("software", []),
        "source": {"group_id": gid, "generated_from": "mitre-attack-group-profile"},
    }


def group_coverage(group_id: str, catalog_path: Optional[str] = None) -> Dict[str, Any]:
    """Pre-exercise coverage summary for one group: how much of its documented
    tradecraft this platform can auto-emulate vs. operator-driven, broken down
    by kill-chain tactic, plus how many techniques have documented mitigations
    to validate against. Read-only; no run is started."""
    group = _find_group(group_id, catalog_path)
    techs = group.get("techniques", [])
    seen: set = set()
    unique: List[Dict[str, Any]] = []
    for t in techs:
        if t["technique_id"] not in seen:
            seen.add(t["technique_id"])
            unique.append(t)

    by_tactic: Dict[str, Dict[str, int]] = {}
    for t in unique:
        auto = t.get("execution_kind", "manual") != "manual"
        for shortname in t.get("tactics", []) or ["(untagged)"]:
            bucket = by_tactic.setdefault(shortname, {"total": 0, "auto": 0, "manual": 0})
            bucket["total"] += 1
            bucket["auto" if auto else "manual"] += 1

    auto_total = sum(1 for t in unique if t.get("execution_kind", "manual") != "manual")
    with_mit = sum(1 for t in unique if t.get("mitigations"))
    with_det = sum(1 for t in unique if t.get("detection_strategies"))
    tactic_order = sorted(
        by_tactic.items(), key=lambda kv: _TACTIC.get(kv[0], ("", 99))[1]
    )
    return {
        "group_id": group["group_id"],
        "name": group["name"],
        "technique_count": len(unique),
        "auto_executable": auto_total,
        "manual_only": len(unique) - auto_total,
        "techniques_with_mitigations": with_mit,
        "techniques_with_detection": with_det,
        "software_count": len(group.get("software", [])),
        "software": group.get("software", []),
        "by_tactic": [
            {"tactic": name, "tactic_id": _TACTIC.get(name, (None,))[0], **counts}
            for name, counts in tactic_order
        ],
    }
