"""Business-impact framing and ATT&CK Navigator export for a threat actor.

Both read the synced group catalog (siorf.threat_intel.group_sync). The
business-impact mapping is a documented heuristic: it buckets the actor's real
ATT&CK techniques into business-risk categories and says which techniques drove
each bucket - it never invents a technique or a dollar figure. The Navigator
layer is the standard ATT&CK Navigator v4 JSON that red/purple teams import.
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional

from collections import Counter

from siorf.purple_team.group_scenarios import _find_group, load_group_catalog

# Business-risk category -> (label, trigger tactics, trigger technique bases, why).
# Presence is driven by the actor's real techniques; this layer only groups them.
_IMPACT_CATEGORIES = [
    {
        "key": "availability_destruction",
        "label": "Operational disruption / destructive impact",
        "tactics": {"impact"},
        "techniques": {"T1486", "T1485", "T1490", "T1489", "T1491", "T1561", "T1499", "T1529", "T1565"},
        "why": "Ransomware, data destruction or service outages that stop the business.",
        "weight": 4,
    },
    {
        "key": "data_confidentiality",
        "label": "Data exfiltration / confidentiality loss",
        "tactics": {"exfiltration", "collection"},
        "techniques": {"T1005", "T1114", "T1530", "T1213", "T1041", "T1567"},
        "why": "Loss of regulated data or IP; breach-notification and reputational cost.",
        "weight": 3,
    },
    {
        "key": "identity_compromise",
        "label": "Credential / account compromise",
        "tactics": {"credential-access"},
        "techniques": {"T1078", "T1110", "T1556", "T1003", "T1528"},
        "why": "Account takeover enabling broad, hard-to-attribute access.",
        "weight": 3,
    },
    {
        "key": "privilege_escalation",
        "label": "Privilege escalation to admin/domain control",
        "tactics": {"privilege-escalation"},
        "techniques": set(),
        "why": "Escalation toward domain/cloud-admin control of the estate.",
        "weight": 2,
    },
    {
        "key": "persistence_dwell",
        "label": "Long-term undetected foothold",
        "tactics": {"persistence"},
        "techniques": set(),
        "why": "Prolonged access increases total damage and investigation cost.",
        "weight": 1,
    },
]


def _unique_techniques(group: Dict[str, Any]) -> List[Dict[str, Any]]:
    seen, out = set(), []
    for t in group.get("techniques", []):
        if t["technique_id"] not in seen:
            seen.add(t["technique_id"])
            out.append(t)
    return out


def business_impact(group_id: str, catalog_path: Optional[str] = None) -> Dict[str, Any]:
    """Heuristic business-risk framing for an actor, grounded in its real
    techniques. Returns the categories it triggers, the techniques that drove
    each, and a coarse overall rating. Not a quantitative loss estimate."""
    group = _find_group(group_id, catalog_path)
    techs = _unique_techniques(group)

    categories: List[Dict[str, Any]] = []
    for cat in _IMPACT_CATEGORIES:
        hits = [
            t for t in techs
            if (set(t.get("tactics", [])) & cat["tactics"])
            or (t["technique_id"].split(".")[0] in cat["techniques"])
        ]
        if not hits:
            continue
        categories.append({
            "key": cat["key"],
            "label": cat["label"],
            "why": cat["why"],
            "technique_count": len(hits),
            "example_techniques": [
                {"technique_id": h["technique_id"], "name": h["name"]} for h in hits[:3]
            ],
        })

    present = {c["key"] for c in categories}
    if "availability_destruction" in present:
        overall = "severe"
    elif {"data_confidentiality", "identity_compromise"} & present:
        overall = "high"
    elif present:
        overall = "elevated"
    else:
        overall = "low"

    return {
        "group_id": group["group_id"],
        "name": group["name"],
        "overall_rating": overall,
        "basis": "Heuristic grouping of the actor's documented ATT&CK techniques into "
                 "business-risk categories; not a quantitative loss estimate.",
        "categories": categories,
        "tooling_count": len(group.get("software", [])),
    }


# --- ATT&CK Navigator v4 layer export ---------------------------------------

_KIND_COLOR = {
    # auto-executable (platform has an engine) vs operator-driven.
    "recon": "#2e7d32",
    "exposed_service": "#2e7d32",
    "initial_access": "#2e7d32",
    "graphql": "#2e7d32",
    "csrf": "#2e7d32",
    "exploit_poc": "#1b5e20",
    "binary_exploit_dev": "#1b5e20",
    "manual": "#9e9e9e",
}


def navigator_layer(group_id: str, catalog_path: Optional[str] = None) -> Dict[str, Any]:
    """ATT&CK Navigator v4.5 layer for one actor: every documented technique,
    colored green where this platform can auto-emulate it and grey where it is
    operator-driven. Score 2 = auto, 1 = manual."""
    group = _find_group(group_id, catalog_path)
    techniques = []
    for t in _unique_techniques(group):
        kind = t.get("execution_kind", "manual")
        auto = kind != "manual"
        techniques.append({
            "techniqueID": t["technique_id"],
            "score": 2 if auto else 1,
            "color": _KIND_COLOR.get(kind, "#9e9e9e"),
            "comment": f"{kind}" + (f" | detect: {t['detection_strategies'][0]}" if t.get("detection_strategies") else ""),
            "enabled": True,
        })
    return {
        "name": f"{group['name']} ({group['group_id']}) - SIORF emulation coverage",
        "versions": {"attack": "17", "navigator": "4.9.1", "layer": "4.5"},
        "domain": "enterprise-attack",
        "description": f"Auto-emulatable (green) vs operator-driven (grey) techniques for "
                       f"{group['name']}. Generated by SIORF from the ATT&CK group profile.",
        "techniques": techniques,
        "gradient": {"colors": ["#9e9e9e", "#2e7d32"], "minValue": 1, "maxValue": 2},
        "legendItems": [
            {"label": "Auto-emulatable (platform engine)", "color": "#2e7d32"},
            {"label": "Operator-driven (manual)", "color": "#9e9e9e"},
        ],
    }


def coverage_navigator_layer(catalog_path: Optional[str] = None) -> Dict[str, Any]:
    """ATT&CK Navigator v4 heatmap across ALL synced groups: each technique is
    scored by how many documented actors use it (frequency), so the hottest cells
    are the most widely-used techniques to prioritise detection/emulation for."""
    groups = load_group_catalog(catalog_path)
    freq: Counter = Counter()
    actors: Dict[str, list] = {}
    auto_kinds: Dict[str, str] = {}
    for g in groups:
        seen = set()
        for t in g.get("techniques", []):
            tid = t["technique_id"]
            if tid in seen:
                continue
            seen.add(tid)
            freq[tid] += 1
            actors.setdefault(tid, []).append(g["group_id"])
            if t.get("execution_kind", "manual") != "manual":
                auto_kinds[tid] = t["execution_kind"]
    max_freq = max(freq.values()) if freq else 1
    techniques = [
        {
            "techniqueID": tid,
            "score": n,
            "comment": f"{n} groups: {', '.join(actors[tid][:8])}" + (" ..." if len(actors[tid]) > 8 else "")
                       + ("" if tid not in auto_kinds else f" | auto: {auto_kinds[tid]}"),
            "enabled": True,
        }
        for tid, n in freq.most_common()
    ]
    return {
        "name": f"ATT&CK group coverage heatmap ({len(groups)} actors)",
        "versions": {"attack": "17", "navigator": "4.9.1", "layer": "4.5"},
        "domain": "enterprise-attack",
        "description": "Technique frequency across all synced ATT&CK groups. Hotter = used by more actors; "
                       "prioritise detection and emulation there. Generated by SIORF.",
        "techniques": techniques,
        "gradient": {"colors": ["#ffe0b2", "#e65100"], "minValue": 1, "maxValue": max_freq},
        "legendItems": [
            {"label": f"1 actor", "color": "#ffe0b2"},
            {"label": f"{max_freq} actors (hottest)", "color": "#e65100"},
        ],
    }


def detection_gaps(group_id: str, catalog_path: Optional[str] = None) -> Dict[str, Any]:
    """For one actor: which of its techniques have NO documented ATT&CK detection
    strategy (detection gaps to close), plus the tooling it uses. Grounded in the
    synced catalog; not a claim about this workspace's deployed detections."""
    group = _find_group(group_id, catalog_path)
    seen, gaps, covered = set(), [], []
    for t in group.get("techniques", []):
        tid = t["technique_id"]
        if tid in seen:
            continue
        seen.add(tid)
        row = {"technique_id": tid, "name": t.get("name"), "tactics": t.get("tactics", []),
               "execution_kind": t.get("execution_kind", "manual")}
        (covered if t.get("detection_strategies") else gaps).append(row)
    return {
        "group_id": group["group_id"],
        "name": group["name"],
        "technique_count": len(seen),
        "with_detection": len(covered),
        "gap_count": len(gaps),
        "gaps": sorted(gaps, key=lambda r: r["technique_id"]),
        "tooling": group.get("software", []),
    }
