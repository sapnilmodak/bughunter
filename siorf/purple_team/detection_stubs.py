"""Generate Sigma and YARA *detection stubs* for the techniques in a group's
emulation scenario, so a purple-team run has matching detections to validate.

These are deliberately non-functional skeletons: the detection logic is left as
TODO and the Sigma condition / YARA condition are inert (nothing matches) until
an analyst fills them in. We never fabricate real detection content - that would
produce rules that silently match nothing or everything. Each stub carries the
real ATT&CK technique ID, tactic tags and a reference link so it slots into an
existing rule repo.
"""
from __future__ import annotations

import re
import uuid
from typing import Any, Dict, List, Optional

from siorf.purple_team.group_scenarios import _find_group

# Stable namespace so regenerating a pack yields the same Sigma rule ids.
_NS = uuid.UUID("5b1f0d2a-0000-4000-8000-5107f0000001")


def _attack_url(tid: str) -> str:
    return "https://attack.mitre.org/techniques/" + tid.replace(".", "/")


def _tactic_tags(tactics: List[str]) -> List[str]:
    return [f"attack.{t.replace('-', '_')}" for t in tactics]


def sigma_stub(technique: Dict[str, Any], group_name: str, group_id: str) -> str:
    tid = technique["technique_id"]
    name = technique.get("name", tid)
    rule_id = str(uuid.uuid5(_NS, f"{group_id}:{tid}"))
    tags = _tactic_tags(technique.get("tactics", [])) + [f"attack.t{tid.lower().lstrip('t')}"]
    tags_yaml = "\n".join(f"  - {t}" for t in tags) or "  - attack.unknown"
    return (
        f"title: {name} ({tid}) - {group_name} emulation [STUB]\n"
        f"id: {rule_id}\n"
        "status: experimental\n"
        f"description: >\n"
        f"  STUB. Emulation of {tid} {name} as documented for {group_name} ({group_id}).\n"
        f"  Replace logsource and detection with real logic before use.\n"
        "references:\n"
        f"  - {_attack_url(tid)}\n"
        "tags:\n"
        f"{tags_yaml}\n"
        "logsource:\n"
        "  product: TODO\n"
        "  service: TODO\n"
        "detection:\n"
        "  selection:\n"
        "    TODO: REPLACE_WITH_REAL_MATCH\n"
        "  condition: selection\n"
        "falsepositives:\n"
        "  - TODO - unknown until detection logic is written\n"
        "level: medium\n"
    )


def yara_stub(technique: Dict[str, Any], group_name: str, group_id: str) -> str:
    tid = technique["technique_id"]
    name = technique.get("name", tid)
    rule_name = "emu_" + re.sub(r"[^0-9a-zA-Z]", "_", f"{group_id}_{tid}")
    return (
        f"rule {rule_name}\n"
        "{\n"
        "    meta:\n"
        f"        description = \"STUB detection for {name} ({tid}), {group_name} emulation\"\n"
        f"        mitre_attack = \"{tid}\"\n"
        "        author = \"siorf group-scenario generator\"\n"
        "        status = \"experimental - fill strings and condition\"\n"
        f"        reference = \"{_attack_url(tid)}\"\n"
        "    strings:\n"
        "        $todo = \"REPLACE_WITH_REAL_INDICATOR\"\n"
        "    condition:\n"
        "        // STUB: inert until a real condition is written\n"
        "        false and $todo\n"
        "}\n"
    )


def generate_detection_pack(group_id: str, catalog_path: Optional[str] = None) -> Dict[str, Any]:
    """One Sigma + YARA stub per unique technique in the group's profile."""
    group = _find_group(group_id, catalog_path)
    gid, gname = group["group_id"], group["name"]
    seen: set = set()
    items: List[Dict[str, Any]] = []
    for tech in group.get("techniques", []):
        tid = tech["technique_id"]
        if tid in seen:
            continue
        seen.add(tid)
        items.append({
            "technique_id": tid,
            "name": tech.get("name", tid),
            "sigma": sigma_stub(tech, gname, gid),
            "yara": yara_stub(tech, gname, gid),
        })
    items.sort(key=lambda x: x["technique_id"])
    return {
        "group_id": gid,
        "name": gname,
        "count": len(items),
        "note": "Non-functional stubs - fill detection logic before deploying.",
        "items": items,
    }
