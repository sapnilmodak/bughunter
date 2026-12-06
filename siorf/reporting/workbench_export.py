"""
Assemble workbench outputs into a single JSON + markdown summary for reports.
"""

from __future__ import annotations

import json
import time
from typing import Any, Dict, List, Optional


def build_workbench_bundle(
    scan_id: str,
    exploits: Dict[str, Any],
    graph: Dict[str, Any],
    validations: List[Dict[str, Any]],
    fuzz_summary: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    return {
        "version": 1,
        "scan_id": scan_id,
        "generated_at": time.time(),
        "exploits": exploits,
        "attack_graph": graph,
        "validations": validations,
        "fuzz": fuzz_summary or {},
    }


def bundle_to_markdown(bundle: Dict[str, Any]) -> str:
    lines = [
        f"# Workbench report: {bundle.get('scan_id')}",
        "",
        "## Suggested chains",
    ]
    for chain in (bundle.get("attack_graph") or {}).get("suggested_chains", []):
        lines.append(f"- **{chain.get('label')}** ({chain.get('severity')}): {chain.get('description')}")
    lines.append("")
    lines.append("## Validation")
    for v in bundle.get("validations", []):
        lines.append(f"- Finding {v.get('finding_index')}: **{v.get('status')}** — {', '.join(v.get('reasons') or [])}")
    lines.append("")
    lines.append("## Exploit templates")
    for ex in (bundle.get("exploits") or {}).get("exploits", []):
        lines.append(f"- {ex.get('finding_ref')}: {ex.get('title')} (`{ex.get('poc_type')}`)")
    return "\n".join(lines)


def bundle_to_json_str(bundle: Dict[str, Any]) -> str:
    return json.dumps(bundle, indent=2, default=str)
