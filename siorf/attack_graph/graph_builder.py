"""
Attack graph — nodes (findings) and edges (shared endpoint / chain rules).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List


def _rules_path() -> Path:
    return Path(__file__).resolve().parent / "chain_rules.json"


def load_chain_rules() -> Dict[str, Any]:
    with _rules_path().open(encoding="utf-8") as f:
        return json.load(f)


def _finding_text(f: Dict[str, Any]) -> str:
    parts = [
        str(f.get("vulnerability") or f.get("type") or ""),
        str(f.get("description") or ""),
        str(f.get("endpoint") or ""),
        str(f.get("evidence") or ""),
    ]
    return " ".join(parts).lower()


def build_attack_graph(scan_id: str, findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    """
    Build a graph over `findings`. Each finding may optionally carry a
    `source_scan_type` key (e.g. "sast", "secrets", "cspm", "sca",
    "binary_analysis", "dast") identifying which engine produced it - when
    the caller merges findings from multiple scan types for the same
    target/asset and tags them this way, cross_domain_chains in
    chain_rules.json can match on findings actually spanning distinct
    domains, not just keyword co-occurrence within a single scan's list.
    Findings without a tag are treated as an unlabeled single domain and
    only match the existing single-domain `chains`.
    """
    rules_data = load_chain_rules()
    nodes = [
        {
            "id": f"f{i}",
            "finding_index": i,
            "label": str(f.get("vulnerability") or f.get("type") or "finding"),
            "severity": f.get("severity", "medium"),
            "source_scan_type": f.get("source_scan_type"),
        }
        for i, f in enumerate(findings)
    ]
    edges: List[Dict[str, Any]] = []
    for i, f in enumerate(findings):
        ep = str(f.get("endpoint") or "")
        for j, g in enumerate(findings):
            if i >= j:
                continue
            ep2 = str(g.get("endpoint") or "")
            if ep and ep2 and ep == ep2:
                edges.append({"from": f"f{i}", "to": f"f{j}", "kind": "shared_endpoint"})

    matched_chains: List[Dict[str, Any]] = []
    corpus = " ".join(_finding_text(f) for f in findings)
    present_source_types = {str(f["source_scan_type"]).lower() for f in findings if f.get("source_scan_type")}

    for chain in rules_data.get("chains", []):
        keys = [str(k).lower() for k in chain.get("requires_all_keywords", [])]
        if keys and all(k in corpus for k in keys):
            matched_chains.append({
                "id": chain.get("id"),
                "label": chain.get("label"),
                "severity": chain.get("severity"),
                "description": chain.get("description"),
                "cross_domain": False,
            })

    for chain in rules_data.get("cross_domain_chains", []):
        required_types = [str(t).lower() for t in chain.get("requires_all_source_types", [])]
        keys = [str(k).lower() for k in chain.get("requires_all_keywords", [])]
        types_satisfied = bool(required_types) and all(t in present_source_types for t in required_types)
        keywords_satisfied = (not keys) or all(k in corpus for k in keys)
        if types_satisfied and keywords_satisfied:
            matched_chains.append({
                "id": chain.get("id"),
                "label": chain.get("label"),
                "severity": chain.get("severity"),
                "description": chain.get("description"),
                "cross_domain": True,
                "source_types_involved": required_types,
            })

    return {
        "version": 1,
        "scan_id": scan_id,
        "nodes": nodes,
        "edges": edges,
        "suggested_chains": matched_chains,
        "source_types_present": sorted(present_source_types),
    }
