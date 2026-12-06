"""Compose normalized, multi-module findings into ONE cross-module
attack-path plan, reusing the existing graph builder and chain planner
unchanged, then gate every exploitation step.

This is pure reasoning over findings already produced by the modules. It
issues no request and executes nothing (see gates.py).
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from siorf.attack_graph import build_attack_graph
from siorf.exploitation.chain_planner import ChainPlanner
from siorf.unified_engagement import gates


def _dedupe(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Drop exact duplicates that arise when two modules report the same issue
    on the same endpoint. Keyed on (source, vulnerability, endpoint) so the
    same vuln found by both DAST and recon collapses to one node, while the
    same vuln on two endpoints stays two nodes."""
    seen = set()
    out: List[Dict[str, Any]] = []
    for f in findings:
        if not isinstance(f, dict):
            continue
        key = (
            str(f.get("source_scan_type") or ""),
            str(f.get("vulnerability") or f.get("type") or "").lower(),
            str(f.get("endpoint") or "").lower(),
        )
        if key in seen:
            continue
        seen.add(key)
        out.append(f)
    return out


def _summarize(findings: List[Dict[str, Any]], chains: List[Dict[str, Any]]) -> Dict[str, Any]:
    by_source: Dict[str, int] = {}
    by_severity: Dict[str, int] = {}
    exploitation_steps = 0
    for f in findings:
        by_source[f.get("source_scan_type") or "unknown"] = by_source.get(f.get("source_scan_type") or "unknown", 0) + 1
        sev = str(f.get("severity") or "info").lower()
        by_severity[sev] = by_severity.get(sev, 0) + 1
        gate = f.get("execution") or {}
        if gate.get("mode") == "operator_gated":
            exploitation_steps += 1
    return {
        "total_findings": len(findings),
        "by_source": by_source,
        "by_severity": by_severity,
        "chain_count": len(chains),
        "operator_gated_steps": exploitation_steps,
        "auto_executed_steps": 0,  # by construction - this plan fires nothing
    }


def build_unified_plan(
    engagement_id: str,
    findings: List[Dict[str, Any]],
    config: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Build the unified plan.

    Returns a dict with:
      - ``findings``:  the deduped, gate-annotated finding list (node order
        matches the attack graph's ``finding_index``).
      - ``graph``:     build_attack_graph() output over all modules' findings.
      - ``chains``:    ChainPlanner chains, each step + the chain itself gated.
      - ``summary``:   counts by source/severity and how many steps are gated.

    No step is ever auto-executed; ``summary.auto_executed_steps`` is 0 by
    construction and every active step carries ``execution.auto_executable ==
    False``.
    """
    deduped = _dedupe(findings)
    gates.annotate_findings(deduped)

    graph = build_attack_graph(engagement_id, deduped)
    chains = ChainPlanner(config or {}).plan(deduped)
    gates.annotate_chains(chains, deduped)

    return {
        "engagement_id": engagement_id,
        "findings": deduped,
        "graph": graph,
        "chains": chains,
        "summary": _summarize(deduped, chains),
        "execution_policy": {
            "auto_execute": False,
            "statement": (
                "This plan reasons over findings only. It never generates or "
                "fires shellcode or exploits. Every active step must be "
                "triggered by an operator through its own gated endpoint, "
                "with admin role, authorized scope and a confirmed finding "
                "enforced server-side."
            ),
        },
    }
