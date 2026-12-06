"""Remediation planning. Candidates are derived ONLY from the steps of discovered paths; the plan is chosen by greedy set cover (which gives a known log-factor
approximation to the minimum cover, not an optimum) and then VERIFIED by re-running the same analysis on a simulated copy of the snapshot: a change that does not
actually remove a path is reported as ineffective, never claimed as a fix."""
from __future__ import annotations

from typing import Any, Callable, Dict, List, Optional, Tuple

from siorf.reasoning import rules as R
from siorf.reasoning.engine import discover
from siorf.reasoning.graph import UnifiedGraph, apply_changes

EFFORT = {"patch_finding": 1, "remove_relationship": 2, "remove_membership": 2, "remove_edge": 3}
LABEL = {"patch_finding": "patch / fix the finding", "remove_relationship": "remove the relationship (network path or workload identity binding)",
         "remove_membership": "remove the group membership", "remove_edge": "remove the trust/permission edge"}


def candidates(paths: List[Dict[str, Any]], g: UnifiedGraph) -> List[Dict[str, Any]]:
    by: Dict[str, Dict[str, Any]] = {}
    rels = {r["rel_id"]: r for r in g.rels}
    manual: Dict[str, Dict[str, Any]] = {}

    def add(change: Dict[str, Any], text: str, pk: str) -> None:
        key = repr(sorted(change.items()))
        c = by.setdefault(key, {"change": change, "description": text, "covers": set(), "effort": EFFORT.get(change["op"], 3)})
        c["covers"].add(pk)
    for p in paths:
        pk = p["path_key"]
        for s in p["steps"]:
            refs = s["refs"]
            if s["kind"] == "vuln" and refs.get("finding_id"):
                f = g.findings.get(refs["finding_id"])
                add({"op": "patch_finding", "finding_id": refs["finding_id"]}, f"Fix or patch finding '{f['title'][:70] if f else refs['finding_id']}' on {s['from']['name']}", pk)
            elif s["kind"] in ("network", "pivot") and refs.get("rel_id") in rels:
                r = rels[refs["rel_id"]]
                add({"op": "remove_relationship", "rel_type": r["rel_type"], "src": r["source_id"], "dst": r["target_id"]}, f"{s['label']}: remove or restrict this {r['rel_type']} relationship", pk)
            elif s["kind"] == "identity":
                et, src, dst = refs.get("edge_type"), s["from"]["state"][1], s["to"]["state"][1]
                if et == "MEMBER_OF":
                    add({"op": "remove_membership", "member": src, "group": dst}, f"Remove {s['from']['name']} from group {s['to']['name']} if not required", pk)
                elif any(e.type == et and e.src == src and e.dst == dst for e in g.identity.edges):
                    add({"op": "remove_edge", "type": et, "src": src, "dst": dst}, f"Remove {et} from {s['from']['name']} to {s['to']['name']}", pk)
                else:
                    m = manual.setdefault(f"{et}:{src}:{dst}", {"description": f"{s['label']} is derived from permissions ({refs.get('mechanism')}); scope or remove that permission, then re-run the analysis to verify", "covers": set()})
                    m["covers"].add(pk)
    return sorted(by.values(), key=lambda c: (-len(c["covers"]), c["effort"], c["description"])) + [{"change": None, **m, "effort": 4} for m in manual.values()]


def greedy_plan(cands: List[Dict[str, Any]], all_paths: List[str]) -> Tuple[List[Dict[str, Any]], List[str]]:
    uncovered, plan = set(all_paths), []
    pool = [c for c in cands if c["change"] is not None]
    while uncovered and pool:
        best = max(pool, key=lambda c: (len(c["covers"] & uncovered), -c["effort"], c["description"]))
        gain = best["covers"] & uncovered
        if not gain:
            break
        plan.append({**best, "newly_covered": sorted(gain)})
        uncovered -= gain
        pool.remove(best)
    return plan, sorted(uncovered)


def build_plan(g: UnifiedGraph, rules: List[R.Rule], analysis: Dict[str, Any], entry: Dict[str, Any], goals: Optional[List[Dict[str, Any]]], limits: Optional[Dict[str, Any]],
               cancel: Optional[Callable[[], bool]] = None) -> Dict[str, Any]:
    paths = analysis["paths"]
    keys = [p["path_key"] for p in paths]
    cands = candidates(paths, g)
    plan, unplanned = greedy_plan(cands, keys)
    changes = [a["change"] for a in plan]
    out: Dict[str, Any] = {"method": "greedy-set-cover/1 verified by simulation", "paths_considered": len(keys), "actions": [], "manual_actions": [], "unplanned_paths": unplanned, "simulation": None,
                           "caveats": ["greedy set cover is an approximation, not a proven minimum", "effort ranks are heuristic (patch < config change < trust/permission change), not cost estimates",
                                       "a simulation only removes what the model contains; it cannot show side effects on business operations"]}
    for a in plan:
        out["actions"].append({"change": a["change"], "description": a["description"], "paths_removed_if_applied_with_plan": len(a["newly_covered"]), "paths_covered": sorted(a["covers"]), "effort_rank": a["effort"]})
    out["manual_actions"] = [{"description": c["description"], "paths_covered": sorted(c["covers"])} for c in cands if c["change"] is None]
    if changes:
        sim, applied = apply_changes(g, changes)
        after = discover(sim, rules, entry, goals, limits, cancel)
        after_keys = {p["path_key"] for p in after["paths"]}
        before = set(keys)
        out["simulation"] = {"applied": applied, "paths_before": len(before), "paths_after": len(after_keys), "eliminated": sorted(before - after_keys), "remaining": sorted(before & after_keys),
                             "new_paths_introduced": sorted(after_keys - before), "truncated_after": after["truncated"]}
        # a planned action is only 'verified' if the simulation actually removed every path it was chosen for
        gone = set(out["simulation"]["eliminated"])
        for act, src in zip(out["actions"], plan):
            act["verified_effective"] = set(src["newly_covered"]) <= gone
    return out


def simulate_changes(g: UnifiedGraph, rules: List[R.Rule], base: Dict[str, Any], changes: List[Dict[str, Any]], entry: Dict[str, Any], goals: Optional[List[Dict[str, Any]]], limits: Optional[Dict[str, Any]],
                     cancel: Optional[Callable[[], bool]] = None) -> Dict[str, Any]:
    sim, applied = apply_changes(g, changes)
    after = discover(sim, rules, entry, goals, limits, cancel)
    b, a = {p["path_key"]: p for p in base["paths"]}, {p["path_key"]: p for p in after["paths"]}
    return {"applied": applied, "paths_before": len(b), "paths_after": len(a), "eliminated": sorted(set(b) - set(a)), "remaining": sorted(set(b) & set(a)), "introduced": sorted(set(a) - set(b)),
            "introduced_summary": [{"path_key": k, "goal": a[k]["goal"]["label"], "status": a[k]["path_status"]} for k in sorted(set(a) - set(b))][:20], "truncated_after": after["truncated"],
            "note": "simulation on a copy of the stored snapshot; no live data or provider was touched"}
