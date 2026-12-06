"""Resolves a twin's `asset_scope` filter against an already-loaded `UnifiedGraph`
(`siorf.reasoning.graph.load_graph`). One place implements this so `sync.py`, `quality.py`,
`snapshot.py` and the API router's asset/relationship endpoints never filter the same way twice."""
from __future__ import annotations

from typing import Any, Dict, List

from siorf.reasoning.graph import UnifiedGraph


def scoped_assets(g: UnifiedGraph, asset_scope: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
    """Explicit `asset_ids` means exactly those assets (other keys are ignored); otherwise every
    present filter is AND-ed; an empty scope means the whole workspace graph."""
    if asset_scope.get("asset_ids"):
        ids = set(asset_scope["asset_ids"])
        return {aid: a for aid, a in g.assets.items() if aid in ids}
    out = dict(g.assets)
    if asset_scope.get("asset_types"):
        types = set(asset_scope["asset_types"])
        out = {aid: a for aid, a in out.items() if a["asset_type"] in types}
    if asset_scope.get("criticality"):
        crit = set(asset_scope["criticality"])
        out = {aid: a for aid, a in out.items() if (a.get("criticality") or "") in crit}
    if asset_scope.get("tags"):
        want = set(asset_scope["tags"])
        def _has_tag(a: Dict[str, Any]) -> bool:
            t = (a.get("attributes") or {}).get("tags") or []
            if isinstance(t, str):
                t = [t]
            return bool({str(x) for x in t} & want)
        out = {aid: a for aid, a in out.items() if _has_tag(a)}
    return out


def scoped_relationships(g: UnifiedGraph, in_scope: Dict[str, Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Relationships touching at least one in-scope asset (the asset at the other end may be
    out of scope -- that is reported as-is, never hidden)."""
    ids = set(in_scope)
    return [r for r in g.rels if r["source_id"] in ids or r["target_id"] in ids]
