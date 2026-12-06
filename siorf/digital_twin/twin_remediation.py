"""Twin remediation-impact evaluation. Wraps the real reasoning-engine math
(`ReasoningService.analyze_attack_paths` + `simulate_whatif`, which is exactly what
`siorf.reasoning.remediation.simulate_changes` does under the hood) around ONE caller-supplied
remediation candidate, rather than re-deriving candidates from scratch.

Why `simulate_whatif` (the higher-level `ReasoningService` entry point) instead of calling
`siorf.reasoning.remediation.candidates()`/`build_plan()` directly: this service's `evaluate()` takes
a SPECIFIC candidate's `proposed_changes` from the caller (spec section 22's "evaluate this
remediation"), not "auto-discover the best plan" (that is what `build_plan()`/`remediation_plan()`
already do, over an EXISTING analysis_id, and Stage 2 is not asked to re-expose that auto-discovery
surface here -- `candidates()`/`build_plan()` also both require a pre-existing analysis's stored
paths as input, which this call does not have). `simulate_whatif()` is the exact same verified
machinery `remediation.build_plan()` itself calls internally (`apply_changes` + `discover`, see
`siorf/reasoning/remediation.py:76-85`), so no math is duplicated -- this service only packages its
real eliminated/introduced path counts as the twin-flavored "reduced_exposure_summary".

Known limitation (stated here, not glossed over): `evaluate()` baselines against the twin's CURRENT
full-workspace graph snapshot (`ReasoningService.graph_snapshot`), not scoped to the twin's
`asset_scope`. Stage 1's `scoped_assets`/`scoped_relationships` (`siorf.digital_twin.graph_scope`)
only filter dicts for display/quality purposes; they do not build a scoped `UnifiedGraph` that the
reasoning engine's `discover()` can run path-finding over, and building that is out of this stage's
scope. This is reported in every `evaluate()` result's `methodology` field, not hidden.
"""
from __future__ import annotations

import time
import uuid
from typing import Any, Dict, List, Optional

from siorf.campaigns.governance import Actor, _err
from siorf.digital_twin import sim_schema as ssch
from siorf.digital_twin.base import DigitalTwinBase

BASELINE_ENTRY = {"type": "external"}
BASELINE_GOALS = [{"type": "critical_asset"}, {"type": "privileged_identity"}]
DESC_MAX = 2000
MAX_CHANGES = 50


class TwinRemediationImpactService(DigitalTwinBase):
    def __init__(self, db: Any, registry: Any, reasoning: Any, clock: Any = time.time):
        super().__init__(db, clock)
        self.registry = registry
        self.reasoning = reasoning   # ReasoningService: graph_snapshot()/analyze_attack_paths()/simulate_whatif()

    async def ensure_schema(self) -> None:
        if self._ready:
            return
        await super().ensure_schema()
        for stmt in ssch.TABLES:
            await self.db.execute(stmt)
        self._ready = True

    # ---------------------------------------------------------------------------------------- evaluate
    async def evaluate(self, ws: str, actor: Actor, twin_id: str, candidate_description: str,
                       proposed_changes: List[Dict[str, Any]], job_id: Optional[str] = None) -> Dict[str, Any]:
        await self.ensure_schema()
        await self.registry.get_twin(ws, twin_id)
        candidate_description = (candidate_description or "").strip()[:DESC_MAX]
        if not candidate_description:
            raise _err("candidate_description is required", 422)
        if not isinstance(proposed_changes, list) or not (1 <= len(proposed_changes) <= MAX_CHANGES):
            raise _err(f"proposed_changes must be a list of 1-{MAX_CHANGES} items", 422)

        graph_id, g, _reused = await self.reasoning.graph_snapshot(ws, actor.user_id)
        baseline = await self.reasoning.analyze_attack_paths(ws, BASELINE_ENTRY, BASELINE_GOALS, None, actor.user_id, graph_id=graph_id)
        sim = await self.reasoning.simulate_whatif(ws, baseline["analysis_id"], proposed_changes, actor.user_id)

        affected_asset_ids = sorted(self._affected_assets(g, proposed_changes))
        addressed_finding_ids = sorted({c["finding_id"] for c in proposed_changes if c.get("op") == "patch_finding" and c.get("finding_id")})
        reduced_exposure_summary = {
            "paths_before": sim["paths_before"], "paths_after": sim["paths_after"],
            "eliminated": len(sim["eliminated"]), "introduced": len(sim["introduced"]),
            "method": "real before/after path count from ReasoningService.simulate_whatif over this twin's current graph snapshot",
        }
        methodology = {
            "baseline_scope": "full workspace graph snapshot, NOT scoped to this twin's asset_scope -- "
                               "siorf.digital_twin.graph_scope only filters for display/quality, it does not build a scoped UnifiedGraph",
            "confidence": "not computed: no confidence model exists for remediation impact in this platform (nothing fabricated in its place)",
        }
        impact_id, now = str(uuid.uuid4()), self._now()
        await self.db.execute(
            "INSERT INTO dt_remediation_impacts (impact_id,workspace_id,twin_id,job_id,candidate_description,affected_asset_ids,addressed_finding_ids,reduced_exposure_summary,confidence,created_by,created_at) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (impact_id, ws, twin_id, job_id, candidate_description, self.js(affected_asset_ids), self.js(addressed_finding_ids), self.js(reduced_exposure_summary), None, actor.user_id, now))
        return {"impact_id": impact_id, "twin_id": twin_id, "job_id": job_id, "candidate_description": candidate_description,
                "affected_asset_ids": affected_asset_ids, "addressed_finding_ids": addressed_finding_ids,
                "reduced_exposure_summary": reduced_exposure_summary, "confidence": None, "methodology": methodology,
                "baseline_analysis_id": baseline["analysis_id"], "sim_id": sim["sim_id"], "created_at": now}

    @staticmethod
    def _affected_assets(g: Any, changes: List[Dict[str, Any]]) -> set:
        """Real asset ids touched by the candidate's change ops -- never invented. Identity-side ops
        (remove_membership/detach_policy/...) are mapped to an asset only when that identity key is
        also a known asset in the graph's identity<->asset index (`g.key_to_asset`); otherwise they
        contribute no asset id, which is correct (not every identity node has a corresponding asset)."""
        out: set = set()
        for c in changes:
            op = c.get("op")
            if op == "remove_asset" and c.get("asset_id"):
                out.add(c["asset_id"])
            elif op == "remove_relationship":
                out.update(x for x in (c.get("src"), c.get("dst")) if x)
            elif op == "patch_finding":
                f = g.findings.get(c.get("finding_id"))
                if f:
                    out.add(f["asset_id"])
            elif op in ("remove_membership", "detach_policy", "remove_trust", "disable_principal", "remove_edge", "scope_policy"):
                for key in (c.get("member"), c.get("principal"), c.get("src"), c.get("role")):
                    if key and key in g.key_to_asset:
                        out.add(g.key_to_asset[key])
        return out

    async def get(self, ws: str, impact_id: str) -> Dict[str, Any]:
        await self.ensure_schema()
        r = await self.db.fetchone("SELECT * FROM dt_remediation_impacts WHERE workspace_id=? AND impact_id=?", (ws, impact_id))
        if not r:
            raise _err("remediation impact not found", 404)
        out = {k: v for k, v in r.items() if k != "workspace_id"}
        out["affected_asset_ids"] = self.jl(r["affected_asset_ids"], [])
        out["addressed_finding_ids"] = self.jl(r["addressed_finding_ids"], [])
        out["reduced_exposure_summary"] = self.jl(r["reduced_exposure_summary"], {})
        return out

    async def compare_candidates(self, ws: str, twin_id: str, candidate_ids: List[str]) -> Dict[str, Any]:
        await self.ensure_schema()
        await self.registry.get_twin(ws, twin_id)
        if not candidate_ids:
            raise _err("candidate_ids must contain at least one impact_id", 422)
        items = []
        for cid in candidate_ids:
            r = await self.db.fetchone("SELECT * FROM dt_remediation_impacts WHERE workspace_id=? AND twin_id=? AND impact_id=?", (ws, twin_id, cid))
            if not r:
                items.append({"impact_id": cid, "status": "insufficient_data", "reason": "no such remediation-impact row for this twin"})
                continue
            summary = self.jl(r["reduced_exposure_summary"], {})
            eliminated = summary.get("eliminated")
            items.append({"impact_id": cid, "candidate_description": r["candidate_description"], "eliminated": eliminated,
                          "paths_before": summary.get("paths_before"), "paths_after": summary.get("paths_after")})
        rankable = [i for i in items if isinstance(i.get("eliminated"), int)]
        if not rankable:
            return {"twin_id": twin_id, "status": "insufficient_data", "reason": "no candidate in this comparison has a computed eliminated-path count", "items": items}
        rankable.sort(key=lambda i: -i["eliminated"])
        for rank, i in enumerate(rankable, start=1):
            i["rank"] = rank
        return {"twin_id": twin_id, "status": "ok", "ranked_by": "eliminated (attack paths removed by the candidate, from ReasoningService.simulate_whatif)",
                "items": rankable + [i for i in items if i not in rankable]}
