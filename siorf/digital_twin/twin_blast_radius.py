"""Twin-flavored blast-radius assessment. Does NOT implement a third reachability engine: it is a
thin dispatcher in front of the two that already exist (see docs/phase7/PHASE_7_READINESS.md):
  - `entity_kind="identity"`  -> `siorf.identity.service.IdentityService.blast()` (via
    `ReasoningService`, which extends it) -- `GraphView(model).blast_radius(start)`.
  - `entity_kind="asset"`     -> if a completed malware-correlation already exists for the asset
    (`siorf.blast_radius.service.BlastRadiusService` / `bz_correlations`), that correlation's result
    is reused as-is; otherwise this falls back to identity-graph reachability by treating the asset
    as the entry point of `ReasoningService.analyze_attack_paths` (the same engine the malware
    correlation itself calls), which is the literal "identity-graph reachability treating the asset
    as the entry point" fallback this stage was asked to build.
  - `entity_kind="business_service"` -> degrades to `insufficient_data` unless a sibling Stage-2
    agent's business-dependency data is present; never fabricated.
  - `entity_kind in ("network_segment", "cloud_environment")` -> explicitly `not_modeled`: no
    network-topology or cloud model exists anywhere in this platform (confirmed in
    docs/phase7/PHASE_7_READINESS.md / PHASE_7_DEPENDENCY_MATRIX.md).
Every call persists one `dt_blast_radius_assessments` row with the `underlying_engine` that actually
ran, so results stay traceable."""
from __future__ import annotations

import time
import uuid
from typing import Any, Dict

from siorf.campaigns.governance import Actor, _err
from siorf.digital_twin import sim_schema as ssch
from siorf.digital_twin.base import DigitalTwinBase

ENTITY_KINDS = ("asset", "identity", "business_service", "network_segment", "cloud_environment")


class TwinBlastRadiusService(DigitalTwinBase):
    def __init__(self, db: Any, registry: Any, reasoning: Any, clock: Any = time.time):
        super().__init__(db, clock)
        self.registry = registry
        self.reasoning = reasoning   # ReasoningService (extends IdentityService): owns .blast()/.analyze_attack_paths()

    async def ensure_schema(self) -> None:
        """`DigitalTwinBase.ensure_schema()` only applies Stage 1's `dt_models`/... DDL (it is
        hardcoded to `siorf.digital_twin.schema`); this stage's own tables need their own DDL applied
        too, same override pattern `siorf.blast_radius.service.BlastRadiusService` uses over
        `ReasoningService.ensure_schema()`."""
        if self._ready:
            return
        await super().ensure_schema()
        for stmt in ssch.TABLES:
            await self.db.execute(stmt)
        self._ready = True

    # ---------------------------------------------------------------------------------------- dispatch
    async def _via_identity(self, ws: str, entity_id: str, actor: Actor) -> Dict[str, Any]:
        data = await self.reasoning.blast(ws, entity_id, None, actor.user_id)
        unknown = len(data.get("unknown") or [])
        confidence = 0.9 if not unknown else 0.6
        return {"engine": "identity_graph", "confidence": confidence, "result": data}

    async def _existing_malware_correlation(self, ws: str, asset_id: str) -> Any:
        """Returns the latest completed `bz_correlations` row for this asset, or None. Treats a
        missing `bz_correlations` table (the malware blast-radius module never initialised its own
        schema in this deployment) as "no correlation exists", never as a crash; any OTHER failure
        is re-raised so a real bug is not swallowed."""
        try:
            return await self.db.fetchone(
                "SELECT correlation_id, analysis_id, summary FROM bz_correlations "
                "WHERE workspace_id=? AND asset_id=? AND status='completed' AND analysis_id IS NOT NULL "
                "ORDER BY created_at DESC LIMIT 1", (ws, asset_id))
        except Exception as exc:
            msg = str(exc).lower()
            if "no such table" in msg or "does not exist" in msg or "undefinedtable" in msg:
                return None
            raise

    async def _via_asset(self, ws: str, asset_id: str, actor: Actor) -> Dict[str, Any]:
        row = await self._existing_malware_correlation(ws, asset_id)
        if row is not None:
            from siorf.blast_radius.service import BlastRadiusService
            bz = BlastRadiusService(self.db)
            corr = await bz.get_correlation(ws, row["correlation_id"])
            corr["confidence_note"] = ("no single confidence number is computed for a malware-correlation result; "
                                       "see behaviors / summary for the underlying evidence")
            return {"engine": "malware_correlation", "confidence": None, "result": corr}
        # fallback: identity-graph reachability with the asset itself as the analysis entry point --
        # the exact engine siorf.blast_radius.service.BlastRadiusService.correlate() also calls.
        analysis = await self.reasoning.analyze_attack_paths(
            ws, {"type": "asset", "id": asset_id}, [{"type": "critical_asset"}, {"type": "privileged_identity"}], None, actor.user_id)
        return {"engine": "identity_graph", "confidence": 0.7 if analysis.get("paths", 0) else 0.5,
                "result": {**analysis, "note": "no malware/binary-analysis correlation exists yet for this asset; "
                                               "this is identity/attack-graph reachability with the asset as the entry point, "
                                               "the same fallback engine siorf.blast_radius.service.BlastRadiusService itself calls"}}

    async def _via_business_service(self, ws: str, twin_id: str, entity_id: str) -> Dict[str, Any]:
        try:
            rows = await self.db.fetchall(
                # dt_dependencies has no source_id column (see siorf.digital_twin.business_schema) - a business
                # service's dependencies are matched by target_id (the asset/identity/etc. it depends on), not
                # by a "source" side that doesn't exist in this table's shape.
                "SELECT dependency_id FROM dt_dependencies WHERE workspace_id=? AND target_id=? LIMIT 1",
                (ws, entity_id))
        except Exception as exc:
            msg = str(exc).lower()
            if "no such table" in msg or "does not exist" in msg or "undefinedtable" in msg:
                return {"engine": None, "confidence": None,
                        "result": {"status": "insufficient_data", "reason": "no business-service dependency data yet"}}
            raise
        if not rows:
            return {"engine": None, "confidence": None,
                    "result": {"status": "insufficient_data", "reason": "no business-service dependency data yet"}}
        # Dependency data exists but this stage does not own the business-service graph/traversal
        # (that is the sibling agent's surface) -- report what was found, never a fabricated radius.
        return {"engine": None, "confidence": None,
                "result": {"status": "insufficient_data",
                           "reason": "business-service dependency rows exist but this stage does not implement a "
                                     "dependency-graph traversal (that is a sibling Stage-2 agent's surface, not this one's); "
                                     "returning insufficient_data rather than fabricating a radius over data this service does not own"}}

    async def assess(self, ws: str, actor: Actor, twin_id: str, entity_kind: str, entity_id: str) -> Dict[str, Any]:
        await self.ensure_schema()
        await self.registry.get_twin(ws, twin_id)   # 404s if the twin doesn't exist/isn't in this workspace
        if entity_kind not in ENTITY_KINDS:
            raise _err(f"entity_kind must be one of {list(ENTITY_KINDS)}", 422)
        entity_id = (entity_id or "").strip()[:500]
        if not entity_id:
            raise _err("entity_id is required", 422)

        if entity_kind in ("network_segment", "cloud_environment"):
            dispatched = {"engine": None, "confidence": None,
                          "result": {"status": "not_modeled",
                                     "reason": f"no {entity_kind.replace('_', ' ')} model exists in this platform "
                                               "(confirmed in docs/phase7/PHASE_7_READINESS.md); never fabricated"}}
        elif entity_kind == "identity":
            dispatched = await self._via_identity(ws, entity_id, actor)
        elif entity_kind == "asset":
            dispatched = await self._via_asset(ws, entity_id, actor)
        else:
            dispatched = await self._via_business_service(ws, twin_id, entity_id)

        assessment_id, now = str(uuid.uuid4()), self._now()
        await self.db.execute(
            "INSERT INTO dt_blast_radius_assessments (assessment_id,workspace_id,twin_id,entity_kind,entity_id,result,underlying_engine,confidence,created_by,created_at) "
            "VALUES (?,?,?,?,?,?,?,?,?,?)",
            (assessment_id, ws, twin_id, entity_kind, entity_id, self.js(dispatched["result"]), dispatched["engine"], dispatched["confidence"], actor.user_id, now))
        return {"assessment_id": assessment_id, "twin_id": twin_id, "entity_kind": entity_kind, "entity_id": entity_id,
                "underlying_engine": dispatched["engine"], "confidence": dispatched["confidence"], "created_at": now, "result": dispatched["result"]}

    async def get(self, ws: str, assessment_id: str) -> Dict[str, Any]:
        await self.ensure_schema()
        r = await self.db.fetchone("SELECT * FROM dt_blast_radius_assessments WHERE workspace_id=? AND assessment_id=?", (ws, assessment_id))
        if not r:
            raise _err("blast-radius assessment not found", 404)
        out = {k: v for k, v in r.items() if k != "workspace_id"}
        out["result"] = self.jl(r["result"], {})
        return out
