"""Twin simulation jobs: what-if / counterfactual wrapping of `ReasoningService.simulate_whatif`.

Does not reimplement path discovery or the change-application engine. The ONLY thing genuinely new
here is the Digital-Twin-flavored vocabulary layer: named "scenario types" (spec section 20) are
mapped to a validated SUBSET of the change ops `siorf.reasoning.graph.apply_changes` already accepts
(`remove_relationship`, `patch_finding`, `remove_asset`, `remove_membership`, `detach_policy`,
`remove_trust`, `disable_principal`, `remove_edge`, `scope_policy` -- see ASSET_OPS/IDENTITY_OPS
there). `siorf/reasoning/*` is read-only for this stage, so "extending the vocabulary" happens here,
as a scenario-aware whitelist over the existing ops, never by adding new ops to `apply_changes`
itself.

Baseline isolation: `create_job` freezes `baseline_rs_graph_id` from the twin's chosen
`dt_snapshots` row at job-creation time. `run_job` builds a fresh `rs_analyses` row FROM that exact
graph_id (`analyze_attack_paths(..., graph_id=...)`, which only reads `rs_graphs`, never writes to
it) and then calls `simulate_whatif` against that analysis, which itself only ever mutates a `.clone()`
of the loaded graph (`UnifiedGraph.clone()` in `siorf.reasoning.graph`). Neither call can touch the
stored `rs_graphs` row, which is how the spec's "confirm the original baseline remains unchanged"
guarantee actually holds -- verified for real in `tests/digital_twin/test_simulation.py`.
"""
from __future__ import annotations

import time
import uuid
from typing import Any, Dict, List, Optional

from siorf.campaigns.governance import Actor, _err
from siorf.digital_twin import sim_schema as ssch
from siorf.digital_twin.base import DigitalTwinBase
from siorf.digital_twin.twin_blast_radius import TwinBlastRadiusService
from siorf.digital_twin.twin_remediation import TwinRemediationImpactService

MAX_CHANGES = 50
BASELINE_ENTRY = {"type": "external"}
BASELINE_GOALS = None   # same default ReasoningService.analyze_attack_paths/discover already use (see tests/reasoning/test_service.py)
DISCLAIMER = "All results are hypothetical until actual remediation and retest."

# scenario_type -> (supported, allowed apply_changes() ops, reason)
# Every "False" reason names the SPECIFIC apply_changes()/UnifiedGraph capability gap that was
# actually checked (siorf/reasoning/graph.py ASSET_OPS/IDENTITY_OPS), not a guess.
SCENARIOS: Dict[str, Dict[str, Any]] = {
    "vulnerability_remediation": {
        "supported": True, "ops": {"patch_finding"},
        "reason": "apply_changes() has a direct 'patch_finding' op that marks a finding remediated"},
    "network_segmentation_improvement": {
        "supported": True, "ops": {"remove_relationship"},
        "reason": "apply_changes() 'remove_relationship' removes/restricts a network path between two assets"},
    "permission_reduction": {
        "supported": True, "ops": {"detach_policy", "remove_edge", "remove_membership", "scope_policy"},
        "reason": "apply_changes() identity ops (detach_policy/remove_edge/remove_membership/scope_policy) remove or narrow a held permission"},
    "identity_policy_improvement": {
        "supported": True, "ops": {"scope_policy", "detach_policy"},
        "reason": "apply_changes() 'scope_policy' removes specific actions from a policy document; 'detach_policy' removes it entirely"},
    "mfa_enforcement": {
        "supported": False, "ops": set(),
        "reason": "apply_changes() has no op that ADDS a condition to an edge/trust/policy (every IDENTITY_OP removes something); "
                   "requiring MFA cannot be expressed without fabricating a different effect (full removal) than what 'enforce MFA' means"},
    "security_control_deployment": {
        "supported": False, "ops": set(),
        "reason": "UnifiedGraph/IdentityModel (what apply_changes() operates on) has no notion of a deployed security control at all; "
                   "control coverage lives in siorf.purpleops (px_controls), a separate model this stage does not merge into the graph"},
    "detection_rule_improvement": {
        "supported": False, "ops": set(),
        "reason": "same gap as security_control_deployment: no detection-rule concept exists in UnifiedGraph/IdentityModel"},
    "public_exposure_removal": {
        "supported": True, "ops": {"remove_relationship", "remove_trust"},
        "reason": "apply_changes() 'remove_relationship' removes an internet-facing network relationship; 'remove_trust' removes a public/external trust edge"},
    "firewall_policy_improvement": {
        "supported": True, "ops": {"remove_relationship"},
        "reason": "same primitive as network_segmentation_improvement ('remove_relationship'), framed as a firewall-rule change per spec section 20's counterfactual framing"},
    "cloud_configuration_remediation": {
        "supported": False, "ops": set(),
        "reason": "explicitly out of scope per the spec: no cloud model exists anywhere in this platform (confirmed in docs/phase7/PHASE_7_READINESS.md)"},
    "container_security_improvement": {
        "supported": False, "ops": set(),
        "reason": "explicitly out of scope per the spec: no container/K8s cluster model exists beyond identity-angle RBAC collection"},
    "business_dependency_isolation": {
        "supported": False, "ops": set(),
        "reason": "UnifiedGraph has no business-service dependency edges (that data, if it exists, lives in a sibling agent's dt_dependencies "
                   "table, not in ic_relationships); apply_changes() cannot isolate what it was never given"},
}
LIFECYCLE = ("draft", "validating", "queued", "running", "completed", "review_required", "reviewed",
             "archived", "reviewed", "failed", "cancelled", "policy_blocked", "timed_out", "insufficient_data")
CANCELLABLE_FROM = ("draft", "validating", "queued")
TERMINAL = ("completed", "failed", "cancelled", "archived", "policy_blocked", "timed_out", "insufficient_data")


class TwinSimulationService(DigitalTwinBase):
    def __init__(self, db: Any, registry: Any, reasoning: Any, snapshots: Any, clock: Any = time.time):
        super().__init__(db, clock)
        self.registry = registry
        self.reasoning = reasoning     # ReasoningService: analyze_attack_paths()/simulate_whatif()
        self.snapshots = snapshots     # TwinSnapshotService: resolves baseline_dt_snapshot_id -> rs_graph_id

    async def ensure_schema(self) -> None:
        """See `TwinBlastRadiusService.ensure_schema()`'s docstring: `DigitalTwinBase`'s default only
        applies Stage 1's DDL; this stage's own `dt_simulation_jobs` table needs its own DDL too."""
        if self._ready:
            return
        await super().ensure_schema()
        for stmt in ssch.TABLES:
            await self.db.execute(stmt)
        self._ready = True

    @staticmethod
    def list_scenario_types() -> List[Dict[str, Any]]:
        return [{"scenario_type": k, "supported": v["supported"], "allowed_ops": sorted(v["ops"]), "reason": v["reason"]} for k, v in SCENARIOS.items()]

    def _out(self, r: Dict[str, Any]) -> Dict[str, Any]:
        out = {k: v for k, v in r.items() if k != "workspace_id"}
        out["proposed_changes"] = self.jl(r["proposed_changes"], [])
        return out

    async def create_job(self, ws: str, actor: Actor, twin_id: str, scenario_type: str, proposed_changes: List[Dict[str, Any]],
                         baseline_dt_snapshot_id: str) -> Dict[str, Any]:
        await self.ensure_schema()
        await self.registry.get_twin(ws, twin_id)
        spec = SCENARIOS.get(scenario_type)
        if spec is None:
            raise _err(f"scenario_type must be one of {sorted(SCENARIOS)}", 422)
        if not spec["supported"]:
            raise _err(f"scenario_type {scenario_type!r} is not supported today: {spec['reason']}", 422)
        if not isinstance(proposed_changes, list) or not (1 <= len(proposed_changes) <= MAX_CHANGES):
            raise _err(f"proposed_changes must be a list of 1-{MAX_CHANGES} items", 422)
        bad = [c for c in proposed_changes if not isinstance(c, dict) or c.get("op") not in spec["ops"]]
        if bad:
            raise _err(f"every change must have an 'op' in {sorted(spec['ops'])} for scenario_type {scenario_type!r}", 422)
        snap = await self.snapshots.get_snapshot(ws, baseline_dt_snapshot_id)
        if snap["twin_id"] != twin_id:
            raise _err("baseline_dt_snapshot_id does not belong to this twin", 422)
        jid, now = str(uuid.uuid4()), self._now()
        await self.db.execute(
            "INSERT INTO dt_simulation_jobs (job_id,workspace_id,twin_id,scenario_type,baseline_dt_snapshot_id,baseline_rs_graph_id,proposed_changes,status,created_by,created_at) "
            "VALUES (?,?,?,?,?,?,?,?,?,?)",
            (jid, ws, twin_id, scenario_type, baseline_dt_snapshot_id, snap["rs_graph_id"], self.js(proposed_changes), "draft", actor.user_id, now))
        return await self.get_job(ws, jid)

    async def _row(self, ws: str, job_id: str) -> Dict[str, Any]:
        await self.ensure_schema()
        r = await self.db.fetchone("SELECT * FROM dt_simulation_jobs WHERE workspace_id=? AND job_id=?", (ws, job_id))
        if not r:
            raise _err("simulation job not found", 404)
        return r

    async def get_job(self, ws: str, job_id: str) -> Dict[str, Any]:
        return self._out(await self._row(ws, job_id))

    async def run_job(self, ws: str, actor: Actor, job_id: str) -> Dict[str, Any]:
        job = await self._row(ws, job_id)
        if job["status"] != "draft":
            raise _err(f"job is {job['status']!r}; only a 'draft' job can be run (it was not re-queued after cancellation/completion)", 409)
        spec = SCENARIOS.get(job["scenario_type"])
        changes = self.jl(job["proposed_changes"], [])
        if spec is None or not spec["supported"] or any(c.get("op") not in spec["ops"] for c in changes):
            await self._set_status(ws, job_id, "policy_blocked", error="scenario_type/ops failed re-validation at run time")
            raise _err("job failed re-validation (scenario_type/ops no longer valid)", 409)
        await self._set_status(ws, job_id, "validating")
        await self._set_status(ws, job_id, "running")
        try:
            baseline = await self.reasoning.analyze_attack_paths(ws, BASELINE_ENTRY, BASELINE_GOALS, None, actor.user_id, graph_id=job["baseline_rs_graph_id"])
            baseline_analysis_id = baseline["analysis_id"]
            await self.reasoning.simulate_whatif(ws, baseline_analysis_id, changes, actor.user_id)
        except Exception as exc:
            await self._set_status(ws, job_id, "failed", error=str(exc)[:2000])
            raise
        await self._set_status(ws, job_id, "completed", result_rs_analysis_id=baseline_analysis_id)
        return await self.get_job(ws, job_id)

    async def _set_status(self, ws: str, job_id: str, status: str, error: Optional[str] = None, result_rs_analysis_id: Optional[str] = None) -> None:
        sets, p = ["status=?"], [status]
        if error is not None:
            sets.append("error=?"); p.append(error)
        if result_rs_analysis_id is not None:
            sets.append("result_rs_analysis_id=?"); p.append(result_rs_analysis_id)
        if status in TERMINAL:
            sets.append("finished_at=?"); p.append(self._now())
        await self.db.execute(f"UPDATE dt_simulation_jobs SET {', '.join(sets)} WHERE workspace_id=? AND job_id=?", (*p, ws, job_id))

    async def cancel_job(self, ws: str, actor: Actor, job_id: str) -> Dict[str, Any]:
        job = await self._row(ws, job_id)
        if job["status"] not in CANCELLABLE_FROM:
            raise _err(f"cannot cancel a job in status {job['status']!r} (only {list(CANCELLABLE_FROM)} are cancellable; "
                       "run_job executes synchronously in this build, so a job already 'completed'/'failed' cannot be stopped)", 409)
        await self._set_status(ws, job_id, "cancelled")
        return await self.get_job(ws, job_id)

    async def results(self, ws: str, job_id: str) -> Dict[str, Any]:
        job = await self.get_job(ws, job_id)
        if job["status"] != "completed" or not job["result_rs_analysis_id"]:
            return {"job_id": job_id, "status": job["status"], "available": False,
                    "reason": "job has not completed successfully yet" if job["status"] not in ("failed", "cancelled") else f"job ended as {job['status']!r}",
                    "error": job.get("error")}
        sim_row = await self.db.fetchone(
            "SELECT sim_id, result, created_at FROM rs_simulations WHERE workspace_id=? AND analysis_id=? ORDER BY created_at DESC LIMIT 1",
            (ws, job["result_rs_analysis_id"]))
        if not sim_row:
            return {"job_id": job_id, "status": job["status"], "available": False, "reason": "no rs_simulations row found for this job's analysis (unexpected)"}
        return {"job_id": job_id, "status": job["status"], "available": True, "result_rs_analysis_id": job["result_rs_analysis_id"],
                "sim_id": sim_row["sim_id"], "result": self.jl(sim_row["result"], {}), "disclaimer": DISCLAIMER}

    async def compare(self, ws: str, job_id: str) -> Dict[str, Any]:
        job = await self.get_job(ws, job_id)
        res = await self.results(ws, job_id)
        return {"job_id": job_id, "scenario_type": job["scenario_type"], "status": job["status"],
                "baseline_dt_snapshot_id": job["baseline_dt_snapshot_id"], "baseline_rs_graph_id": job["baseline_rs_graph_id"],
                "proposed_changes": job["proposed_changes"], "before_after": res, "disclaimer": DISCLAIMER}


class DigitalTwinSimulationStage(DigitalTwinBase):
    """Bundles Stage-2's three services behind one attribute (`DigitalTwinPlatform.sim_stage`) so
    Stage 1's `platform.py` only needs ONE constructor line added, per the shared-file collision rule."""

    def __init__(self, db: Any, platform: Any, clock: Any = time.time):
        super().__init__(db, clock)
        self.blast_radius = TwinBlastRadiusService(db, platform.registry, platform.reasoning, clock)
        self.jobs = TwinSimulationService(db, platform.registry, platform.reasoning, platform.snapshots, clock)
        self.remediation = TwinRemediationImpactService(db, platform.registry, platform.reasoning, clock)

    async def ensure_schema(self) -> None:
        if self._ready:
            return
        for stmt in ssch.TABLES:
            await self.db.execute(stmt)
        self._ready = True
