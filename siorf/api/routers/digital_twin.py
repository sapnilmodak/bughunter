"""Digital Twin API (/api/v1/digital-twin). Phase 7 Stage 1 only: the twin registry, sync, quality
and snapshot endpoints (spec section 32 "Digital Twin" + "Topology" groups). Every route:
authenticate -> RBAC -> workspace membership (`workspace_id` required) -> service (every statement
scoped by workspace). Reads need digital_twin:read, writes need digital_twin:manage. Modeled on
siorf/api/routers/reasoning.py's exact pattern (same `_guard`, `_scope`, cached-by-db-id service
dependency)."""
from __future__ import annotations

from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from pydantic import BaseModel, Field

from siorf.api.auth.dependencies import get_current_user_dependency, require_permission
from siorf.api.auth.rbac import Permission, enforce_workspace
from siorf.api.dependencies import get_database
from siorf.api.routers.campaigns import _limit
from siorf.campaigns.governance import Actor
from siorf.digital_twin.graph_scope import scoped_assets, scoped_relationships
from siorf.digital_twin.platform import DigitalTwinPlatform
from siorf.intelligence.errors import IntelligenceError
from siorf.reasoning.graph import load_graph

router = APIRouter(prefix="/api/v1/digital-twin", tags=["digital-twin"])
READ = Depends(require_permission(Permission.DIGITAL_TWIN_READ))
MANAGE = Depends(require_permission(Permission.DIGITAL_TWIN_MANAGE))
WS = Query(..., min_length=1, max_length=128, description="Workspace (tenant) scope; membership is enforced")
DB = Depends(get_database)
_platforms: Dict[int, DigitalTwinPlatform] = {}


async def get_platform(db=DB) -> DigitalTwinPlatform:
    p = _platforms.get(id(db))
    if p is None:
        p = _platforms[id(db)] = DigitalTwinPlatform(db)
    return p


Plat = Depends(get_platform)


def _guard(fn):
    async def inner(*a, **kw):
        try:
            return await fn(*a, **kw)
        except IntelligenceError as exc:
            raise HTTPException(status_code=exc.status_code, detail=str(exc))
    inner.__name__ = getattr(fn, "__name__", "inner")
    return inner


def _actor(user: Dict[str, Any]) -> Actor:
    return Actor.from_user(user)


async def _scope(user: Dict[str, Any], workspace_id: str, db: Any) -> str:
    ws = await enforce_workspace(user, workspace_id, db)
    if not ws:
        raise HTTPException(status_code=422, detail="workspace_id is required")
    return ws


class CreateTwinBody(BaseModel):
    name: str = Field(..., min_length=1, max_length=200)
    description: Optional[str] = Field(None, max_length=2000)
    twin_type: str
    asset_scope: Optional[Dict[str, Any]] = None
    data_sources: Optional[List[str]] = Field(None, max_length=50)


class SyncBody(BaseModel):
    sources: Optional[List[str]] = Field(None, max_length=50)


class SnapshotBody(BaseModel):
    label: Optional[str] = Field(None, max_length=200)


class CompareBody(BaseModel):
    snapshot_a: str = Field(..., max_length=64)
    snapshot_b: str = Field(..., max_length=64)


# ---- models -------------------------------------------------------------------------------------
@router.get("/models")
async def list_models(workspace_id: str = WS, twin_type: Optional[str] = Query(None, max_length=64), include_archived: bool = False,
                      limit: int = Query(100, ge=1, le=500), offset: int = Query(0, ge=0), user=READ, db=DB, plat: DigitalTwinPlatform = Plat):
    ws = await _scope(user, workspace_id, db)
    return await _guard(plat.registry.list_twins)(ws, twin_type, include_archived, limit, offset)


@router.post("/models")
async def create_model(body: CreateTwinBody, workspace_id: str = WS, user=MANAGE, db=DB, plat: DigitalTwinPlatform = Plat):
    ws = await _scope(user, workspace_id, db)
    return await _guard(plat.registry.create_twin)(ws, _actor(user), body.name, body.description, body.twin_type, body.asset_scope, body.data_sources)


@router.get("/models/{twin_id}")
async def get_model(twin_id: str, workspace_id: str = WS, user=READ, db=DB, plat: DigitalTwinPlatform = Plat):
    return await _guard(plat.registry.get_twin)(await _scope(user, workspace_id, db), twin_id)


@router.post("/models/{twin_id}/sync")
async def sync_model(twin_id: str, body: SyncBody, workspace_id: str = WS, user=MANAGE, db=DB, plat: DigitalTwinPlatform = Plat):
    ws = await _scope(user, workspace_id, db)
    return await _guard(plat.sync.run_sync)(ws, _actor(user), twin_id, body.sources)


@router.get("/models/{twin_id}/quality")
async def model_quality(twin_id: str, workspace_id: str = WS, user=READ, db=DB, plat: DigitalTwinPlatform = Plat):
    ws = await _scope(user, workspace_id, db)
    return await _guard(plat.quality.assess)(ws, _actor(user), twin_id)


@router.get("/models/{twin_id}/assets")
async def model_assets(twin_id: str, workspace_id: str = WS, limit: int = Query(200, ge=1, le=2000), offset: int = Query(0, ge=0),
                       user=READ, db=DB, plat: DigitalTwinPlatform = Plat):
    ws = await _scope(user, workspace_id, db)

    async def _run():
        twin = await plat.registry.get_twin(ws, twin_id)
        g = await load_graph(db, ws, plat.reasoning)
        in_scope = scoped_assets(g, twin["asset_scope"])
        items = sorted(in_scope.values(), key=lambda a: a["display_name"])
        return {"twin_id": twin_id, "total": len(items), "items": items[offset:offset + limit]}
    return await _guard(_run)()


@router.get("/models/{twin_id}/relationships")
async def model_relationships(twin_id: str, workspace_id: str = WS, limit: int = Query(200, ge=1, le=2000), offset: int = Query(0, ge=0),
                              user=READ, db=DB, plat: DigitalTwinPlatform = Plat):
    ws = await _scope(user, workspace_id, db)

    async def _run():
        twin = await plat.registry.get_twin(ws, twin_id)
        g = await load_graph(db, ws, plat.reasoning)
        in_scope = scoped_assets(g, twin["asset_scope"])
        rels = scoped_relationships(g, in_scope)
        return {"twin_id": twin_id, "total": len(rels), "items": rels[offset:offset + limit]}
    return await _guard(_run)()


# ---- snapshots ------------------------------------------------------------------------------------
@router.get("/models/{twin_id}/snapshots")
async def list_snapshots(twin_id: str, workspace_id: str = WS, limit: int = Query(25, ge=1, le=100), user=READ, db=DB, plat: DigitalTwinPlatform = Plat):
    ws = await _scope(user, workspace_id, db)
    return {"items": await _guard(plat.snapshots.list_snapshots)(ws, twin_id, limit)}


@router.post("/models/{twin_id}/snapshots")
async def create_snapshot(twin_id: str, body: SnapshotBody, workspace_id: str = WS, user=MANAGE, db=DB, plat: DigitalTwinPlatform = Plat):
    ws = await _scope(user, workspace_id, db)
    return await _guard(plat.snapshots.create_snapshot)(ws, _actor(user), twin_id, body.label)


@router.get("/snapshots/{dt_snapshot_id}")
async def get_snapshot(dt_snapshot_id: str, workspace_id: str = WS, user=READ, db=DB, plat: DigitalTwinPlatform = Plat):
    return await _guard(plat.snapshots.get_snapshot)(await _scope(user, workspace_id, db), dt_snapshot_id)


@router.post("/snapshots/compare")
async def compare_snapshots(body: CompareBody, workspace_id: str = WS, user=READ, db=DB, plat: DigitalTwinPlatform = Plat):
    ws = await _scope(user, workspace_id, db)
    return await _guard(plat.snapshots.compare_snapshots)(ws, body.snapshot_a, body.snapshot_b)


# ---- Phase 7 Stage 2: blast radius / simulations / remediation impact (siorf.digital_twin.simulation) --------------
class BlastRadiusBody(BaseModel):
    twin_id: str = Field(..., min_length=1, max_length=64)
    entity_kind: str
    entity_id: str = Field(..., min_length=1, max_length=500)


class SimulationCreateBody(BaseModel):
    twin_id: str = Field(..., min_length=1, max_length=64)
    scenario_type: str
    proposed_changes: List[Dict[str, Any]] = Field(..., min_length=1, max_length=50)
    baseline_dt_snapshot_id: str = Field(..., min_length=1, max_length=64)


class RemediationImpactBody(BaseModel):
    twin_id: str = Field(..., min_length=1, max_length=64)
    candidate_description: str = Field(..., min_length=1, max_length=2000)
    proposed_changes: List[Dict[str, Any]] = Field(..., min_length=1, max_length=50)
    job_id: Optional[str] = Field(None, max_length=64)


@router.post("/blast-radius")
async def create_blast_radius(body: BlastRadiusBody, workspace_id: str = WS, user=MANAGE, db=DB, plat: DigitalTwinPlatform = Plat):
    ws = await _scope(user, workspace_id, db)
    return await _guard(plat.sim_stage.blast_radius.assess)(ws, _actor(user), body.twin_id, body.entity_kind, body.entity_id)


@router.get("/blast-radius/{assessment_id}")
async def get_blast_radius(assessment_id: str, workspace_id: str = WS, user=READ, db=DB, plat: DigitalTwinPlatform = Plat):
    return await _guard(plat.sim_stage.blast_radius.get)(await _scope(user, workspace_id, db), assessment_id)


@router.get("/scenarios")
async def list_scenarios(workspace_id: str = WS, user=READ, db=DB):
    await _scope(user, workspace_id, db)   # membership check only; the scenario catalog itself is not workspace data
    from siorf.digital_twin.simulation import TwinSimulationService
    return {"items": TwinSimulationService.list_scenario_types()}


@router.post("/simulations")
async def create_simulation(body: SimulationCreateBody, workspace_id: str = WS, user=MANAGE, db=DB, plat: DigitalTwinPlatform = Plat):
    """Creates the job and runs it synchronously in the same call (no separate 'run' route exists
    in this surface's route list): `TwinSimulationService.run_job` executes draft->validating->
    running->completed|failed immediately. A job stays inspectable via GET .../{id} either way,
    including on failure (its row is persisted as 'failed' before the error is raised to this call)."""
    ws = await _scope(user, workspace_id, db)
    actor = _actor(user)
    job = await _guard(plat.sim_stage.jobs.create_job)(ws, actor, body.twin_id, body.scenario_type, body.proposed_changes, body.baseline_dt_snapshot_id)
    return await _guard(plat.sim_stage.jobs.run_job)(ws, actor, job["job_id"])


@router.get("/simulations/{job_id}")
async def get_simulation(job_id: str, workspace_id: str = WS, user=READ, db=DB, plat: DigitalTwinPlatform = Plat):
    return await _guard(plat.sim_stage.jobs.get_job)(await _scope(user, workspace_id, db), job_id)


@router.post("/simulations/{job_id}/cancel")
async def cancel_simulation(job_id: str, workspace_id: str = WS, user=MANAGE, db=DB, plat: DigitalTwinPlatform = Plat):
    ws = await _scope(user, workspace_id, db)
    return await _guard(plat.sim_stage.jobs.cancel_job)(ws, _actor(user), job_id)


@router.get("/simulations/{job_id}/results")
async def simulation_results(job_id: str, workspace_id: str = WS, user=READ, db=DB, plat: DigitalTwinPlatform = Plat):
    return await _guard(plat.sim_stage.jobs.results)(await _scope(user, workspace_id, db), job_id)


@router.get("/simulations/{job_id}/comparison")
async def simulation_comparison(job_id: str, workspace_id: str = WS, user=READ, db=DB, plat: DigitalTwinPlatform = Plat):
    return await _guard(plat.sim_stage.jobs.compare)(await _scope(user, workspace_id, db), job_id)


@router.post("/remediation/impact")
async def create_remediation_impact(body: RemediationImpactBody, workspace_id: str = WS, user=MANAGE, db=DB, plat: DigitalTwinPlatform = Plat):
    ws = await _scope(user, workspace_id, db)
    return await _guard(plat.sim_stage.remediation.evaluate)(ws, _actor(user), body.twin_id, body.candidate_description, body.proposed_changes, body.job_id)


@router.get("/remediation/impact/{impact_id}")
async def get_remediation_impact(impact_id: str, workspace_id: str = WS, user=READ, db=DB, plat: DigitalTwinPlatform = Plat):
    return await _guard(plat.sim_stage.remediation.get)(await _scope(user, workspace_id, db), impact_id)


# ---- Phase 7 Stage 2: business services / critical assets / exposure analysis (siorf.digital_twin.business,
# .critical_assets, .exposure) --------------------------------------------------------------------------------------
class BusinessServiceBody(BaseModel):
    name: str = Field(..., min_length=1, max_length=200)
    description: Optional[str] = Field(None, max_length=2000)
    business_owner: Optional[str] = Field(None, max_length=200)
    technical_owner: Optional[str] = Field(None, max_length=200)
    criticality: str = "medium"
    data_sensitivity: Optional[str] = Field(None, max_length=2000)
    availability_requirement: Optional[str] = Field(None, max_length=2000)
    rto_minutes: Optional[int] = Field(None, ge=0)
    rpo_minutes: Optional[int] = Field(None, ge=0)
    regulatory_requirements: Optional[List[str]] = Field(None, max_length=50)


class DependencyBody(BaseModel):
    target_kind: str
    target_id: str = Field(..., min_length=1, max_length=300)
    dependency_classification: str = "supporting"
    source: str = "manual"
    evidence_ref: Optional[str] = Field(None, max_length=500)


class CriticalAssetBody(BaseModel):
    target_kind: str
    target_id: str = Field(..., min_length=1, max_length=300)
    source: str
    rationale: Optional[str] = Field(None, max_length=2000)
    signal_id: Optional[str] = Field(None, max_length=64)


@router.post("/models/{twin_id}/business-services")
async def create_business_service(twin_id: str, body: BusinessServiceBody, workspace_id: str = WS, user=MANAGE, db=DB, plat: DigitalTwinPlatform = Plat):
    ws = await _scope(user, workspace_id, db)
    return await _guard(plat.business.create_service)(
        ws, _actor(user), twin_id, body.name, body.description, body.business_owner, body.technical_owner,
        body.criticality, body.data_sensitivity, body.availability_requirement, body.rto_minutes, body.rpo_minutes,
        body.regulatory_requirements)


@router.get("/models/{twin_id}/business-services")
async def list_business_services(twin_id: str, workspace_id: str = WS, limit: int = Query(100, ge=1, le=500),
                                  offset: int = Query(0, ge=0), user=READ, db=DB, plat: DigitalTwinPlatform = Plat):
    ws = await _scope(user, workspace_id, db)
    return await _guard(plat.business.list_services)(ws, twin_id, limit, offset)


@router.post("/models/{twin_id}/business-services/{service_id}/dependencies")
async def add_business_service_dependency(twin_id: str, service_id: str, body: DependencyBody, workspace_id: str = WS,
                                            user=MANAGE, db=DB, plat: DigitalTwinPlatform = Plat):
    ws = await _scope(user, workspace_id, db)
    return await _guard(plat.business.add_dependency)(
        ws, _actor(user), service_id, body.target_kind, body.target_id, body.dependency_classification, body.source, body.evidence_ref)


@router.post("/models/{twin_id}/critical-assets")
async def designate_critical_asset(twin_id: str, body: CriticalAssetBody, workspace_id: str = WS, user=MANAGE, db=DB, plat: DigitalTwinPlatform = Plat):
    ws = await _scope(user, workspace_id, db)
    return await _guard(plat.critical_assets.designate)(
        ws, _actor(user), twin_id, body.target_kind, body.target_id, body.source, body.rationale, body.signal_id)


@router.get("/models/{twin_id}/critical-assets")
async def list_critical_assets(twin_id: str, workspace_id: str = WS, user=READ, db=DB, plat: DigitalTwinPlatform = Plat):
    ws = await _scope(user, workspace_id, db)
    return {"items": await _guard(plat.critical_assets.list_critical_assets)(ws, twin_id)}


@router.get("/models/{twin_id}/exposures")
async def list_exposures(twin_id: str, workspace_id: str = WS, category: Optional[str] = Query(None, max_length=64),
                          status: Optional[str] = Query(None, max_length=32), limit: int = Query(200, ge=1, le=1000),
                          offset: int = Query(0, ge=0), user=READ, db=DB, plat: DigitalTwinPlatform = Plat):
    ws = await _scope(user, workspace_id, db)
    return await _guard(plat.exposure.list_exposures)(ws, twin_id, category, status, limit, offset)


@router.post("/models/{twin_id}/exposures/analyze")
async def analyze_exposures(twin_id: str, workspace_id: str = WS, user=MANAGE, db=DB, plat: DigitalTwinPlatform = Plat):
    ws = await _scope(user, workspace_id, db)
    return await _guard(plat.exposure.analyze)(ws, _actor(user), twin_id)


# ---- Phase 7 Stage 2: predictive risk / propagation / remediation prioritization / forecasting
# (siorf.digital_twin.twin_risk, .propagation, .prioritization, .forecasting -- reached via plat.risk_intel.*) ------
class PropagateBody(BaseModel):
    source_entity_kind: str
    source_entity_id: str = Field(..., min_length=1, max_length=500)
    attenuation_factor: float = Field(0.5, ge=0.01, le=1.0)
    max_hops: int = Field(3, ge=1, le=10)


class ForecastBody(BaseModel):
    metric: str


@router.get("/models/{twin_id}/risk")
async def get_twin_risk(twin_id: str, entity_kind: str = Query(..., max_length=32), entity_id: str = Query(..., max_length=500),
                        workspace_id: str = WS, user=READ, db=DB, plat: DigitalTwinPlatform = Plat):
    ws = await _scope(user, workspace_id, db)
    return await _guard(plat.risk_intel.risk.assess)(ws, _actor(user), twin_id, entity_kind, entity_id)


@router.get("/models/{twin_id}/risk/trends")
async def get_twin_risk_trends(twin_id: str, workspace_id: str = WS, limit: int = Query(50, ge=1, le=500),
                               user=READ, db=DB, plat: DigitalTwinPlatform = Plat):
    ws = await _scope(user, workspace_id, db)
    return await _guard(plat.risk_intel.risk.trends)(ws, twin_id, limit)


@router.post("/models/{twin_id}/risk/propagate")
async def propagate_twin_risk(twin_id: str, body: PropagateBody, workspace_id: str = WS, user=MANAGE, db=DB, plat: DigitalTwinPlatform = Plat):
    ws = await _scope(user, workspace_id, db)
    return await _guard(plat.risk_intel.propagation.propagate)(
        ws, _actor(user), twin_id, body.source_entity_kind, body.source_entity_id, body.attenuation_factor, body.max_hops)


@router.get("/remediation/candidates")
async def remediation_candidates(twin_id: str = Query(..., min_length=1, max_length=64), workspace_id: str = WS,
                                 user=READ, db=DB, plat: DigitalTwinPlatform = Plat):
    ws = await _scope(user, workspace_id, db)
    return await _guard(plat.risk_intel.prioritization.rank)(ws, _actor(user), twin_id)


@router.get("/models/{twin_id}/forecasts")
async def list_twin_forecasts(twin_id: str, workspace_id: str = WS, limit: int = Query(25, ge=1, le=100),
                              user=READ, db=DB, plat: DigitalTwinPlatform = Plat):
    ws = await _scope(user, workspace_id, db)
    return {"items": await _guard(plat.risk_intel.forecasting.list_forecasts)(ws, twin_id, limit)}


@router.post("/models/{twin_id}/forecasts")
async def create_twin_forecast(twin_id: str, body: ForecastBody, workspace_id: str = WS, user=MANAGE, db=DB, plat: DigitalTwinPlatform = Plat):
    ws = await _scope(user, workspace_id, db)
    return await _guard(plat.risk_intel.forecasting.forecast)(ws, _actor(user), twin_id, body.metric)


# ---- Phase 7 Stage 3: evidence integration / AI assistant / reporting (siorf.digital_twin.evidence_link,
# .ai_assistant, .reporting -- reached via plat.knowledge.* ) --------------------------------------------------------
class EvidenceLinkBody(BaseModel):
    twin_id: str = Field(..., min_length=1, max_length=64)
    artifact_kind: str
    artifact_id: str = Field(..., min_length=1, max_length=500)
    evidence_ref: str = Field(..., min_length=1, max_length=500)
    is_analytical_output: bool
    label: Optional[str] = Field(None, max_length=300)


class AIAskBody(BaseModel):
    twin_id: str = Field(..., min_length=1, max_length=64)
    question: str = Field(..., min_length=1, max_length=120)
    params: Optional[Dict[str, Any]] = None


class ReportBuildBody(BaseModel):
    twin_id: str = Field(..., min_length=1, max_length=64)
    kind: str
    title: str = Field(..., min_length=1, max_length=200)
    params: Optional[Dict[str, Any]] = None


@router.get("/models/{twin_id}/evidence-links")
async def list_evidence_links(twin_id: str, workspace_id: str = WS, artifact_kind: Optional[str] = Query(None, max_length=64),
                               user=READ, db=DB, plat: DigitalTwinPlatform = Plat):
    ws = await _scope(user, workspace_id, db)
    return {"items": await _guard(plat.knowledge.evidence.list_links)(ws, twin_id, artifact_kind)}


@router.post("/evidence-links")
async def create_evidence_link(body: EvidenceLinkBody, workspace_id: str = WS, user=MANAGE, db=DB, plat: DigitalTwinPlatform = Plat):
    """A single generic route for creating a link (rather than one POST per artifact kind): the
    artifact already exists under its own kind-specific surface (snapshot/exposure/risk-assessment/
    simulation/blast-radius), so this route only needs `artifact_kind` + `artifact_id` to name it --
    one simpler route beats five near-identical nested ones."""
    ws = await _scope(user, workspace_id, db)
    return await _guard(plat.knowledge.evidence.link)(
        ws, _actor(user), body.twin_id, body.artifact_kind, body.artifact_id, body.evidence_ref, body.is_analytical_output, body.label)


@router.get("/ai/status")
async def ai_status(workspace_id: str = WS, user=READ, db=DB, plat: DigitalTwinPlatform = Plat):
    ws = await _scope(user, workspace_id, db)
    return await _guard(plat.knowledge.ai.status)(ws)


@router.post("/ai/ask")
async def ai_ask(body: AIAskBody, workspace_id: str = WS, user=MANAGE, db=DB, plat: DigitalTwinPlatform = Plat):
    ws = await _scope(user, workspace_id, db)
    _limit("dt-ai:" + str(user.get("user_id")), 20)   # same rate-gate shape as purple_ops.py's POST /ai/{task}
    return await _guard(plat.knowledge.ai.ask)(ws, _actor(user), body.twin_id, body.question, body.params)


@router.get("/reports")
async def list_reports(workspace_id: str = WS, twin_id: Optional[str] = Query(None, max_length=64),
                        limit: int = Query(100, ge=1, le=500), offset: int = Query(0, ge=0),
                        user=READ, db=DB, plat: DigitalTwinPlatform = Plat):
    ws = await _scope(user, workspace_id, db)
    return await _guard(plat.knowledge.reporting.list)(ws, twin_id, limit, offset)


@router.post("/reports", status_code=201)
async def create_report(body: ReportBuildBody, workspace_id: str = WS, user=MANAGE, db=DB, plat: DigitalTwinPlatform = Plat):
    ws = await _scope(user, workspace_id, db)
    return await _guard(plat.knowledge.reporting.build)(ws, _actor(user), body.twin_id, body.kind, body.title, body.params)


@router.get("/reports/{report_id}")
async def get_report(report_id: str, workspace_id: str = WS, user=READ, db=DB, plat: DigitalTwinPlatform = Plat):
    return await _guard(plat.knowledge.reporting.get)(await _scope(user, workspace_id, db), report_id)


@router.get("/reports/{report_id}/export")
async def export_report(report_id: str, format: str = Query("json", max_length=8), workspace_id: str = WS,
                         user=READ, db=DB, plat: DigitalTwinPlatform = Plat):
    ws = await _scope(user, workspace_id, db)
    data, media = await _guard(plat.knowledge.reporting.export)(ws, report_id, format)
    return Response(content=data, media_type=media,
                     headers={"Content-Disposition": f'attachment; filename="digital-twin-report.{format}"', "X-Content-Type-Options": "nosniff"})
