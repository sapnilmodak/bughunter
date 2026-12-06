"""Intelligence Core — governance, correlation, risk, merge review and graph-analysis routes.

Same contract as intelligence.py: authenticate -> RBAC -> workspace membership (`workspace_id` required) -> service, which scopes
every statement by workspace. Mutations that change analyst-facing truth (merge decisions, correlation review, criticality, DQ
resolution, source assignment, risk policy) are audited by the service. Risk *policies* are platform-wide, so creating or
activating one requires `system:admin`; force-reassigning a source between workspaces does too.
"""
from typing import Any, Dict, List, Literal, Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field

from siorf.api.auth.dependencies import require_permission
from siorf.api.auth.rbac import Permission
from siorf.api.dependencies import get_database
from siorf.api.routers.intelligence import INGEST, READ, TRIAGE, WS, _actor, _guard, _scope, get_service, is_platform_admin
from siorf.intelligence.service import IntelligenceService

router = APIRouter(prefix="/api/v1/intelligence", tags=["intelligence"])
ADMIN = Depends(require_permission(Permission.SYSTEM_ADMIN))
Svc = Depends(get_service)
DB = Depends(get_database)


# ---------------------------------------------------------------- bodies
class AssignSource(BaseModel):
    workspace_id: str = Field(..., min_length=1, max_length=128)
    source_table: str = Field(..., min_length=1, max_length=64, pattern=r"^[a-z0-9_]+$")
    note: Optional[str] = Field(None, max_length=500)
    force: bool = False


class DQUpdate(BaseModel):
    status: Literal["open", "acknowledged", "resolved", "wont_fix"]
    note: Optional[str] = Field(None, max_length=2000)


class ViewBody(BaseModel):
    screen: str = Field(..., max_length=32)
    name: str = Field(..., min_length=1, max_length=80)
    definition: Dict[str, Any]
    shared: bool = False


class SettingBody(BaseModel):
    key: str = Field(..., max_length=64)
    value: Any


class Decision(BaseModel):
    decision: Literal["approve", "reject", "reverse"]
    comment: str = Field(..., min_length=1, max_length=2000)


class Review(BaseModel):
    decision: Literal["confirm", "reject", "reopen"]
    comment: Optional[str] = Field(None, max_length=2000)


class Criticality(BaseModel):
    criticality: Optional[Literal["critical", "high", "medium", "low"]]


class PolicyBody(BaseModel):
    description: str = Field(..., min_length=1, max_length=500)
    definition: Dict[str, Any]


# ---------------------------------------------------------------- source ownership (tenancy)
@router.get("/sources")
async def list_sources(workspace_id: str = WS, user=READ, db=DB, svc: IntelligenceService = Svc):
    ws = await _scope(user, workspace_id, db)
    from siorf.intelligence.adapters import ADAPTERS
    mine = {a["source_table"]: a for a in await svc.list_assignments(ws)}
    items = []
    for ad in ADAPTERS.values():
        if ad.workspace_scoped:
            items.append({"source_table": ad.source_table, "scoped": True, "owner": None, "owned_by_this_workspace": None, "adapter_id": ad.adapter_id})
        else:
            owner = await svc.source_owner(ad.source_table)
            items.append({"source_table": ad.source_table, "scoped": False, "adapter_id": ad.adapter_id, "owned_by_this_workspace": owner == ws,
                          "owner": ws if owner == ws else ("another workspace" if owner else None), "assignment": mine.get(ad.source_table)})
    return {"items": items}


@router.post("/sources/assign")
async def assign_source(body: AssignSource, user=INGEST, db=DB, svc: IntelligenceService = Svc):
    ws = await _scope(user, body.workspace_id, db)
    if body.force and str(user.get("role", "")).lower() != "admin":
        raise HTTPException(status_code=403, detail="Only an administrator can force-reassign a source between workspaces")
    return await _guard(svc.assign_source)(ws, body.source_table, _actor(user), body.note, body.force, is_platform_admin(user))


@router.delete("/sources/{source_table}", status_code=204)
async def release_source(source_table: str, workspace_id: str = WS, user=INGEST, db=DB, svc: IntelligenceService = Svc):
    await _guard(svc.release_source)(await _scope(user, workspace_id, db), source_table, _actor(user))


@router.get("/checkpoints")
async def list_checkpoints(workspace_id: str = WS, user=READ, db=DB, svc: IntelligenceService = Svc):
    return {"items": await svc.list_checkpoints(await _scope(user, workspace_id, db))}


@router.delete("/checkpoints/{adapter_id}", status_code=204)
async def reset_checkpoint(adapter_id: str, workspace_id: str = WS, user=INGEST, db=DB, svc: IntelligenceService = Svc):
    await svc.reset_checkpoint(await _scope(user, workspace_id, db), adapter_id, _actor(user))


# ---------------------------------------------------------------- persisted data quality
@router.post("/data-quality/sync")
async def sync_dq(workspace_id: str = WS, user=INGEST, db=DB, svc: IntelligenceService = Svc):
    return await svc.sync_dq_issues(await _scope(user, workspace_id, db))


@router.get("/data-quality/issues")
async def list_dq(workspace_id: str = WS, status: Optional[str] = None, check: Optional[str] = None, limit: int = Query(50, ge=1, le=500),
                  offset: int = Query(0, ge=0), user=READ, db=DB, svc: IntelligenceService = Svc):
    return await _guard(svc.list_dq_issues)(await _scope(user, workspace_id, db), status, check, limit, offset)


@router.patch("/data-quality/issues/{issue_id}")
async def update_dq(issue_id: str, body: DQUpdate, workspace_id: str = WS, user=TRIAGE, db=DB, svc: IntelligenceService = Svc):
    return await _guard(svc.resolve_dq_issue)(await _scope(user, workspace_id, db), issue_id, body.status, _actor(user), body.note)


# ---------------------------------------------------------------- saved views / settings
@router.get("/views")
async def list_views(screen: Optional[str] = None, workspace_id: str = WS, user=READ, db=DB, svc: IntelligenceService = Svc):
    return {"items": await _guard(svc.list_views)(await _scope(user, workspace_id, db), _actor(user), screen)}


@router.post("/views", status_code=201)
async def save_view(body: ViewBody, workspace_id: str = WS, user=READ, db=DB, svc: IntelligenceService = Svc):
    return await _guard(svc.save_view)(await _scope(user, workspace_id, db), _actor(user), body.screen, body.name, body.definition, body.shared)


@router.delete("/views/{view_id}", status_code=204)
async def delete_view(view_id: str, workspace_id: str = WS, user=READ, db=DB, svc: IntelligenceService = Svc):
    await _guard(svc.delete_view)(await _scope(user, workspace_id, db), _actor(user), view_id)


@router.get("/settings")
async def get_settings(workspace_id: str = WS, user=READ, db=DB, svc: IntelligenceService = Svc):
    return await svc.get_settings(await _scope(user, workspace_id, db))


@router.put("/settings")
async def put_setting(body: SettingBody, workspace_id: str = WS, user=INGEST, db=DB, svc: IntelligenceService = Svc):
    return await _guard(svc.set_setting)(await _scope(user, workspace_id, db), body.key, body.value, _actor(user))


# ---------------------------------------------------------------- merge review
@router.post("/merges/suggest")
async def suggest_merges(workspace_id: str = WS, user=TRIAGE, db=DB, svc: IntelligenceService = Svc):
    return await _guard(svc.suggest_merges)(await _scope(user, workspace_id, db), _actor(user))


@router.get("/merges")
async def list_merges(workspace_id: str = WS, status: Optional[str] = None, limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0),
                      user=READ, db=DB, svc: IntelligenceService = Svc):
    return await _guard(svc.list_merges)(await _scope(user, workspace_id, db), status, limit, offset)


@router.post("/merges/{merge_id}/decision")
async def decide_merge(merge_id: str, body: Decision, workspace_id: str = WS, user=TRIAGE, db=DB, svc: IntelligenceService = Svc):
    return await _guard(svc.decide_merge)(await _scope(user, workspace_id, db), merge_id, body.decision, _actor(user), body.comment)


# ---------------------------------------------------------------- correlation
@router.get("/correlation/rules")
async def correlation_rules(user=READ, svc: IntelligenceService = Svc):
    return {"items": await svc.correlation_rules()}


@router.post("/correlation/run")
async def run_correlation(workspace_id: str = WS, user=TRIAGE, db=DB, svc: IntelligenceService = Svc):
    return await _guard(svc.run_correlation)(await _scope(user, workspace_id, db), _actor(user))


@router.get("/correlation/groups")
async def list_correlations(workspace_id: str = WS, rule_id: Optional[str] = None, status: Optional[str] = None, conflict: Optional[bool] = None,
                            limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0), user=READ, db=DB, svc: IntelligenceService = Svc):
    return await _guard(svc.list_correlations)(await _scope(user, workspace_id, db), rule_id, status, conflict, limit, offset)


@router.get("/correlation/groups/{group_id}")
async def get_correlation(group_id: str, workspace_id: str = WS, user=READ, db=DB, svc: IntelligenceService = Svc):
    return await _guard(svc.get_correlation)(await _scope(user, workspace_id, db), group_id)


@router.post("/correlation/groups/{group_id}/review")
async def review_correlation(group_id: str, body: Review, workspace_id: str = WS, user=TRIAGE, db=DB, svc: IntelligenceService = Svc):
    return await _guard(svc.review_correlation)(await _scope(user, workspace_id, db), group_id, body.decision, _actor(user), body.comment)


@router.get("/correlation/entity/{kind}/{entity_id}")
async def entity_correlations(kind: Literal["asset", "finding"], entity_id: str, workspace_id: str = WS, user=READ, db=DB, svc: IntelligenceService = Svc):
    return {"items": await svc.entity_correlations(await _scope(user, workspace_id, db), kind, entity_id)}


# ---------------------------------------------------------------- risk
@router.get("/risk/overview")
async def risk_overview(workspace_id: str = WS, user=READ, db=DB, svc: IntelligenceService = Svc):
    return await _guard(svc.risk_overview)(await _scope(user, workspace_id, db))


@router.get("/risk/assessments")
async def list_risks(workspace_id: str = WS, entity_kind: Optional[Literal["asset", "finding"]] = None, level: Optional[str] = None,
                     min_score: Optional[float] = Query(None, ge=0, le=100), limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0),
                     sort: str = "score", desc: bool = True, user=READ, db=DB, svc: IntelligenceService = Svc):
    return await _guard(svc.list_risks)(await _scope(user, workspace_id, db), entity_kind, level, min_score, limit, offset, sort, desc)


@router.get("/risk/assessments/{assessment_id}")
async def get_risk(assessment_id: str, workspace_id: str = WS, user=READ, db=DB, svc: IntelligenceService = Svc):
    return await _guard(svc.get_risk)(await _scope(user, workspace_id, db), assessment_id)


@router.get("/risk/history/{kind}/{entity_id}")
async def risk_history(kind: Literal["asset", "finding"], entity_id: str, workspace_id: str = WS, user=READ, db=DB, svc: IntelligenceService = Svc):
    return {"items": await svc.risk_history(await _scope(user, workspace_id, db), kind, entity_id)}


@router.post("/risk/recalculate")
async def recalc_risk(workspace_id: str = WS, user=TRIAGE, db=DB, svc: IntelligenceService = Svc):
    return await _guard(svc.recalculate_workspace)(await _scope(user, workspace_id, db), "manual")


@router.put("/assets/{asset_id}/criticality")
async def set_criticality(asset_id: str, body: Criticality, workspace_id: str = WS, user=TRIAGE, db=DB, svc: IntelligenceService = Svc):
    return await _guard(svc.set_asset_criticality)(await _scope(user, workspace_id, db), asset_id, body.criticality, _actor(user))


@router.get("/risk/policies")
async def list_policies(user=READ, svc: IntelligenceService = Svc):
    return {"items": await svc.list_policies()}


@router.post("/risk/policies", status_code=201)
async def create_policy(body: PolicyBody, user=ADMIN, svc: IntelligenceService = Svc):
    return await _guard(svc.create_policy)(body.definition, body.description, _actor(user))


@router.post("/risk/policies/{version}/activate")
async def activate_policy(version: int, user=ADMIN, svc: IntelligenceService = Svc):
    return await _guard(svc.activate_policy)(version, _actor(user))


# ---------------------------------------------------------------- operations / evidence storage
@router.get("/operations")
async def operations(workspace_id: str = WS, user=READ, db=DB, svc: IntelligenceService = Svc):
    return await _guard(svc.operations)(await _scope(user, workspace_id, db))


@router.get("/identities/overview")
async def identity_overview(workspace_id: str = WS, user=READ, db=DB, svc: IntelligenceService = Svc):
    return await _guard(svc.identity_overview)(await _scope(user, workspace_id, db))


@router.post("/events/dispatch")
async def dispatch_now(workspace_id: str = WS, user=INGEST, db=DB, svc: IntelligenceService = Svc):
    """Manually run one delivery pass for this workspace (the background loop delivers all workspaces automatically when running)."""
    from siorf.intelligence.worker import default_handlers
    ws = await _scope(user, workspace_id, db)
    return await _guard(svc.dispatch_events)(default_handlers(svc), workspace_id=ws)


@router.get("/evidence/{evidence_id}/download")
async def download_evidence(evidence_id: str, workspace_id: str = WS, user=TRIAGE, db=DB, svc: IntelligenceService = Svc):
    """Authorised (triage permission, workspace member), audited download of the stored, redacted evidence bytes."""
    from fastapi import Response
    r = await _guard(svc.download_evidence)(await _scope(user, workspace_id, db), evidence_id, _actor(user))
    return Response(content=r["content"], media_type="text/plain; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="{r["filename"]}"', "X-Content-SHA256": r["sha256"], "X-Content-Type-Options": "nosniff", "Cache-Control": "no-store"})


@router.post("/evidence/retention")
async def evidence_retention(workspace_id: str = WS, dry_run: bool = True, user=TRIAGE, db=DB, svc: IntelligenceService = Svc):
    return await _guard(svc.apply_retention)(await _scope(user, workspace_id, db), _actor(user), dry_run)


# ---------------------------------------------------------------- AI gateway
_gateways: Dict[int, Any] = {}


async def get_gateway(svc: IntelligenceService = Svc):
    from siorf.intelligence.ai_gateway import AIGateway
    gw = _gateways.get(id(svc))
    if gw is None:
        gw = _gateways[id(svc)] = AIGateway(svc)
    return gw


class AskBody(BaseModel):
    purpose: Literal["explain_finding", "summarize_asset"]
    entity_id: str = Field(..., min_length=1, max_length=64)


@router.get("/ai/status")
async def ai_status(workspace_id: str = WS, user=READ, db=DB, gw=Depends(get_gateway)):
    return await gw.status(await _scope(user, workspace_id, db))


@router.post("/ai/ask")
async def ai_ask(body: AskBody, workspace_id: str = WS, user=TRIAGE, db=DB, gw=Depends(get_gateway)):
    return await _guard(gw.ask)(await _scope(user, workspace_id, db), _actor(user), body.purpose, body.entity_id)


@router.get("/ai/audit")
async def ai_audit(workspace_id: str = WS, limit: int = Query(50, ge=1, le=200), user=TRIAGE, db=DB, gw=Depends(get_gateway)):
    return {"items": await gw.audit_log(await _scope(user, workspace_id, db), limit)}


# ---------------------------------------------------------------- graph analysis
@router.get("/graph/path")
async def graph_path(from_id: str = Query(..., max_length=64), to_id: str = Query(..., max_length=64), workspace_id: str = WS, max_depth: int = Query(3, ge=1, le=4),
                     min_confidence: float = Query(0.0, ge=0, le=1), rel_type: Optional[List[str]] = Query(None), include_rejected: bool = False,
                     user=READ, db=DB, svc: IntelligenceService = Svc):
    return await _guard(svc.find_paths)(await _scope(user, workspace_id, db), from_id, to_id, max_depth, rel_type, min_confidence, include_rejected)


@router.get("/graph/query")
async def graph_query(workspace_id: str = WS, asset_type: Optional[List[str]] = Query(None), rel_type: Optional[List[str]] = Query(None), status: Optional[List[str]] = Query(None),
                      min_confidence: float = Query(0.0, ge=0, le=1), include_findings: bool = True, limit: int = Query(200, ge=1, le=500),
                      user=READ, db=DB, svc: IntelligenceService = Svc):
    return await _guard(svc.graph_query)(await _scope(user, workspace_id, db), asset_type, rel_type, status, min_confidence, include_findings, limit)


@router.get("/graph/search")
async def graph_search(q: str = Query(..., min_length=2, max_length=200), workspace_id: str = WS, kind: Optional[List[Literal["asset", "finding"]]] = Query(None),
                       limit: int = Query(20, ge=1, le=50), user=READ, db=DB, svc: IntelligenceService = Svc):
    return {"items": await _guard(svc.search_nodes)(await _scope(user, workspace_id, db), q, kind, limit)}


@router.get("/graph/relationships/{rel_id}/history")
async def relationship_history(rel_id: str, workspace_id: str = WS, user=READ, db=DB, svc: IntelligenceService = Svc):
    return await _guard(svc.relationship_history)(await _scope(user, workspace_id, db), rel_id)
