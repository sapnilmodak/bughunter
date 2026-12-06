"""Phase 4E API: evidence intelligence, attack-graph evidence, campaign journal and replay.

  /api/v1/evidence/*          artifacts, manifests, integrity, custody, retention, legal holds, checkpoints, exports, analytics
  /api/v1/attack-graph/*      path/node/edge evidence (+ linking validation results)
  /api/v1/redteam/*           campaign events, replay sessions (a replay only reconstructs recorded events: it never executes anything)

Every route: authenticate -> platform permission (evidence:read|write|export|admin, campaign:read) -> workspace membership (`workspace_id` required) -> service, which applies campaign
visibility and scopes every statement by workspace. Nothing here executes a validation module, an agent or a scan."""
from typing import Any, Dict, List, Literal, Optional

import functools

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, UploadFile
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

from siorf.api.auth.dependencies import require_permission
from siorf.api.auth.rbac import Permission
from siorf.api.routers.campaigns import A, Corr, DB, WS, _read_upload, _safe_name, _scope, rate_gate
from siorf.campaigns import chain
from siorf.intelligence.errors import IntelligenceError
from siorf.evidence_intel.service import EvidenceIntelService, evidence_intel_for

P = Permission
R_EV, W_EV, X_EV, A_EV = (Depends(require_permission(p)) for p in (P.EVIDENCE_READ, P.EVIDENCE_WRITE, P.EVIDENCE_EXPORT, P.EVIDENCE_ADMIN))
R_CAMP = Depends(require_permission(P.CAMPAIGN_READ))
router = APIRouter(prefix="/api/v1/evidence", tags=["evidence-intelligence"], dependencies=[Depends(rate_gate)])
graph_router = APIRouter(prefix="/api/v1/attack-graph", tags=["attack-graph-evidence"], dependencies=[Depends(rate_gate)])
replay_router = APIRouter(prefix="/api/v1/redteam", tags=["campaign-replay"], dependencies=[Depends(rate_gate)])
PAGE = Query(50, ge=1, le=500)
OFF = Query(0, ge=0, le=1_000_000)


def _guard(fn):
    @functools.wraps(fn)
    async def inner(*a, **kw):
        try:
            return await fn(*a, **kw)
        except IntelligenceError as exc:
            raise HTTPException(status_code=exc.status_code, detail=str(exc))
        except chain.ChainConflict as exc:
            raise HTTPException(status_code=409, detail=str(exc))
    return inner


async def get_ei(db=DB) -> EvidenceIntelService:
    return evidence_intel_for(db)


Ei = Depends(get_ei)


class PolicyBody(BaseModel):
    name: str = Field(..., min_length=1, max_length=100)
    retain_days: int = Field(..., ge=1, le=36500)
    description: str = Field("", max_length=500)


class ApplyPolicyBody(BaseModel):
    policy_id: str = Field(..., max_length=64)


class HoldBody(BaseModel):
    reason: str = Field(..., min_length=1, max_length=1000)


class ReleaseHoldBody(BaseModel):
    reason: Optional[str] = Field(None, max_length=1000)


class ExportBody(BaseModel):
    campaign_id: Optional[str] = Field(None, max_length=64)
    artifact_ids: Optional[List[str]] = Field(None, max_length=500)
    include_content: bool = True
    ttl_seconds: int = Field(86400, ge=60, le=7 * 86400)


class LinkResultBody(BaseModel):
    analysis_id: str = Field(..., max_length=64)
    element_kind: Literal["node", "edge", "path"]
    element_id: str = Field("", max_length=300)
    result_id: str = Field(..., max_length=64)
    step_index: Optional[int] = Field(None, ge=0, le=10_000)
    note: Optional[str] = Field(None, max_length=500)


class ReplayBody(BaseModel):
    filters: Dict[str, str] = Field(default_factory=dict)
    from_checkpoint: Optional[str] = Field(None, max_length=64)


class MoveBody(BaseModel):
    step: Optional[int] = Field(None, ge=-100000, le=100000)
    position: Optional[int] = Field(None, ge=0, le=10_000_000)
    timestamp: Optional[float] = None
    event_id: Optional[str] = Field(None, max_length=64)
    checkpoint: Optional[str] = Field(None, max_length=64)


class CompareBody(BaseModel):
    position_a: int = Field(..., ge=0, le=10_000_000)
    position_b: int = Field(..., ge=0, le=10_000_000)


class SnapshotBody(BaseModel):
    position: Optional[int] = Field(None, ge=0, le=10_000_000)


FILTER_KEYS = ("actor", "source", "event_type", "asset_id", "finding_id", "task_id", "plan_id")


def _filters(**kw: Optional[str]) -> Dict[str, str]:
    return {k: v for k, v in kw.items() if v}


# ====================================================================== evidence
@router.get("/overview")
@_guard
async def overview(workspace_id: str = WS, user=R_EV, db=DB, ei: EvidenceIntelService = Ei):
    return await ei.overview(await _scope(user, workspace_id, db), A(user))


@router.get("/integrity/summary")
@_guard
async def integrity_summary(workspace_id: str = WS, user=R_EV, db=DB, ei: EvidenceIntelService = Ei):
    ws = await _scope(user, workspace_id, db)
    return {**await ei.integrity_summary(ws), "checkpoints": await ei.verify_checkpoints(ws)}


@router.post("/integrity/verify-all")
@_guard
async def verify_all(workspace_id: str = WS, limit: int = Query(500, ge=1, le=5000), user=A_EV, db=DB, ei: EvidenceIntelService = Ei, corr: str = Corr):
    return await ei.verify_all(await _scope(user, workspace_id, db), A(user), limit, corr)


@router.get("/custody/summary")
@_guard
async def custody_summary(workspace_id: str = WS, user=R_EV, db=DB, ei: EvidenceIntelService = Ei):
    return await ei.custody_summary(await _scope(user, workspace_id, db), A(user))


@router.get("/artifacts")
@_guard
async def list_artifacts(workspace_id: str = WS, q: Optional[str] = Query(None, max_length=100), kind: Optional[str] = None, campaign_id: Optional[str] = None, finding_id: Optional[str] = None,
                         asset_id: Optional[str] = None, integrity: Optional[str] = None, retention: Optional[Literal["retained", "expired", "on_hold", "none", "deleted"]] = None,
                         limit: int = PAGE, offset: int = OFF, user=R_EV, db=DB, ei: EvidenceIntelService = Ei):
    return await ei.search_artifacts(await _scope(user, workspace_id, db), A(user), q, kind, campaign_id, finding_id, asset_id, integrity, retention, limit, offset)


@router.post("/artifacts", status_code=201)
@_guard
async def ingest_artifact(workspace_id: str = WS, file: UploadFile = File(...), name: Optional[str] = Form(None), kind: str = Form("other"), campaign_id: Optional[str] = Form(None),
                          finding_ids: str = Form(""), source: Optional[str] = Form(None), method: Optional[str] = Form(None), retain_days: Optional[float] = Form(None),
                          derived_from: Optional[str] = Form(None), user=W_EV, db=DB, ei: EvidenceIntelService = Ei, corr: str = Corr):
    """Original bytes are stored untouched; the SHA-256 is computed by the server. A redacted derivative must be uploaded as a separate artifact with `derived_from`."""
    ws = await _scope(user, workspace_id, db)
    data = await _read_upload(file)
    fids = [f.strip() for f in finding_ids.split(",") if f.strip()][:100]
    return await ei.ingest(ws, A(user), name or _safe_name(file.filename), kind, data, media_type=(file.content_type or "application/octet-stream").split(";")[0], campaign_id=campaign_id or None,
                           finding_ids=fids, collection={"source": source, "method": method}, retain_days=retain_days, corr=corr, derived_from=derived_from or None)


@router.get("/artifacts/{artifact_id}")
@_guard
async def get_artifact(artifact_id: str, workspace_id: str = WS, user=R_EV, db=DB, ei: EvidenceIntelService = Ei):
    return await ei.artifact_detail(await _scope(user, workspace_id, db), A(user), artifact_id)


@router.get("/artifacts/{artifact_id}/manifest")
@_guard
async def artifact_manifest(artifact_id: str, workspace_id: str = WS, version: Optional[int] = Query(None, ge=1), user=R_EV, db=DB, ei: EvidenceIntelService = Ei):
    return await ei.get_manifest(await _scope(user, workspace_id, db), A(user), artifact_id, version)


@router.post("/artifacts/{artifact_id}/verify")
@_guard
async def verify_artifact(artifact_id: str, workspace_id: str = WS, user=R_EV, db=DB, ei: EvidenceIntelService = Ei, corr: str = Corr):
    return await ei.verify_integrity(await _scope(user, workspace_id, db), A(user), artifact_id, corr)


@router.get("/artifacts/{artifact_id}/integrity")
@_guard
async def artifact_integrity(artifact_id: str, workspace_id: str = WS, limit: int = Query(50, ge=1, le=200), user=R_EV, db=DB, ei: EvidenceIntelService = Ei):
    return await ei.integrity_history(await _scope(user, workspace_id, db), A(user), artifact_id, limit)


@router.get("/artifacts/{artifact_id}/custody")
@_guard
async def artifact_custody(artifact_id: str, workspace_id: str = WS, limit: int = Query(1000, ge=1, le=5000), user=R_EV, db=DB, ei: EvidenceIntelService = Ei):
    return await ei.cg.custody_trail(await _scope(user, workspace_id, db), artifact_id, limit, A(user))


@router.get("/artifacts/{artifact_id}/content")
@_guard
async def artifact_content(artifact_id: str, workspace_id: str = WS, version: Optional[int] = Query(None, ge=1), user=R_EV, db=DB, ei: EvidenceIntelService = Ei, corr: str = Corr):
    """Bytes are returned only after re-hashing; every read is a custody event."""
    from fastapi import Response
    r = await ei.cg.read_artifact(await _scope(user, workspace_id, db), A(user), artifact_id, version, corr)
    return Response(r["data"], media_type="application/octet-stream", headers={"Content-Disposition": f'attachment; filename="{_safe_name(r["name"])}"', "X-Content-SHA256": r["sha256"],
                                                                                "X-Content-Type-Options": "nosniff", "Cache-Control": "no-store"})


@router.post("/artifacts/{artifact_id}/legal-hold", status_code=201)
@_guard
async def legal_hold(artifact_id: str, body: HoldBody, workspace_id: str = WS, user=A_EV, db=DB, ei: EvidenceIntelService = Ei, corr: str = Corr):
    return await ei.cg.place_hold(await _scope(user, workspace_id, db), A(user), body.reason, artifact_id, None, corr)


@router.post("/artifacts/{artifact_id}/release-hold")
@_guard
async def release_hold(artifact_id: str, body: Optional[ReleaseHoldBody] = None, workspace_id: str = WS, hold_id: Optional[str] = Query(None, max_length=64), user=A_EV, db=DB, ei: EvidenceIntelService = Ei, corr: str = Corr):
    ws = await _scope(user, workspace_id, db)
    open_holds = await ei.db.fetchall("SELECT hold_id FROM cg_legal_holds WHERE workspace_id=? AND artifact_id=? AND released_at IS NULL", (ws, artifact_id))
    ids = [h["hold_id"] for h in open_holds]
    if hold_id:
        if hold_id not in ids:
            raise HTTPException(status_code=404, detail="no open hold with this id on this artifact")
        ids = [hold_id]
    if not ids:
        raise HTTPException(status_code=404, detail="this artifact has no open artifact-level legal hold")
    return {"released": await ei.cg.release_holds(ws, A(user), ids, corr, body.reason if body else None)}


@router.post("/artifacts/{artifact_id}/retention-policy")
@_guard
async def apply_policy(artifact_id: str, body: ApplyPolicyBody, workspace_id: str = WS, user=A_EV, db=DB, ei: EvidenceIntelService = Ei, corr: str = Corr):
    return await ei.apply_policy(await _scope(user, workspace_id, db), A(user), artifact_id, body.policy_id, corr)


# ---------------------------------------------------------------------- retention
@router.get("/retention/policies")
@_guard
async def list_policies(workspace_id: str = WS, user=R_EV, db=DB, ei: EvidenceIntelService = Ei):
    ws = await _scope(user, workspace_id, db)
    return {"items": await ei.list_policies(ws), "report": await ei.retention_report(ws)}


@router.post("/retention/policies", status_code=201)
@_guard
async def create_policy(body: PolicyBody, workspace_id: str = WS, user=A_EV, db=DB, ei: EvidenceIntelService = Ei):
    return await ei.create_policy(await _scope(user, workspace_id, db), A(user), body.name, body.retain_days, body.description)


# ---------------------------------------------------------------------- checkpoints / keys / reconciliation
@router.get("/checkpoints")
@_guard
async def list_checkpoints(workspace_id: str = WS, limit: int = PAGE, offset: int = OFF, user=R_EV, db=DB, ei: EvidenceIntelService = Ei):
    return await ei.list_checkpoints(await _scope(user, workspace_id, db), limit, offset)


@router.post("/checkpoints", status_code=201)
@_guard
async def create_checkpoint(workspace_id: str = WS, force: bool = False, user=A_EV, db=DB, ei: EvidenceIntelService = Ei):
    return await ei.create_checkpoint(await _scope(user, workspace_id, db), A(user), force)


@router.get("/checkpoints/verify")
@_guard
async def verify_checkpoints(workspace_id: str = WS, user=R_EV, db=DB, ei: EvidenceIntelService = Ei):
    return await ei.verify_checkpoints(await _scope(user, workspace_id, db))


@router.get("/keys")
@_guard
async def list_keys(workspace_id: str = WS, user=R_EV, db=DB, ei: EvidenceIntelService = Ei):
    await _scope(user, workspace_id, db)
    return {"items": await ei.list_keys()}


@router.post("/reconcile")
@_guard
async def reconcile(workspace_id: str = WS, user=A_EV, db=DB, ei: EvidenceIntelService = Ei, corr: str = Corr):
    ws = await _scope(user, workspace_id, db)
    return {**await ei.reconcile(ws, A(user), corr), "log": await ei.reconcile_log(ws, 20)}


# ---------------------------------------------------------------------- exports
@router.post("/exports", status_code=202)
@_guard
async def create_export(body: ExportBody, workspace_id: str = WS, user=X_EV, db=DB, ei: EvidenceIntelService = Ei):
    """Queues a background job (streamed ZIP + signed package manifest). Poll GET /exports/{id}; download only works until the authorization expires."""
    return await ei.request_export(await _scope(user, workspace_id, db), A(user), body.campaign_id, body.artifact_ids, body.include_content, body.ttl_seconds)


@router.get("/exports")
@_guard
async def list_exports(workspace_id: str = WS, status: Optional[str] = None, limit: int = PAGE, offset: int = OFF, user=X_EV, db=DB, ei: EvidenceIntelService = Ei):
    return await ei.list_exports(await _scope(user, workspace_id, db), A(user), status, limit, offset)


@router.get("/exports/{export_id}")
@_guard
async def get_export(export_id: str, workspace_id: str = WS, user=X_EV, db=DB, ei: EvidenceIntelService = Ei):
    return await ei.get_export(await _scope(user, workspace_id, db), A(user), export_id)


@router.get("/exports/{export_id}/download")
@_guard
async def download_export(export_id: str, workspace_id: str = WS, user=X_EV, db=DB, ei: EvidenceIntelService = Ei):
    d = await ei.export_download(await _scope(user, workspace_id, db), A(user), export_id)
    return FileResponse(d["path"], media_type="application/zip" if d["filename"].endswith(".zip") else "application/json", filename=d["filename"],
                        headers={"X-Content-SHA256": d["sha256"], "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"})


# ====================================================================== attack-graph evidence
@graph_router.get("/paths/{path_id}/evidence")
@_guard
async def path_evidence(path_id: str, workspace_id: str = WS, analysis_id: Optional[str] = Query(None, max_length=64), user=R_EV, db=DB, ei: EvidenceIntelService = Ei):
    return await ei.path_evidence(await _scope(user, workspace_id, db), A(user), path_id, analysis_id)


@graph_router.post("/paths/{path_id}/evidence/links", status_code=201)
@_guard
async def link_result(path_id: str, body: LinkResultBody, workspace_id: str = WS, user=W_EV, db=DB, ei: EvidenceIntelService = Ei, corr: str = Corr):
    """Attach a validation result to a node, edge or the path. The state (VALIDATED / INFERRED / DISPROVEN / INCONCLUSIVE) is derived from the result, never supplied."""
    return await ei.link_result(await _scope(user, workspace_id, db), A(user), body.analysis_id, path_id, body.element_kind, body.element_id, body.result_id, body.step_index, body.note, corr)


@graph_router.post("/paths/{path_id}/evidence/sync")
@_guard
async def sync_path(path_id: str, analysis_id: str = Query(..., max_length=64), workspace_id: str = WS, user=W_EV, db=DB, ei: EvidenceIntelService = Ei):
    return await ei.sync_from_validation(await _scope(user, workspace_id, db), A(user), analysis_id, path_id)


@graph_router.get("/nodes/{element_id:path}/evidence")
@_guard
async def node_evidence(element_id: str, workspace_id: str = WS, analysis_id: Optional[str] = Query(None, max_length=64), user=R_EV, db=DB, ei: EvidenceIntelService = Ei):
    return await ei.element_evidence(await _scope(user, workspace_id, db), A(user), "node", element_id, analysis_id)


@graph_router.get("/edges/{element_id:path}/evidence")
@_guard
async def edge_evidence(element_id: str, workspace_id: str = WS, analysis_id: Optional[str] = Query(None, max_length=64), user=R_EV, db=DB, ei: EvidenceIntelService = Ei):
    return await ei.element_evidence(await _scope(user, workspace_id, db), A(user), "edge", element_id.replace("~", "#"), analysis_id)


@graph_router.get("/assets/{asset_id}/impact")
@_guard
async def asset_impact(asset_id: str, workspace_id: str = WS, user=R_EV, db=DB, ei: EvidenceIntelService = Ei):
    return await ei.asset_impact(await _scope(user, workspace_id, db), asset_id)


# ====================================================================== campaign events + replay
@replay_router.get("/campaigns/{cid}/events")
@_guard
async def campaign_events(cid: str, workspace_id: str = WS, actor: Optional[str] = None, source: Optional[Literal["campaign", "validation", "operations"]] = None, event_type: Optional[str] = Query(None, max_length=64),
                          asset_id: Optional[str] = Query(None, max_length=128), finding_id: Optional[str] = Query(None, max_length=128), plan_id: Optional[str] = Query(None, max_length=128),
                          limit: int = Query(200, ge=1, le=500), offset: int = OFF, user=R_CAMP, db=DB, ei: EvidenceIntelService = Ei):
    return await ei.list_events(await _scope(user, workspace_id, db), A(user), cid, _filters(actor=actor, source=source, event_type=event_type, asset_id=asset_id, finding_id=finding_id, plan_id=plan_id), limit, offset)


@replay_router.post("/campaigns/{cid}/replay", status_code=201)
@_guard
async def start_replay(cid: str, body: ReplayBody, workspace_id: str = WS, user=R_CAMP, db=DB, ei: EvidenceIntelService = Ei):
    return await ei.start_replay(await _scope(user, workspace_id, db), A(user), cid, {k: v for k, v in body.filters.items() if k in FILTER_KEYS}, body.from_checkpoint)


@replay_router.get("/campaigns/{cid}/consistency")
@_guard
async def consistency(cid: str, workspace_id: str = WS, user=R_CAMP, db=DB, ei: EvidenceIntelService = Ei):
    return await ei.journal_consistency(await _scope(user, workspace_id, db), A(user), cid)


@replay_router.get("/campaigns/{cid}/snapshots")
@_guard
async def snapshots(cid: str, workspace_id: str = WS, user=R_CAMP, db=DB, ei: EvidenceIntelService = Ei):
    return {"items": await ei.list_snapshots(await _scope(user, workspace_id, db), A(user), cid)}


@replay_router.post("/campaigns/{cid}/snapshots", status_code=201)
@_guard
async def make_snapshot(cid: str, body: SnapshotBody, workspace_id: str = WS, user=A_EV, db=DB, ei: EvidenceIntelService = Ei):
    return await ei.create_snapshot(await _scope(user, workspace_id, db), A(user), cid, body.position)


@replay_router.get("/replays/{rid}")
@_guard
async def get_replay(rid: str, workspace_id: str = WS, user=R_CAMP, db=DB, ei: EvidenceIntelService = Ei):
    return await ei.get_replay(await _scope(user, workspace_id, db), A(user), rid)


@replay_router.get("/replays/{rid}/timeline")
@_guard
async def replay_timeline(rid: str, workspace_id: str = WS, actor: Optional[str] = None, source: Optional[Literal["campaign", "validation", "operations"]] = None, event_type: Optional[str] = Query(None, max_length=64),
                          asset_id: Optional[str] = Query(None, max_length=128), finding_id: Optional[str] = Query(None, max_length=128), plan_id: Optional[str] = Query(None, max_length=128),
                          limit: int = Query(200, ge=1, le=500), offset: int = OFF, user=R_CAMP, db=DB, ei: EvidenceIntelService = Ei):
    return await ei.replay_timeline(await _scope(user, workspace_id, db), A(user), rid, _filters(actor=actor, source=source, event_type=event_type, asset_id=asset_id, finding_id=finding_id, plan_id=plan_id), limit, offset)


@replay_router.get("/replays/{rid}/state")
@_guard
async def replay_state(rid: str, workspace_id: str = WS, position: Optional[int] = Query(None, ge=0), user=R_CAMP, db=DB, ei: EvidenceIntelService = Ei):
    return await ei.replay_state(await _scope(user, workspace_id, db), A(user), rid, position)


@replay_router.post("/replays/{rid}/move")
@_guard
async def replay_move(rid: str, body: MoveBody, workspace_id: str = WS, user=R_CAMP, db=DB, ei: EvidenceIntelService = Ei):
    return await ei.replay_move(await _scope(user, workspace_id, db), A(user), rid, body.step, body.position, body.timestamp, body.event_id, body.checkpoint)


@replay_router.post("/replays/{rid}/compare")
@_guard
async def replay_compare(rid: str, body: CompareBody, workspace_id: str = WS, user=R_CAMP, db=DB, ei: EvidenceIntelService = Ei):
    return await ei.replay_compare(await _scope(user, workspace_id, db), A(user), rid, body.position_a, body.position_b)
