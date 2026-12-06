"""Phase 4 API: campaign governance, evidence + chain of custody, replay, identity policy, agent administration, executive reports.

Every route: authenticate -> platform permission (RBAC) -> workspace membership (`workspace_id` required, tenant isolation) -> service, which applies campaign-level RBAC,
state checks (suspended/expired campaigns are refused) and scopes every statement by workspace. The agent gateway at the bottom is the only unauthenticated surface: it
accepts exactly two calls (enroll with a one-time token, signed heartbeat) and has NO endpoint that returns work to an agent."""
from typing import Any, Dict, List, Literal, Optional

import base64
import json
import os
import re
import time
import uuid
from collections import defaultdict, deque

from fastapi import APIRouter, Depends, File, Form, Header, HTTPException, Query, Request, Response, UploadFile
from pydantic import BaseModel, Field

from siorf.api.auth.dependencies import get_current_user_dependency, require_permission
from siorf.api.auth.rbac import Permission, enforce_workspace
from siorf.api.dependencies import get_database
from siorf.campaigns import chain
from siorf.campaigns.evidence import VALIDATION_FIXTURE_KIND, verify_bundle
from siorf.campaigns.governance import Actor
from siorf.campaigns.reporting import render_pdf
from siorf.campaigns.service import CampaignService, service_for
from siorf.intelligence.errors import IntelligenceError

_hits: Dict[str, deque] = defaultdict(deque)


def _limit(key: str, per_min: int) -> None:
    now, q = time.monotonic(), _hits[key]
    while q and now - q[0] > 60:
        q.popleft()
    if len(q) >= per_min:
        raise HTTPException(status_code=429, detail="rate limit reached", headers={"Retry-After": str(max(1, int(60 - (now - q[0]))))})
    q.append(now)


async def rate_gate(request: Request, user: Dict[str, Any] = Depends(get_current_user_dependency)) -> None:
    if request.method == "POST":
        _limit("u:" + str(user.get("user_id") or user.get("username")), int(os.getenv("CAMPAIGN_POSTS_PER_MIN", "120")))


router = APIRouter(prefix="/api/v1/campaigns", tags=["campaigns"], dependencies=[Depends(rate_gate)])
gateway = APIRouter(prefix="/api/v1/agent-gateway", tags=["agent-gateway"])
P = Permission
R_CAMP, W_CAMP, APPROVE = (Depends(require_permission(p)) for p in (P.CAMPAIGN_READ, P.CAMPAIGN_MANAGE, P.CAMPAIGN_APPROVE))
R_EV, W_EV, X_EV, A_EV = (Depends(require_permission(p)) for p in (P.EVIDENCE_READ, P.EVIDENCE_WRITE, P.EVIDENCE_EXPORT, P.EVIDENCE_ADMIN))
R_AG, A_AG, A_IDP = (Depends(require_permission(p)) for p in (P.AGENTS_READ, P.AGENTS_ADMIN, P.IDP_ADMIN))
WS = Query(..., min_length=1, max_length=128, description="Workspace (tenant) scope; membership is enforced")
DB = Depends(get_database)
_services: Dict[int, CampaignService] = {}


async def get_service(db=DB) -> CampaignService:
    s = _services.get(id(db))
    if s is None or s.db is not db:
        s = _services[id(db)] = service_for(db)           # the shared instance: it carries the ingest hooks (signed manifest at ingestion)
    return s


Svc = Depends(get_service)


def _guard(fn):
    async def inner(*a, **kw):
        try:
            return await fn(*a, **kw)
        except IntelligenceError as exc:
            raise HTTPException(status_code=exc.status_code, detail=str(exc))
        except chain.ChainConflict as exc:
            raise HTTPException(status_code=409, detail=str(exc))
    return inner


async def _scope(user: Dict[str, Any], workspace_id: str, db: Any) -> str:
    ws = await enforce_workspace(user, workspace_id, db)
    if not ws:
        raise HTTPException(status_code=422, detail="workspace_id is required")
    return ws


async def _member_scope(user: Dict[str, Any], workspace_id: str, db: Any, svc: CampaignService, cid: str) -> str:
    """Workspace membership plus read access to this one campaign."""
    ws = await _scope(user, workspace_id, db)
    await _guard(svc.require_member)(ws, cid, A(user))
    return ws


def corr_id(x_correlation_id: Optional[str] = Header(None)) -> str:
    if x_correlation_id and re.fullmatch(r"[A-Za-z0-9._:-]{8,128}", x_correlation_id):
        return x_correlation_id
    return str(uuid.uuid4())


Corr = Depends(corr_id)


def A(user: Dict[str, Any]) -> Actor:
    return Actor.from_user(user)


# ------------------------------------------------------------------ models
class CampaignBody(BaseModel):
    name: str = Field(..., min_length=1, max_length=200)
    objectives: List[str] = Field(..., min_length=1, max_length=50)
    description: Optional[str] = Field(None, max_length=2000)
    starts_at: Optional[float] = None
    expires_at: float


class ScopeItem(BaseModel):
    kind: Literal["include", "exclude"]
    target_type: Literal["domain", "url", "ip", "cidr", "asset"]
    value: str = Field(..., min_length=1, max_length=512)


class ScopeBody(BaseModel):
    add: List[ScopeItem] = Field(default_factory=list, max_length=200)
    remove: List[str] = Field(default_factory=list, max_length=200)
    justification: Optional[str] = Field(None, max_length=2000)


class RoeBody(BaseModel):
    rules: Dict[str, Any]


class MemberBody(BaseModel):
    user_id: str = Field(..., min_length=1, max_length=128)
    op_role: Literal["lead", "operator", "approver", "observer"]


class ReasonBody(BaseModel):
    reason: str = Field(..., min_length=1, max_length=2000)


class ExtendBody(BaseModel):
    expires_at: float
    justification: str = Field(..., min_length=1, max_length=2000)


class VoteBody(BaseModel):
    decision: Literal["approve", "reject"]
    comment: Optional[str] = Field(None, max_length=2000)


class TargetBody(BaseModel):
    target: str = Field(..., min_length=1, max_length=512)


class EventBody(BaseModel):
    type: str = Field(..., max_length=64)
    payload: Dict[str, Any] = Field(default_factory=dict)


class LinkBody(BaseModel):
    entity_kind: Literal["finding", "campaign"]
    entity_id: str = Field(..., min_length=1, max_length=128)


class RetentionBody(BaseModel):
    retain_until: float
    reason: str = Field(..., min_length=1, max_length=1000)


class TransferBody(BaseModel):
    to_party: str = Field(..., min_length=1, max_length=200)
    reason: str = Field(..., min_length=1, max_length=1000)


class HoldBody(BaseModel):
    reason: str = Field(..., min_length=1, max_length=1000)
    artifact_id: Optional[str] = Field(None, max_length=64)
    campaign_id: Optional[str] = Field(None, max_length=64)


class ExportBody(BaseModel):
    campaign_id: Optional[str] = Field(None, max_length=64)
    artifact_ids: Optional[List[str]] = Field(None, max_length=500)
    include_content: bool = True


class PolicyBody(BaseModel):
    require_mfa: bool = False
    mfa_amr: Optional[List[str]] = Field(None, max_length=20)
    mfa_acr: Optional[List[str]] = Field(None, max_length=20)
    groups_claim: str = Field("groups", min_length=1, max_length=64)
    allow_admin_mapping: bool = False


class GroupMapBody(BaseModel):
    idp_group: str = Field(..., min_length=1, max_length=256)
    platform_role: Literal["viewer", "auditor", "operator", "admin"]
    workspace_id: Optional[str] = Field(None, max_length=128)
    workspace_role: Optional[Literal["viewer", "analyst", "admin", "owner", "member", "operator", "auditor"]] = None


class AgentBody(BaseModel):
    name: str = Field(..., min_length=1, max_length=100)
    ttl_seconds: int = Field(3600, ge=60, le=86400)


class EnrollBody(BaseModel):
    token: str = Field(..., min_length=10, max_length=200)
    csr_pem: str = Field(..., min_length=50, max_length=8000)
    hostname: Optional[str] = Field(None, max_length=255)
    platform: Optional[str] = Field(None, max_length=100)
    version: Optional[str] = Field(None, max_length=50)


class HeartbeatBody(BaseModel):
    agent_id: str = Field(..., min_length=1, max_length=64)
    ts: float
    report: Dict[str, Any] = Field(default_factory=dict)
    signature: str = Field(..., min_length=10, max_length=2000)


MAX_UPLOAD = int(os.getenv("EVIDENCE_MAX_BYTES", str(50 * 1024 * 1024)))


async def _read_upload(file: UploadFile) -> bytes:
    data = await file.read(MAX_UPLOAD + 1)
    if len(data) > MAX_UPLOAD:
        raise HTTPException(status_code=413, detail="evidence exceeds the maximum size")
    return data


def _safe_name(n: Optional[str]) -> str:
    return re.sub(r"[^\w.\- ]", "_", os.path.basename(n or "evidence"))[:255] or "evidence"


# ------------------------------------------------------------------ campaigns
@router.get("")
async def list_campaigns(workspace_id: str = WS, status: Optional[str] = None, user=R_CAMP, db=DB, svc: CampaignService = Svc):
    return {"items": await _guard(svc.list_campaigns)(await _scope(user, workspace_id, db), status)}


@router.post("", status_code=201)
async def create_campaign(body: CampaignBody, workspace_id: str = WS, user=W_CAMP, db=DB, svc: CampaignService = Svc, corr: str = Corr):
    return await _guard(svc.create_campaign)(await _scope(user, workspace_id, db), A(user), body.name, body.objectives, body.description, body.starts_at, body.expires_at, corr)


@router.post("/{cid}/scope")
async def change_scope(cid: str, body: ScopeBody, workspace_id: str = WS, user=W_CAMP, db=DB, svc: CampaignService = Svc, corr: str = Corr):
    return await _guard(svc.change_scope)(await _scope(user, workspace_id, db), A(user), cid, [i.model_dump() for i in body.add], body.remove, body.justification, corr)


@router.post("/{cid}/scope/check")
async def check_scope(cid: str, body: TargetBody, workspace_id: str = WS, user=R_CAMP, db=DB, svc: CampaignService = Svc, corr: str = Corr):
    ws = await _scope(user, workspace_id, db)
    a = A(user)
    record = False
    if not a.admin:                                   # only campaign members leave an audit entry; read-only users get the answer without writing to the log
        record = (await svc._op_role(ws, cid, a)) is not None
    return await _guard(svc.check_scope)(ws, a, cid, body.target, record, corr)


@router.post("/{cid}/roe")
async def propose_roe(cid: str, body: RoeBody, workspace_id: str = WS, user=W_CAMP, db=DB, svc: CampaignService = Svc, corr: str = Corr):
    return await _guard(svc.propose_roe)(await _scope(user, workspace_id, db), A(user), cid, body.rules, corr)


@router.post("/{cid}/members")
async def add_member(cid: str, body: MemberBody, workspace_id: str = WS, user=W_CAMP, db=DB, svc: CampaignService = Svc, corr: str = Corr):
    return await _guard(svc.add_member)(await _scope(user, workspace_id, db), A(user), cid, body.user_id, body.op_role, corr)


@router.delete("/{cid}/members/{user_id}")
async def remove_member(cid: str, user_id: str, workspace_id: str = WS, user=W_CAMP, db=DB, svc: CampaignService = Svc, corr: str = Corr):
    return await _guard(svc.remove_member)(await _scope(user, workspace_id, db), A(user), cid, user_id, corr)


@router.post("/{cid}/request-activation")
async def request_activation(cid: str, workspace_id: str = WS, user=W_CAMP, db=DB, svc: CampaignService = Svc, corr: str = Corr):
    return await _guard(svc.request_activation)(await _scope(user, workspace_id, db), A(user), cid, corr)


@router.post("/{cid}/activate")
async def activate(cid: str, workspace_id: str = WS, user=W_CAMP, db=DB, svc: CampaignService = Svc, corr: str = Corr):
    return await _guard(svc.activate)(await _scope(user, workspace_id, db), A(user), cid, corr)


@router.post("/{cid}/suspend")
async def suspend(cid: str, body: ReasonBody, workspace_id: str = WS, user=W_CAMP, db=DB, svc: CampaignService = Svc, corr: str = Corr):
    ws = await _scope(user, workspace_id, db)
    res = await _guard(svc.suspend)(ws, A(user), cid, body.reason, corr)
    # emergency stop must also stop work already running: pause this campaign's running scans right now (the maintenance loop repeats it as a safety net)
    try:
        from siorf.api.routers import scans as scans_router
        from siorf.campaigns.maintenance import pause_campaign_scans
        orch = getattr(getattr(scans_router, "scan_service", None), "orchestrator", None)
        res["scans_paused"] = await pause_campaign_scans(db, orch.pause_scan, ws, cid) if orch else []
    except Exception as exc:
        res["scans_paused"] = [{"error": f"{type(exc).__name__}: {exc}"[:200]}]
    return res


@router.post("/{cid}/request-resume")
async def request_resume(cid: str, body: ReasonBody, workspace_id: str = WS, user=W_CAMP, db=DB, svc: CampaignService = Svc, corr: str = Corr):
    return await _guard(svc.request_resume)(await _scope(user, workspace_id, db), A(user), cid, body.reason, corr)


@router.post("/{cid}/request-extension")
async def request_extension(cid: str, body: ExtendBody, workspace_id: str = WS, user=W_CAMP, db=DB, svc: CampaignService = Svc, corr: str = Corr):
    return await _guard(svc.request_extension)(await _scope(user, workspace_id, db), A(user), cid, body.expires_at, body.justification, corr)


@router.post("/{cid}/complete")
async def complete(cid: str, workspace_id: str = WS, user=W_CAMP, db=DB, svc: CampaignService = Svc, corr: str = Corr):
    return await _guard(svc.complete)(await _scope(user, workspace_id, db), A(user), cid, corr)


@router.post("/{cid}/cancel")
async def cancel(cid: str, body: ReasonBody, workspace_id: str = WS, user=W_CAMP, db=DB, svc: CampaignService = Svc, corr: str = Corr):
    return await _guard(svc.cancel)(await _scope(user, workspace_id, db), A(user), cid, body.reason, corr)


@router.post("/approvals/{approval_id}/vote")
async def vote(approval_id: str, body: VoteBody, workspace_id: str = WS, user=APPROVE, db=DB, svc: CampaignService = Svc, corr: str = Corr):
    return await _guard(svc.vote)(await _scope(user, workspace_id, db), A(user), approval_id, body.decision, body.comment, corr)


@router.post("/{cid}/events", status_code=201)
async def record_event(cid: str, body: EventBody, workspace_id: str = WS, user=W_CAMP, db=DB, svc: CampaignService = Svc, corr: str = Corr):
    return await _guard(svc.record_event)(await _scope(user, workspace_id, db), A(user), cid, body.type, body.payload, corr)


@router.post("/{cid}/findings/{finding_id}")
async def link_finding(cid: str, finding_id: str, workspace_id: str = WS, user=W_CAMP, db=DB, svc: CampaignService = Svc, corr: str = Corr):
    return await _guard(svc.link_finding)(await _scope(user, workspace_id, db), A(user), cid, finding_id, corr)


@router.get("/{cid}/audit-trail")
async def audit_trail(
    cid: str, workspace_id: str = WS,
    actor: Optional[str] = Query(None, min_length=1, max_length=128),
    event_type: Optional[str] = Query(None, min_length=1, max_length=80),
    correlation_id: Optional[str] = Query(None, min_length=1, max_length=128),
    after_seq: int = Query(0, ge=0),
    limit: Optional[int] = Query(None, ge=1, le=500),
    user=R_CAMP, db=DB, svc: CampaignService = Svc,
):
    """Filter recorded campaign events. Integrity describes the entire chain."""
    ws = await _scope(user, workspace_id, db)
    await _guard(svc.require_member)(ws, cid, A(user))
    _limit("audit:" + A(user).user_id, 60)
    return await _guard(svc.audit_trail)(
        ws, cid, actor=actor, event_type=event_type, correlation_id=correlation_id, after_seq=after_seq, limit=limit,
    )


@router.get("/{cid}/replay")
async def replay(cid: str, workspace_id: str = WS, until_seq: Optional[int] = Query(None, ge=0), until_ts: Optional[float] = None, user=R_CAMP, db=DB, svc: CampaignService = Svc):
    return await _guard(svc.replay)(await _member_scope(user, workspace_id, db, svc, cid), cid, until_seq, until_ts, True)


@router.get("/{cid}/snapshot")
async def snapshot(cid: str, workspace_id: str = WS, seq: Optional[int] = Query(None, ge=0), at: Optional[float] = None, user=R_CAMP, db=DB, svc: CampaignService = Svc):
    return await _guard(svc.snapshot)(await _member_scope(user, workspace_id, db, svc, cid), cid, seq, at)


@router.get("/{cid}/compare")
async def compare(cid: str, seq_a: int = Query(..., ge=0), seq_b: int = Query(..., ge=0), workspace_id: str = WS, user=R_CAMP, db=DB, svc: CampaignService = Svc):
    return await _guard(svc.compare)(await _member_scope(user, workspace_id, db, svc, cid), cid, seq_a, seq_b)


@router.get("/{cid}/report")
async def report(cid: str, workspace_id: str = WS, format: Literal["json", "pdf"] = "json", user=X_EV, db=DB, svc: CampaignService = Svc, corr: str = Corr):
    ws = await _scope(user, workspace_id, db)
    rep = await _guard(svc.executive_report)(ws, cid, A(user), corr)
    if format == "pdf":
        return Response(render_pdf(rep), media_type="application/pdf", headers={"Content-Disposition": f'attachment; filename="campaign-report-{cid[:8]}.pdf"', "X-Report-Digest": rep["digest_sha256"]})
    return rep


@router.get("/{cid}/reports")
async def list_reports(cid: str, workspace_id: str = WS, limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0), user=X_EV, db=DB, svc: CampaignService = Svc):
    """History of previously generated executive reports for this campaign (each one persisted exactly as produced, not recomputed)."""
    ws = await _scope(user, workspace_id, db)
    return await _guard(svc.list_reports)(ws, cid, A(user), limit, offset)


@router.get("/{cid}/reports/{report_id}")
async def get_stored_report(cid: str, report_id: str, workspace_id: str = WS, format: Literal["json", "pdf"] = "json", user=X_EV, db=DB, svc: CampaignService = Svc):
    ws = await _scope(user, workspace_id, db)
    rep = await _guard(svc.get_stored_report)(ws, cid, A(user), report_id)
    if format == "pdf":
        return Response(render_pdf(rep), media_type="application/pdf", headers={"Content-Disposition": f'attachment; filename="campaign-report-{report_id[:8]}.pdf"', "X-Report-Digest": rep["digest_sha256"]})
    return rep


# ------------------------------------------------------------------ evidence
@router.post("/evidence/upload", status_code=201)
async def upload_evidence(workspace_id: str = WS, file: UploadFile = File(...), name: Optional[str] = Form(None), kind: str = Form("other"), campaign_id: Optional[str] = Form(None),
                          finding_ids: str = Form(""), source: Optional[str] = Form(None), method: Optional[str] = Form(None), retain_days: Optional[float] = Form(None),
                          user=W_EV, db=DB, svc: CampaignService = Svc, corr: str = Corr):
    ws = await _scope(user, workspace_id, db)
    if kind == VALIDATION_FIXTURE_KIND:
        raise HTTPException(status_code=422, detail="Use the validation fixture generator")
    data = await _read_upload(file)
    fids = [f.strip() for f in finding_ids.split(",") if f.strip()][:100]
    return await _guard(svc.store_artifact)(ws, A(user), name or _safe_name(file.filename), kind, data, (file.content_type or "application/octet-stream").split(";")[0], campaign_id or None, fids,
                                            {"source": source, "method": method}, None, retain_days, corr)


@router.post("/evidence/{artifact_id}/versions", status_code=201)
async def add_version(artifact_id: str, workspace_id: str = WS, file: UploadFile = File(...), user=W_EV, db=DB, svc: CampaignService = Svc, corr: str = Corr):
    ws = await _scope(user, workspace_id, db)
    art = await _guard(svc.get_artifact)(ws, artifact_id)
    if art["kind"] == VALIDATION_FIXTURE_KIND:
        raise HTTPException(status_code=422, detail="Generate a new validation fixture")
    return await _guard(svc.store_artifact)(ws, A(user), art["name"], art["kind"], await _read_upload(file), (file.content_type or "application/octet-stream").split(";")[0], art["campaign_id"], None,
                                            None, artifact_id, None, corr)


@router.get("/evidence")
async def list_evidence(workspace_id: str = WS, campaign_id: Optional[str] = None, finding_id: Optional[str] = None, limit: int = Query(200, ge=1, le=1000), user=R_EV, db=DB, svc: CampaignService = Svc):
    return {"items": await _guard(svc.list_artifacts)(await _scope(user, workspace_id, db), campaign_id, finding_id, limit, A(user))}


@router.get("/evidence/{artifact_id}")
async def get_evidence(artifact_id: str, workspace_id: str = WS, user=R_EV, db=DB, svc: CampaignService = Svc):
    return await _guard(svc.get_artifact)(await _scope(user, workspace_id, db), artifact_id, A(user))


@router.get("/evidence/{artifact_id}/content")
async def evidence_content(artifact_id: str, workspace_id: str = WS, version: Optional[int] = Query(None, ge=1), user=R_EV, db=DB, svc: CampaignService = Svc, corr: str = Corr):
    r = await _guard(svc.read_artifact)(await _scope(user, workspace_id, db), A(user), artifact_id, version, corr)
    return Response(r["data"], media_type="application/octet-stream", headers={"Content-Disposition": f'attachment; filename="{_safe_name(r["name"])}"', "X-Content-SHA256": r["sha256"],
                                                                                "X-Content-Type-Options": "nosniff", "Cache-Control": "no-store"})


@router.post("/evidence/{artifact_id}/verify")
async def verify_evidence(artifact_id: str, workspace_id: str = WS, user=R_EV, db=DB, svc: CampaignService = Svc, corr: str = Corr):
    return await _guard(svc.verify_artifact)(await _scope(user, workspace_id, db), A(user), artifact_id, corr)


@router.post("/evidence/{artifact_id}/links")
async def link_evidence(artifact_id: str, body: LinkBody, workspace_id: str = WS, user=W_EV, db=DB, svc: CampaignService = Svc, corr: str = Corr):
    return await _guard(svc.link_artifact)(await _scope(user, workspace_id, db), A(user), artifact_id, body.entity_kind, body.entity_id, corr)


@router.post("/evidence/{artifact_id}/transfer")
async def transfer_evidence(artifact_id: str, body: TransferBody, workspace_id: str = WS, user=X_EV, db=DB, svc: CampaignService = Svc, corr: str = Corr):
    return await _guard(svc.transfer)(await _scope(user, workspace_id, db), A(user), artifact_id, body.to_party, body.reason, corr)


@router.post("/evidence/{artifact_id}/retention")
async def evidence_retention(artifact_id: str, body: RetentionBody, workspace_id: str = WS, user=A_EV, db=DB, svc: CampaignService = Svc, corr: str = Corr):
    return await _guard(svc.set_retention)(await _scope(user, workspace_id, db), A(user), artifact_id, body.retain_until, body.reason, corr)


@router.post("/evidence/{artifact_id}/delete-request")
async def evidence_delete(artifact_id: str, body: ReasonBody, workspace_id: str = WS, user=A_EV, db=DB, svc: CampaignService = Svc, corr: str = Corr):
    return await _guard(svc.request_deletion)(await _scope(user, workspace_id, db), A(user), artifact_id, body.reason, corr)


@router.post("/legal-holds", status_code=201)
async def place_hold(body: HoldBody, workspace_id: str = WS, user=A_EV, db=DB, svc: CampaignService = Svc, corr: str = Corr):
    return await _guard(svc.place_hold)(await _scope(user, workspace_id, db), A(user), body.reason, body.artifact_id, body.campaign_id, corr)


@router.post("/legal-holds/{hold_id}/release")
async def release_hold(hold_id: str, workspace_id: str = WS, user=A_EV, db=DB, svc: CampaignService = Svc, corr: str = Corr):
    return await _guard(svc.release_hold)(await _scope(user, workspace_id, db), A(user), hold_id, corr)


@router.get("/custody/trail")
async def custody(workspace_id: str = WS, artifact_id: Optional[str] = None, limit: int = Query(1000, ge=1, le=5000), user=R_EV, db=DB, svc: CampaignService = Svc):
    return await _guard(svc.custody_trail)(await _scope(user, workspace_id, db), artifact_id, limit, A(user))


@router.get("/custody/export")
async def custody_export(workspace_id: str = WS, artifact_id: Optional[str] = None, user=X_EV, db=DB, svc: CampaignService = Svc):
    ws = await _scope(user, workspace_id, db)
    t = await _guard(svc.custody_trail)(ws, artifact_id, 5000, A(user))
    doc = {"format": "anaveshak-custody-export/1", "workspace_id": ws, "artifact_id": artifact_id, "exported_at": time.time(), "exported_by": A(user).user_id, **t,
           "verification": "recompute entry_hash = sha256(prev_hash + '|' + canonical_json({scope:['workspace_id',ws],seq,f:{event_id,artifact_id,version,action,actor,occurred_at,correlation_id,sha256,detail}}))"}
    return Response(json.dumps(doc, indent=2, default=str), media_type="application/json", headers={"Content-Disposition": 'attachment; filename="custody-export.json"'})


@router.post("/evidence/export")
async def export_evidence(body: ExportBody, workspace_id: str = WS, user=X_EV, db=DB, svc: CampaignService = Svc, corr: str = Corr):
    out = await _guard(svc.export_bundle)(await _scope(user, workspace_id, db), A(user), body.campaign_id, body.artifact_ids, body.include_content, corr)
    if "zip" in out:
        return Response(out["zip"], media_type="application/zip", headers={"Content-Disposition": f'attachment; filename="evidence-{out["manifest"]["manifest_id"][:8]}.zip"',
                                                                            "X-Manifest-Id": out["manifest"]["manifest_id"], "X-Key-Id": out["key_id"]})
    return out


@router.post("/evidence/verify-bundle")
async def verify_uploaded_bundle(file: UploadFile = File(...), user=R_EV):
    try:
        return verify_bundle(await _read_upload(file))
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(status_code=422, detail="not a valid evidence bundle")


@router.get("/evidence-manifests")
async def manifests(workspace_id: str = WS, campaign_id: Optional[str] = None, user=R_EV, db=DB, svc: CampaignService = Svc):
    return {"items": await _guard(svc.manifests)(await _scope(user, workspace_id, db), campaign_id)}


@router.post("/integrity/run")
async def integrity_run(workspace_id: str = WS, user=A_EV, db=DB, svc: CampaignService = Svc, corr: str = Corr):
    return await _guard(svc.run_integrity_job)(await _scope(user, workspace_id, db), A(user), corr)


@router.get("/integrity/runs")
async def integrity_runs(workspace_id: str = WS, user=R_EV, db=DB, svc: CampaignService = Svc):
    return {"items": await _guard(svc.list_integrity_runs)(await _scope(user, workspace_id, db))}


@router.get("/storage/status")
async def storage_status(user=R_EV, svc: CampaignService = Svc):
    return svc.store.verify_bucket()


# ------------------------------------------------------------------ identity (platform-level, admin only)
@router.get("/identity/capabilities")
async def idp_capabilities(user=R_CAMP, svc: CampaignService = Svc):
    return svc.capabilities()


@router.get("/identity/policy")
async def get_policy(user=A_IDP, svc: CampaignService = Svc):
    return {"policy": await _guard(svc.get_policy)(), "group_maps": await _guard(svc.list_group_maps)()}


@router.put("/identity/policy")
async def put_policy(body: PolicyBody, user=A_IDP, svc: CampaignService = Svc):
    return await _guard(svc.set_policy)(A(user), body.require_mfa, body.mfa_amr, body.mfa_acr, body.groups_claim, body.allow_admin_mapping)


@router.put("/identity/group-maps")
async def put_group_map(body: GroupMapBody, user=A_IDP, svc: CampaignService = Svc):
    return await _guard(svc.set_group_map)(A(user), body.idp_group, body.platform_role, body.workspace_id, body.workspace_role)


@router.delete("/identity/group-maps")
async def delete_group_map(idp_group: str = Query(..., min_length=1, max_length=256), user=A_IDP, svc: CampaignService = Svc):
    return await _guard(svc.delete_group_map)(A(user), idp_group)


@router.post("/identity/users/{user_id}/revoke-sessions")
async def revoke_sessions(user_id: str, body: ReasonBody, user=A_IDP, svc: CampaignService = Svc):
    return await _guard(svc.revoke_user_sessions)(A(user), user_id, body.reason)


# ------------------------------------------------------------------ agent administration (no tasking)
@router.get("/agents")
async def list_agents(workspace_id: str = WS, user=R_AG, db=DB, svc: CampaignService = Svc):
    return {"items": await _guard(svc.list_agents)(await _scope(user, workspace_id, db))}


@router.post("/agents", status_code=201)
async def create_agent(body: AgentBody, workspace_id: str = WS, user=A_AG, db=DB, svc: CampaignService = Svc):
    return await _guard(svc.create_agent)(await _scope(user, workspace_id, db), A(user), body.name, body.ttl_seconds)


@router.get("/agents/revocation-list")
async def revocation_list(workspace_id: str = WS, user=R_AG, db=DB, svc: CampaignService = Svc):
    return {"items": await _guard(svc.revocation_list)(await _scope(user, workspace_id, db))}


@router.get("/agents/ca")
async def agent_ca(user=R_AG, svc: CampaignService = Svc):
    return {"ca_pem": svc.ca.pem}


@router.get("/agents/{agent_id}")
async def get_agent(agent_id: str, workspace_id: str = WS, user=R_AG, db=DB, svc: CampaignService = Svc):
    return await _guard(svc.get_agent)(await _scope(user, workspace_id, db), agent_id)


@router.post("/agents/{agent_id}/renewal-token")
async def renewal_token(agent_id: str, workspace_id: str = WS, user=A_AG, db=DB, svc: CampaignService = Svc):
    return await _guard(svc.issue_renewal_token)(await _scope(user, workspace_id, db), A(user), agent_id)


@router.post("/agents/{agent_id}/revoke")
async def revoke_agent(agent_id: str, body: ReasonBody, workspace_id: str = WS, user=A_AG, db=DB, svc: CampaignService = Svc):
    return await _guard(svc.revoke_agent)(await _scope(user, workspace_id, db), A(user), agent_id, body.reason)


@router.post("/agents/certificates/{serial}/revoke")
async def revoke_cert(serial: str, body: ReasonBody, workspace_id: str = WS, user=A_AG, db=DB, svc: CampaignService = Svc):
    return await _guard(svc.revoke_certificate)(await _scope(user, workspace_id, db), A(user), serial, body.reason)


# Registered LAST on purpose: a single-segment GET /{cid} would otherwise shadow /evidence, /agents, /evidence-manifests.
@router.get("/{cid}")
async def get_campaign(cid: str, workspace_id: str = WS, user=R_CAMP, db=DB, svc: CampaignService = Svc):
    return await _guard(svc.get_campaign)(await _member_scope(user, workspace_id, db, svc, cid), cid)


# ------------------------------------------------------------------ agent gateway (unauthenticated by design: token / proof-of-possession only)
def _ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


@gateway.post("/enroll")
async def gateway_enroll(body: EnrollBody, request: Request, db=DB, svc: CampaignService = Svc):
    _limit("enroll:" + _ip(request), int(os.getenv("AGENT_ENROLL_PER_MIN", "10")))
    return await _guard(svc.enroll)(body.token, body.csr_pem, body.hostname, body.platform, body.version, _ip(request))


@gateway.post("/heartbeat")
async def gateway_heartbeat(body: HeartbeatBody, request: Request, db=DB, svc: CampaignService = Svc):
    _limit("hb:" + _ip(request), int(os.getenv("AGENT_HEARTBEAT_PER_MIN", "120")))
    return await _guard(svc.heartbeat)(body.agent_id, body.ts, body.report, body.signature, _ip(request))
