"""Phase 5 API.

  /api/v1/agents/*                 fleet inventory, enrollment, policies, capabilities, diagnostics, updates, revocation, monitoring (operator API; RBAC agents:read|operate|admin)
  /api/v1/agent-fleet/gateway/*    what an ENROLLED agent calls: signed sync, task cancellation poll, release artifact download (authentication = request signature with the agent's certificate key,
                                   re-checked against governance state on every call; the TLS terminator should additionally require a client certificate)

Fleet read/enrollment/revocation delegate to the Phase 4B service (no duplicate identity data). Nothing here accepts a command, script or path from an operator or an agent."""
import base64
import functools
from typing import Any, Dict, List, Literal, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from pydantic import BaseModel, Field

from siorf.api.auth.dependencies import require_permission
from siorf.api.auth.rbac import Permission
from siorf.api.routers.campaigns import A, Corr, DB, WS, _scope, rate_gate
from siorf.api.routers.redteam_ops import EnrollmentBody, ReasonBody, _gw_limit, _ip
from siorf.agentfleet.service import FleetService, fleet_for
from siorf.billing.entitlements import require_entitlement
from siorf.campaigns import chain
from siorf.intelligence.errors import IntelligenceError
from siorf.redteam_ops.service import OpsService, ops_for

R_AG, A_AG, O_AG = (Depends(require_permission(p)) for p in (Permission.AGENTS_READ, Permission.AGENTS_ADMIN, Permission.AGENTS_OPERATE))
router = APIRouter(prefix="/api/v1/agents", tags=["agent-fleet"], dependencies=[Depends(rate_gate)])
gateway = APIRouter(prefix="/api/v1/agent-fleet/gateway", tags=["agent-fleet-gateway"])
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


async def get_fleet(db=DB) -> FleetService:
    return fleet_for(db, ops_for(db))


Fl = Depends(get_fleet)


class PublisherBody(BaseModel):
    name: str = Field(..., min_length=1, max_length=100)
    purpose: Literal["capability", "release"]
    public_key_pem: str = Field(..., min_length=50, max_length=2000)


class CapabilityBody(BaseModel):
    manifest: Dict[str, Any]
    signature: str = Field(..., min_length=20, max_length=500)
    publisher: str = Field(..., min_length=1, max_length=100)


class CapRevokeBody(BaseModel):
    capability_id: str = Field(..., max_length=64)
    version: Optional[str] = Field(None, max_length=20)
    reason: str = Field(..., min_length=1, max_length=500)


class PolicyBody(BaseModel):
    campaign_id: str = Field(..., max_length=64)
    name: str = Field(..., min_length=1, max_length=100)
    body: Dict[str, Any]
    valid_days: int = Field(30, ge=1, le=90)


class PolicyVersionBody(BaseModel):
    body: Dict[str, Any]
    valid_days: int = Field(30, ge=1, le=90)


class AssignBody(BaseModel):
    version: Optional[int] = Field(None, ge=1)
    agent_id: Optional[str] = Field(None, max_length=64)


class DiagBody(BaseModel):
    agent_id: str = Field(..., max_length=64)
    capability_id: str = Field(..., max_length=64)
    version: Optional[str] = Field(None, max_length=20)
    params: Dict[str, Any] = Field(default_factory=dict)
    ttl_seconds: int = Field(600, ge=30, le=3600)


class ReleaseBody(BaseModel):
    version: str = Field(..., max_length=20)
    channel: Literal["stable", "canary"]
    platform: Literal["linux", "windows", "container"]
    artifact_b64: str = Field(..., min_length=4, max_length=72_000_000)
    signature: str = Field(..., min_length=20, max_length=500)
    publisher: str = Field(..., min_length=1, max_length=100)
    min_agent_version: Optional[str] = Field(None, max_length=20)


class DeploymentBody(BaseModel):
    campaign_id: str = Field(..., max_length=64)
    name: Optional[str] = Field(None, max_length=100)
    stages: Optional[List[int]] = Field(None, max_length=5)


# ====================================================================== monitoring (static paths first)
@router.get("/overview")
@_guard
async def overview(workspace_id: str = WS, user=R_AG, db=DB, fl: FleetService = Fl):
    return await fl.overview(await _scope(user, workspace_id, db), A(user))


@router.get("/health/summary")
@_guard
async def health_summary(workspace_id: str = WS, user=R_AG, db=DB, fl: FleetService = Fl):
    return await fl.health_summary(await _scope(user, workspace_id, db), A(user))


@router.get("/audit")
@_guard
async def audit(workspace_id: str = WS, event_type: Optional[str] = Query(None, max_length=64), agent_id: Optional[str] = Query(None, max_length=64), limit: int = Query(100, ge=1, le=500), offset: int = OFF,
                user=R_AG, db=DB, fl: FleetService = Fl):
    return await fl.fleet_audit(await _scope(user, workspace_id, db), A(user), event_type, agent_id, limit, offset)


@router.get("/audit/verify")
@_guard
async def audit_verify(workspace_id: str = WS, user=R_AG, db=DB, ops: OpsService = Depends(lambda db=DB: ops_for(db))):
    return await ops.verify_audit(await _scope(user, workspace_id, db), A(user))


# ====================================================================== enrollment (4B)
@router.post("/enrollment/requests", status_code=201)
@_guard
async def create_enrollment(body: EnrollmentBody, workspace_id: str = WS, user=O_AG, db=DB, ops: OpsService = Depends(lambda db=DB: ops_for(db)), corr: str = Corr, response: Response = None):
    response.headers["Cache-Control"] = "no-store"
    return await ops.create_enrollment(await _scope(user, workspace_id, db), A(user), body.campaign_id, body.controller_id, body.asset_id, body.agent_name, body.endpoint_id, body.ttl_seconds, corr)


@router.get("/enrollment/requests")
@_guard
async def list_enrollments(workspace_id: str = WS, status: Optional[str] = None, campaign_id: Optional[str] = None, q: Optional[str] = Query(None, max_length=100), limit: int = PAGE, offset: int = OFF,
                           user=R_AG, db=DB, ops: OpsService = Depends(lambda db=DB: ops_for(db))):
    return await ops.list_enrollments(await _scope(user, workspace_id, db), A(user), status, campaign_id, q, limit, offset)


@router.post("/enrollment/requests/{eid}/revoke")
@_guard
async def revoke_enrollment(eid: str, body: ReasonBody, workspace_id: str = WS, user=A_AG, db=DB, ops: OpsService = Depends(lambda db=DB: ops_for(db)), corr: str = Corr):
    return await ops.revoke(await _scope(user, workspace_id, db), A(user), "enrollment", eid, body.reason, corr)


# ====================================================================== trusted publishers + capabilities
@router.get("/publishers")
@_guard
async def publishers(workspace_id: str = WS, user=R_AG, db=DB, fl: FleetService = Fl):
    return {"items": await fl.list_publishers(await _scope(user, workspace_id, db))}


@router.post("/publishers", status_code=201)
@_guard
async def add_publisher(body: PublisherBody, workspace_id: str = WS, user=A_AG, db=DB, fl: FleetService = Fl):
    return await fl.add_publisher(await _scope(user, workspace_id, db), A(user), body.name, body.purpose, body.public_key_pem)


@router.post("/publishers/{pid}/revoke")
@_guard
async def revoke_publisher(pid: str, body: ReasonBody, workspace_id: str = WS, user=A_AG, db=DB, fl: FleetService = Fl):
    return await fl.revoke_publisher(await _scope(user, workspace_id, db), A(user), pid, body.reason)


@router.get("/capabilities")
@_guard
async def capabilities(workspace_id: str = WS, status: Optional[str] = None, category: Optional[str] = None, platform: Optional[str] = None, user=R_AG, db=DB, fl: FleetService = Fl):
    return await fl.list_capabilities(await _scope(user, workspace_id, db), status, category, platform)


@router.post("/capabilities", status_code=201)
@_guard
async def register_capability(body: CapabilityBody, workspace_id: str = WS, user=A_AG, db=DB, fl: FleetService = Fl):
    return await fl.register_capability(await _scope(user, workspace_id, db), A(user), body.manifest, body.signature, body.publisher)


@router.post("/capabilities/revoke")
@_guard
async def revoke_capability(body: CapRevokeBody, workspace_id: str = WS, user=A_AG, db=DB, fl: FleetService = Fl):
    return await fl.revoke_capability(await _scope(user, workspace_id, db), A(user), body.capability_id, body.version, body.reason)


# ====================================================================== policies
@router.get("/policies")
@_guard
async def policies(workspace_id: str = WS, status: Optional[str] = None, campaign_id: Optional[str] = None, limit: int = PAGE, offset: int = OFF, user=R_AG, db=DB, fl: FleetService = Fl):
    return await fl.list_policies(await _scope(user, workspace_id, db), A(user), status, campaign_id, limit, offset)


@router.post("/policies", status_code=201)
@_guard
async def create_policy(body: PolicyBody, workspace_id: str = WS, user=A_AG, db=DB, fl: FleetService = Fl, corr: str = Corr):
    return await fl.create_policy(await _scope(user, workspace_id, db), A(user), body.campaign_id, body.name, body.body, body.valid_days, corr)


@router.get("/policies/{pid}")
@_guard
async def get_policy(pid: str, workspace_id: str = WS, user=R_AG, db=DB, fl: FleetService = Fl):
    return await fl.get_policy(await _scope(user, workspace_id, db), A(user), pid)


@router.post("/policies/{pid}/versions", status_code=201)
@_guard
async def new_policy_version(pid: str, body: PolicyVersionBody, workspace_id: str = WS, user=A_AG, db=DB, fl: FleetService = Fl, corr: str = Corr):
    return await fl.new_policy_version(await _scope(user, workspace_id, db), A(user), pid, body.body, body.valid_days, corr)


@router.post("/policies/{pid}/assign")
@_guard
async def assign_policy(pid: str, body: AssignBody, workspace_id: str = WS, user=A_AG, db=DB, fl: FleetService = Fl, corr: str = Corr):
    return await fl.assign_policy(await _scope(user, workspace_id, db), A(user), pid, body.version, body.agent_id, corr)


@router.post("/policies/{pid}/revoke")
@_guard
async def revoke_policy(pid: str, body: ReasonBody, workspace_id: str = WS, user=A_AG, db=DB, fl: FleetService = Fl, corr: str = Corr):
    return await fl.revoke_policy(await _scope(user, workspace_id, db), A(user), pid, body.reason, corr)


# ====================================================================== diagnostics
@router.get("/diagnostics")
@_guard
async def diagnostics(workspace_id: str = WS, status: Optional[str] = None, agent_id: Optional[str] = None, campaign_id: Optional[str] = None, capability_id: Optional[str] = None,
                      limit: int = PAGE, offset: int = OFF, user=R_AG, db=DB, fl: FleetService = Fl):
    return await fl.list_tasks(await _scope(user, workspace_id, db), A(user), status, agent_id, campaign_id, capability_id, limit, offset)


@router.post("/diagnostics", status_code=201, dependencies=[Depends(require_entitlement("agent_task", charge=False))])
@_guard
async def create_diagnostic(body: DiagBody, workspace_id: str = WS, user=O_AG, db=DB, fl: FleetService = Fl, corr: str = Corr):
    return await fl.create_task(await _scope(user, workspace_id, db), A(user), body.agent_id, body.capability_id, body.params, body.version, body.ttl_seconds, corr)


@router.get("/diagnostics/{tid}")
@_guard
async def get_diagnostic(tid: str, workspace_id: str = WS, user=R_AG, db=DB, fl: FleetService = Fl):
    return await fl.get_task(await _scope(user, workspace_id, db), A(user), tid)


@router.post("/diagnostics/{tid}/cancel")
@_guard
async def cancel_diagnostic(tid: str, body: ReasonBody, workspace_id: str = WS, user=O_AG, db=DB, fl: FleetService = Fl, corr: str = Corr):
    return await fl.cancel_task(await _scope(user, workspace_id, db), A(user), tid, body.reason, corr)


# ====================================================================== updates
@router.get("/updates")
@_guard
async def updates(workspace_id: str = WS, status: Optional[str] = None, platform: Optional[str] = None, channel: Optional[str] = None, limit: int = PAGE, offset: int = OFF, user=R_AG, db=DB, fl: FleetService = Fl):
    ws = await _scope(user, workspace_id, db)
    return {"releases": await fl.list_releases(ws, status, platform, channel, limit, offset), "deployments": await fl.list_deployments(ws, A(user), None, 50, 0)}


@router.post("/updates", status_code=201)
@_guard
async def register_release(body: ReleaseBody, workspace_id: str = WS, user=A_AG, db=DB, fl: FleetService = Fl, corr: str = Corr):
    try:
        data = base64.b64decode(body.artifact_b64, validate=True)
    except Exception:
        raise HTTPException(status_code=422, detail="artifact_b64 is not valid base64")
    return await fl.register_release(await _scope(user, workspace_id, db), A(user), body.version, body.channel, body.platform, data, body.signature, body.publisher, body.min_agent_version, corr)


@router.get("/updates/{rid}")
@_guard
async def get_release(rid: str, workspace_id: str = WS, user=R_AG, db=DB, fl: FleetService = Fl):
    return await fl.get_release(await _scope(user, workspace_id, db), rid)


@router.post("/updates/{rid}/revoke")
@_guard
async def revoke_release(rid: str, body: ReasonBody, workspace_id: str = WS, user=A_AG, db=DB, fl: FleetService = Fl):
    return await fl.revoke_release(await _scope(user, workspace_id, db), A(user), rid, body.reason)


@router.post("/updates/{rid}/deployments", status_code=201)
@_guard
async def create_deployment(rid: str, body: DeploymentBody, workspace_id: str = WS, user=A_AG, db=DB, fl: FleetService = Fl, corr: str = Corr):
    return await fl.create_deployment(await _scope(user, workspace_id, db), A(user), rid, body.campaign_id, body.name or "", body.stages, corr)


@router.get("/deployments")
@_guard
async def deployments(workspace_id: str = WS, status: Optional[str] = None, limit: int = PAGE, offset: int = OFF, user=R_AG, db=DB, fl: FleetService = Fl):
    return await fl.list_deployments(await _scope(user, workspace_id, db), A(user), status, limit, offset)


@router.get("/deployments/{did}")
@_guard
async def get_deployment(did: str, workspace_id: str = WS, user=R_AG, db=DB, fl: FleetService = Fl):
    return await fl.get_deployment(await _scope(user, workspace_id, db), A(user), did)


@router.post("/deployments/{did}/{action}")
@_guard
async def deployment_action(did: str, action: Literal["promote", "pause", "resume", "rollback"], body: ReasonBody, workspace_id: str = WS, user=A_AG, db=DB, fl: FleetService = Fl, corr: str = Corr):
    return await fl.deployment_action(await _scope(user, workspace_id, db), A(user), did, action, body.reason, corr)


# ====================================================================== fleet (static-prefixed routes above; /{aid} last)
@router.get("")
@_guard
async def list_agents(workspace_id: str = WS, q: Optional[str] = Query(None, max_length=100), campaign_id: Optional[str] = None, asset_id: Optional[str] = None, controller_id: Optional[str] = None,
                      status: Optional[str] = None, health: Optional[str] = None, operating_system: Optional[str] = None, version: Optional[str] = None,
                      sort: Literal["registered_at", "last_seen_at", "agent_name", "enrollment_status", "expiration_time"] = "registered_at", order: Literal["asc", "desc"] = "desc",
                      limit: int = PAGE, offset: int = OFF, user=R_AG, db=DB, fl: FleetService = Fl):
    return await fl.list_fleet(await _scope(user, workspace_id, db), A(user), q=q, campaign_id=campaign_id, asset_id=asset_id, controller_id=controller_id, status=status, health=health,
                               operating_system=operating_system, version=version, sort=sort, order=order, limit=limit, offset=offset)


@router.get("/{aid}")
@_guard
async def get_agent(aid: str, workspace_id: str = WS, user=R_AG, db=DB, fl: FleetService = Fl):
    return await fl.agent_detail(await _scope(user, workspace_id, db), A(user), aid)


@router.get("/{aid}/health")
@_guard
async def agent_health(aid: str, workspace_id: str = WS, limit: int = Query(100, ge=1, le=500), user=R_AG, db=DB, ops: OpsService = Depends(lambda db=DB: ops_for(db))):
    return await ops.agent_health(await _scope(user, workspace_id, db), A(user), aid, limit)


@router.get("/{aid}/inventory")
@_guard
async def agent_inventory(aid: str, workspace_id: str = WS, user=R_AG, db=DB, fl: FleetService = Fl):
    return await fl.agent_inventory(await _scope(user, workspace_id, db), A(user), aid)


@router.get("/{aid}/relevant-intelligence", dependencies=[Depends(require_permission(Permission.INTELLIGENCE_READ))])
@_guard
async def agent_intelligence(aid: str, workspace_id: str = WS, limit: int = PAGE, offset: int = OFF,
                             user=R_AG, db=DB, ops: OpsService = Depends(lambda db=DB: ops_for(db))):
    ws = await _scope(user, workspace_id, db)
    agent = await ops.get_agent(ws, A(user), aid)
    rows = await db.fetchall(
        """SELECT f.finding_id, f.title, f.severity, f.verification_status, f.last_seen, r.ref_value AS cve_id
           FROM ic_findings f
           JOIN ic_finding_refs r ON r.finding_id=f.finding_id AND r.workspace_id=f.workspace_id
           WHERE f.workspace_id=? AND f.asset_id=? AND r.ref_type='CVE'
           ORDER BY f.last_seen DESC, f.finding_id, r.ref_value
           LIMIT ? OFFSET ?""",
        (ws, agent["asset_id"], limit + 1, offset),
    )
    return {"items": rows[:limit], "has_more": len(rows) > limit, "basis": "registered_asset_findings"}


@router.get("/{aid}/sessions")
@_guard
async def agent_sessions(aid: str, workspace_id: str = WS, limit: int = PAGE, offset: int = OFF, user=R_AG, db=DB, ops: OpsService = Depends(lambda db=DB: ops_for(db))):
    ws = await _scope(user, workspace_id, db)
    await ops.get_agent(ws, A(user), aid)
    return await ops.list_sessions(ws, A(user), agent_id=aid, limit=limit, offset=offset)


@router.get("/{aid}/compatible-validations")
@_guard
async def compatible_validations(aid: str, workspace_id: str = WS, user=O_AG, db=DB, fl: FleetService = Fl):
    return await fl.local_diagnostic_compatibility(await _scope(user, workspace_id, db), A(user), aid)


@router.post("/{aid}/revoke")
@_guard
async def revoke_agent(aid: str, body: ReasonBody, workspace_id: str = WS, user=A_AG, db=DB, fl: FleetService = Fl, corr: str = Corr):
    return await fl.revoke_agent(await _scope(user, workspace_id, db), A(user), aid, body.reason, corr)


# ====================================================================== agent gateway
async def _auth(request: Request, fl: FleetService, method: str):
    ip = _ip(request)
    agent_id = request.headers.get("x-agent-id", "")
    _gw_limit("fs:" + ip, 600)
    _gw_limit("fsa:" + agent_id, 60)
    body = await request.body()
    try:
        a, cert = await fl.authenticate(agent_id, request.headers.get("x-agent-ts"), request.headers.get("x-agent-sig", ""), method, request.url.path, body, ip)
    except IntelligenceError as exc:
        raise HTTPException(status_code=exc.status_code, detail="request rejected")
    return a, cert, body, ip


@gateway.post("/sync")
async def gw_sync(request: Request, response: Response, db=DB, fl: FleetService = Fl):
    import json
    a, cert, body, ip = await _auth(request, fl, "POST")
    response.headers["Cache-Control"] = "no-store"
    try:
        doc = json.loads(body or b"{}")
        if not isinstance(doc, dict):
            raise ValueError
    except ValueError:
        raise HTTPException(status_code=422, detail="body must be a JSON object")
    try:
        return await fl.sync(a, cert, doc, ip)
    except IntelligenceError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc))


@gateway.post("/cancellations")
async def gw_cancellations(request: Request, response: Response, db=DB, fl: FleetService = Fl):
    a, cert, body, ip = await _auth(request, fl, "POST")
    response.headers["Cache-Control"] = "no-store"
    rows = await fl.db.fetchall("SELECT task_id FROM af_tasks WHERE workspace_id=? AND agent_id=? AND status='cancel_requested'", (a["workspace_id"], a["agent_id"]))
    return {"cancel": [r["task_id"] for r in rows]}


@gateway.get("/releases/{release_id}/artifact")
async def gw_artifact(release_id: str, request: Request, db=DB, fl: FleetService = Fl):
    a, cert, body, ip = await _auth(request, fl, "GET")
    try:
        r = await fl.release_artifact_for(a["workspace_id"], a, release_id)
    except IntelligenceError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc))
    return Response(r["data"], media_type="application/octet-stream", headers={"X-Content-SHA256": r["sha256"], "Cache-Control": "no-store"})
