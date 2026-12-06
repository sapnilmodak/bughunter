"""Phase 4B API: operations controller administration (/api/v1/redteam/*) and the agent gateway (/api/v1/redteam/gateway/*).

Every administrative route: authenticate -> platform permission (agents:read for reads, agents:operate for day-to-day changes inside campaigns you hold a role in, agents:admin for deactivation/revocation/trust anchors/certificate registration, and for queuing the privileged task types) -> workspace membership (`workspace_id` is required: tenant
isolation) -> service, which applies campaign RBAC (members only), campaign state (suspended/expired campaigns cannot enroll or open sessions or be tasked), tenant-scoped
queries, validation and writes a hash-chained audit event for every state change and refusal.

The gateway is the only unauthenticated surface. enroll (one-time token + CSR) and heartbeat (signed) are gated by the token/certificate scheme; heartbeat's response may
additionally carry due tasks queued by an operator (see redteam_ops/tasks.py), and task-result is gated by the same per-agent certificate signature as the heartbeat."""
from typing import Any, Dict, List, Literal, Optional

import functools
import time
from collections import defaultdict, deque

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from pydantic import BaseModel, Field

from siorf.api.auth.dependencies import get_current_user_dependency, require_permission
from siorf.api.auth.rbac import Permission
from siorf.api.routers.campaigns import A, Corr, DB, WS, _scope, rate_gate
from siorf.billing.entitlements import require_entitlement
from siorf.campaigns import chain
from siorf.intelligence.errors import IntelligenceError
from siorf.redteam_ops.netutil import client_ip
from siorf.redteam_ops.service import OpsService, ops_for

router = APIRouter(prefix="/api/v1/redteam", tags=["redteam-operations"], dependencies=[Depends(rate_gate)])
gateway = APIRouter(prefix="/api/v1/redteam/gateway", tags=["redteam-gateway"])
R_AG, A_AG, O_AG = (Depends(require_permission(p)) for p in (Permission.AGENTS_READ, Permission.AGENTS_ADMIN, Permission.AGENTS_OPERATE))
PAGE = Query(50, ge=1, le=500)
OFF = Query(0, ge=0, le=1_000_000)

_gw_hits: Dict[str, deque] = defaultdict(deque)


def _gw_limit(key: str, per_min: int) -> None:
    now, q = time.monotonic(), _gw_hits[key]
    while q and now - q[0] > 60:
        q.popleft()
    if len(q) >= per_min:
        raise HTTPException(status_code=429, detail="rate limit reached", headers={"Retry-After": "30"})
    q.append(now)
    if len(_gw_hits) > 10000:
        for k in [k for k, v in _gw_hits.items() if not v or now - v[-1] > 60][:5000]:
            _gw_hits.pop(k, None)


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


async def get_ops(db=DB) -> OpsService:
    return ops_for(db)


Ops = Depends(get_ops)


# ------------------------------------------------------------------ models
class ControllerBody(BaseModel):
    campaign_id: str = Field(..., min_length=1, max_length=64)
    controller_name: str = Field(..., min_length=1, max_length=100)
    controller_type: Literal["internal", "remote"]
    deployment_environment: Literal["production", "staging", "development", "lab"]
    version: Optional[str] = Field(None, max_length=50)
    endpoint_reference: Optional[str] = Field(None, max_length=512)
    certificate_reference: Optional[str] = Field(None, max_length=200)
    config: Dict[str, Any] = Field(default_factory=dict)


class ControllerPatch(BaseModel):
    controller_name: Optional[str] = Field(None, min_length=1, max_length=100)
    version: Optional[str] = Field(None, max_length=50)
    endpoint_reference: Optional[str] = Field(None, max_length=512)
    certificate_reference: Optional[str] = Field(None, max_length=200)
    config: Optional[Dict[str, Any]] = None
    expected_version: Optional[int] = Field(None, ge=1, description="optimistic lock: row_version you read")


class ReasonBody(BaseModel):
    reason: str = Field(..., min_length=1, max_length=500)


class MaintenanceBody(BaseModel):
    on: bool


class EndpointBody(BaseModel):
    controller_id: str = Field(..., min_length=1, max_length=64)
    endpoint_name: str = Field(..., min_length=1, max_length=100)
    protocol: Literal["https", "mtls"]
    hostname: str = Field(..., min_length=1, max_length=253)
    port: int = Field(..., ge=1, le=65535)
    certificate_reference: Optional[str] = Field(None, max_length=200)
    allowed_networks: List[str] = Field(default_factory=list, max_length=100)
    enrollment_policy: Dict[str, Any] = Field(default_factory=dict)
    connection_limit: int = Field(100, ge=1, le=10000)
    expires_at: Optional[float] = None


class EndpointPatch(BaseModel):
    allowed_networks: Optional[List[str]] = Field(None, max_length=100)
    enrollment_policy: Optional[Dict[str, Any]] = None
    connection_limit: Optional[int] = Field(None, ge=1, le=10000)
    certificate_reference: Optional[str] = Field(None, max_length=200)
    expires_at: Optional[float] = None
    expected_version: Optional[int] = Field(None, ge=1)


class EnrollmentBody(BaseModel):
    campaign_id: str = Field(..., min_length=1, max_length=64)
    controller_id: str = Field(..., min_length=1, max_length=64)
    endpoint_id: Optional[str] = Field(None, max_length=64)
    asset_id: str = Field(..., min_length=1, max_length=128)
    agent_name: str = Field(..., min_length=1, max_length=100)
    ttl_seconds: int = Field(3600, ge=60, le=86400)


class RotateBody(BaseModel):
    ttl_seconds: int = Field(3600, ge=60, le=86400)


class PayloadBody(BaseModel):
    campaign_id: str = Field(..., min_length=1, max_length=64)
    controller_id: str = Field(..., min_length=1, max_length=64)
    endpoint_id: Optional[str] = Field(None, max_length=64)
    asset_id: str = Field(..., min_length=1, max_length=128)
    agent_name: str = Field(..., min_length=1, max_length=100)
    ttl_seconds: int = Field(3600, ge=60, le=86400)


class CertBody(BaseModel):
    purpose: Literal["controller", "endpoint", "agent_client", "other"]
    pem: str = Field(..., min_length=50, max_length=20000, description="PUBLIC certificate only; private keys are rejected")
    bound_to_kind: Optional[Literal["controller", "endpoint", "agent"]] = None
    bound_to_id: Optional[str] = Field(None, max_length=64)
    key_reference: Optional[str] = Field(None, max_length=200, description="opaque secret-store reference, never key material")


class AnchorBody(BaseModel):
    name: str = Field(..., min_length=1, max_length=100)
    pem: str = Field(..., min_length=50, max_length=20000)


class ChainBody(BaseModel):
    pem: str = Field(..., min_length=50, max_length=20000)
    purpose: Literal["client", "server"] = "client"


class GwEnrollBody(BaseModel):
    token: str = Field(..., min_length=10, max_length=200)
    csr_pem: str = Field(..., min_length=50, max_length=8000)
    hostname: Optional[str] = Field(None, max_length=255)
    platform: Optional[str] = Field(None, max_length=100)
    architecture: Optional[str] = Field(None, max_length=50)
    version: Optional[str] = Field(None, max_length=50)


class GwHeartbeatBody(BaseModel):
    agent_id: str = Field(..., min_length=1, max_length=64)
    ts: float
    report: Dict[str, Any] = Field(default_factory=dict)
    signature: str = Field(..., min_length=10, max_length=2000)


class TaskBody(BaseModel):
    command_type: Literal["shell_exec", "file_download", "file_upload", "sysinfo", "custom"]
    command: Optional[str] = Field(None, max_length=4000)
    parameters: Dict[str, Any] = Field(default_factory=dict)
    ttl_seconds: int = Field(3600, ge=60, le=86400)


class GwTaskResultBody(BaseModel):
    agent_id: str = Field(..., min_length=1, max_length=64)
    task_id: str = Field(..., min_length=1, max_length=64)
    status: Literal["COMPLETED", "FAILED"]
    result: Dict[str, Any] = Field(default_factory=dict)
    signature: str = Field(..., min_length=10, max_length=2000)


# ------------------------------------------------------------------ controllers
@router.post("/controllers", status_code=201)
@_guard
async def register_controller(body: ControllerBody, workspace_id: str = WS, user=O_AG, db=DB, ops: OpsService = Ops, corr: str = Corr):
    return await ops.register_controller(await _scope(user, workspace_id, db), A(user), body.campaign_id, body.controller_name, body.controller_type, body.deployment_environment,
                                         body.version, body.endpoint_reference, body.certificate_reference, body.config, corr)


@router.get("/controllers")
@_guard
async def list_controllers(workspace_id: str = WS, q: Optional[str] = Query(None, max_length=100), status: Optional[str] = None, campaign_id: Optional[str] = None,
                           health: Optional[str] = None, limit: int = PAGE, offset: int = OFF, user=R_AG, db=DB, ops: OpsService = Ops):
    return await ops.list_controllers(await _scope(user, workspace_id, db), A(user), q, status, campaign_id, health, limit, offset)


@router.get("/controllers/{cid}")
@_guard
async def get_controller(cid: str, workspace_id: str = WS, user=R_AG, db=DB, ops: OpsService = Ops):
    return await ops.get_controller(await _scope(user, workspace_id, db), A(user), cid)


@router.patch("/controllers/{cid}")
@_guard
async def update_controller(cid: str, body: ControllerPatch, workspace_id: str = WS, user=O_AG, db=DB, ops: OpsService = Ops, corr: str = Corr):
    patch = body.model_dump(exclude_unset=True)
    expected = patch.pop("expected_version", None)
    return await ops.update_controller(await _scope(user, workspace_id, db), A(user), cid, patch, expected, corr)


@router.get("/controllers/{cid}/health")
@_guard
async def controller_health(cid: str, workspace_id: str = WS, limit: int = Query(50, ge=1, le=500), user=R_AG, db=DB, ops: OpsService = Ops):
    return await ops.controller_health(await _scope(user, workspace_id, db), A(user), cid, limit)


@router.post("/controllers/{cid}/health-check", dependencies=[Depends(require_entitlement("redteam", charge=False))])
@_guard
async def run_controller_check(cid: str, workspace_id: str = WS, user=O_AG, db=DB, ops: OpsService = Ops, corr: str = Corr):
    ws = await _scope(user, workspace_id, db)
    await ops.get_controller(ws, A(user), cid)                        # visibility check
    return await ops.check_controller(ws, cid, A(user), corr)


@router.post("/controllers/{cid}/start", dependencies=[Depends(require_entitlement("redteam", charge=False))])
@_guard
async def start_controller(cid: str, workspace_id: str = WS, user=O_AG, db=DB, ops: OpsService = Ops, corr: str = Corr):
    return await ops.start_controller(await _scope(user, workspace_id, db), A(user), cid, corr)


@router.post("/controllers/{cid}/maintenance")
@_guard
async def controller_maintenance(cid: str, body: MaintenanceBody, workspace_id: str = WS, user=O_AG, db=DB, ops: OpsService = Ops, corr: str = Corr):
    return await ops.set_maintenance(await _scope(user, workspace_id, db), A(user), cid, body.on, corr)


@router.post("/controllers/{cid}/deactivate")
@_guard
async def deactivate_controller(cid: str, body: ReasonBody, workspace_id: str = WS, user=A_AG, db=DB, ops: OpsService = Ops, corr: str = Corr):
    return await ops.deactivate_controller(await _scope(user, workspace_id, db), A(user), cid, body.reason, corr)


@router.post("/controllers/{cid}/revoke")
@_guard
async def revoke_controller(cid: str, body: ReasonBody, workspace_id: str = WS, user=A_AG, db=DB, ops: OpsService = Ops, corr: str = Corr):
    return await ops.revoke(await _scope(user, workspace_id, db), A(user), "controller", cid, body.reason, corr)


# ------------------------------------------------------------------ endpoints
@router.post("/endpoints", status_code=201)
@_guard
async def register_endpoint(body: EndpointBody, workspace_id: str = WS, user=O_AG, db=DB, ops: OpsService = Ops, corr: str = Corr):
    return await ops.register_endpoint(await _scope(user, workspace_id, db), A(user), body.controller_id, body.endpoint_name, body.protocol, body.hostname, body.port,
                                       body.certificate_reference, body.allowed_networks, body.enrollment_policy, body.connection_limit, body.expires_at, corr)


@router.get("/endpoints")
@_guard
async def list_endpoints(workspace_id: str = WS, controller_id: Optional[str] = None, status: Optional[str] = None, campaign_id: Optional[str] = None,
                         q: Optional[str] = Query(None, max_length=100), limit: int = PAGE, offset: int = OFF, user=R_AG, db=DB, ops: OpsService = Ops):
    return await ops.list_endpoints(await _scope(user, workspace_id, db), A(user), controller_id, status, campaign_id, q, limit, offset)


@router.get("/endpoints/{eid}")
@_guard
async def get_endpoint(eid: str, workspace_id: str = WS, user=R_AG, db=DB, ops: OpsService = Ops):
    return await ops.get_endpoint(await _scope(user, workspace_id, db), A(user), eid)


@router.patch("/endpoints/{eid}")
@_guard
async def update_endpoint(eid: str, body: EndpointPatch, workspace_id: str = WS, user=O_AG, db=DB, ops: OpsService = Ops, corr: str = Corr):
    patch = body.model_dump(exclude_unset=True)
    expected = patch.pop("expected_version", None)
    return await ops.update_endpoint(await _scope(user, workspace_id, db), A(user), eid, patch, expected, corr)


@router.post("/endpoints/{eid}/activate")
@_guard
async def activate_endpoint(eid: str, workspace_id: str = WS, user=O_AG, db=DB, ops: OpsService = Ops, corr: str = Corr):
    return await ops.activate_endpoint(await _scope(user, workspace_id, db), A(user), eid, corr)


@router.get("/endpoints/{eid}/health")
@_guard
async def endpoint_health(eid: str, workspace_id: str = WS, limit: int = Query(50, ge=1, le=500), user=R_AG, db=DB, ops: OpsService = Ops):
    return await ops.endpoint_health(await _scope(user, workspace_id, db), A(user), eid, limit)


@router.post("/endpoints/{eid}/health-check", dependencies=[Depends(require_entitlement("redteam", charge=False))])
@_guard
async def run_endpoint_check(eid: str, workspace_id: str = WS, user=O_AG, db=DB, ops: OpsService = Ops):
    ws = await _scope(user, workspace_id, db)
    await ops.get_endpoint(ws, A(user), eid)
    return await ops.check_endpoint(ws, eid, A(user))


@router.post("/endpoints/{eid}/deactivate")
@_guard
async def deactivate_endpoint(eid: str, body: ReasonBody, workspace_id: str = WS, user=A_AG, db=DB, ops: OpsService = Ops, corr: str = Corr):
    return await ops.deactivate_endpoint(await _scope(user, workspace_id, db), A(user), eid, body.reason, corr)


@router.post("/endpoints/{eid}/revoke")
@_guard
async def revoke_endpoint(eid: str, body: ReasonBody, workspace_id: str = WS, user=A_AG, db=DB, ops: OpsService = Ops, corr: str = Corr):
    return await ops.revoke(await _scope(user, workspace_id, db), A(user), "endpoint", eid, body.reason, corr)


# ------------------------------------------------------------------ enrollment
@router.post("/enrollment/requests", status_code=201)
@_guard
async def create_enrollment(body: EnrollmentBody, workspace_id: str = WS, user=O_AG, db=DB, ops: OpsService = Ops, corr: str = Corr, response: Response = None):
    response.headers["Cache-Control"] = "no-store"                    # the response carries a one-time token
    return await ops.create_enrollment(await _scope(user, workspace_id, db), A(user), body.campaign_id, body.controller_id, body.asset_id, body.agent_name, body.endpoint_id, body.ttl_seconds, corr)


@router.get("/enrollment/requests")
@_guard
async def list_enrollments(workspace_id: str = WS, status: Optional[str] = None, campaign_id: Optional[str] = None, q: Optional[str] = Query(None, max_length=100),
                           limit: int = PAGE, offset: int = OFF, user=R_AG, db=DB, ops: OpsService = Ops):
    return await ops.list_enrollments(await _scope(user, workspace_id, db), A(user), status, campaign_id, q, limit, offset)


@router.post("/enrollment/requests/payload", status_code=201)
@_guard
async def generate_payload(body: PayloadBody, workspace_id: str = WS, user=A_AG, db=DB, ops: OpsService = Ops, corr: str = Corr, response: Response = None):
    response.headers["Cache-Control"] = "no-store"                    # the response carries a one-time token and the CA
    return await ops.generate_agent_payload(await _scope(user, workspace_id, db), A(user), body.campaign_id, body.controller_id, body.asset_id, body.agent_name,
                                            body.endpoint_id, body.ttl_seconds, corr)


@router.get("/enrollment/requests/{eid}")
@_guard
async def get_enrollment(eid: str, workspace_id: str = WS, user=R_AG, db=DB, ops: OpsService = Ops):
    return await ops.get_enrollment(await _scope(user, workspace_id, db), A(user), eid)


@router.post("/enrollment/requests/{eid}/revoke")
@_guard
async def revoke_enrollment(eid: str, body: ReasonBody, workspace_id: str = WS, user=A_AG, db=DB, ops: OpsService = Ops, corr: str = Corr):
    return await ops.revoke(await _scope(user, workspace_id, db), A(user), "enrollment", eid, body.reason, corr)


# ------------------------------------------------------------------ agents
@router.get("/agents")
@_guard
async def list_agents(workspace_id: str = WS, q: Optional[str] = Query(None, max_length=100), campaign_id: Optional[str] = None, asset_id: Optional[str] = None,
                      controller_id: Optional[str] = None, status: Optional[str] = None, health: Optional[str] = None, operating_system: Optional[str] = None,
                      version: Optional[str] = None, sort: Literal["registered_at", "last_seen_at", "agent_name", "enrollment_status", "expiration_time"] = "registered_at",
                      order: Literal["asc", "desc"] = "desc", limit: int = PAGE, offset: int = OFF, user=R_AG, db=DB, ops: OpsService = Ops):
    return await ops.list_agents(await _scope(user, workspace_id, db), A(user), q, campaign_id, asset_id, controller_id, status, health, operating_system, version, sort, order, limit, offset)


@router.get("/agents/{aid}")
@_guard
async def get_agent(aid: str, workspace_id: str = WS, user=R_AG, db=DB, ops: OpsService = Ops):
    return await ops.get_agent(await _scope(user, workspace_id, db), A(user), aid)


@router.get("/agents/{aid}/health")
@_guard
async def agent_health(aid: str, workspace_id: str = WS, limit: int = Query(100, ge=1, le=500), user=R_AG, db=DB, ops: OpsService = Ops):
    return await ops.agent_health(await _scope(user, workspace_id, db), A(user), aid, limit)


@router.get("/agents/{aid}/certificates")
@_guard
async def agent_certificates(aid: str, workspace_id: str = WS, user=R_AG, db=DB, ops: OpsService = Ops):
    return {"items": await ops.agent_certificates(await _scope(user, workspace_id, db), A(user), aid)}


@router.get("/agents/{aid}/sessions")
@_guard
async def agent_sessions(aid: str, workspace_id: str = WS, limit: int = PAGE, offset: int = OFF, user=R_AG, db=DB, ops: OpsService = Ops):
    ws = await _scope(user, workspace_id, db)
    await ops.get_agent(ws, A(user), aid)
    return await ops.list_sessions(ws, A(user), agent_id=aid, limit=limit, offset=offset)


@router.post("/agents/{aid}/revoke")
@_guard
async def revoke_agent(aid: str, body: ReasonBody, workspace_id: str = WS, user=A_AG, db=DB, ops: OpsService = Ops, corr: str = Corr):
    return await ops.revoke(await _scope(user, workspace_id, db), A(user), "agent", aid, body.reason, corr)


@router.post("/agents/{aid}/rotate-certificate")
@_guard
async def rotate_certificate(aid: str, body: RotateBody, workspace_id: str = WS, user=O_AG, db=DB, ops: OpsService = Ops, corr: str = Corr, response: Response = None):
    response.headers["Cache-Control"] = "no-store"
    return await ops.rotate_agent_certificate(await _scope(user, workspace_id, db), A(user), aid, body.ttl_seconds, corr)


# ------------------------------------------------------------------ tasks
@router.post("/agents/{aid}/tasks", status_code=201, dependencies=[Depends(require_entitlement("redteam", charge=False))])
@_guard
async def queue_task(aid: str, body: TaskBody, workspace_id: str = WS, user=O_AG, db=DB, ops: OpsService = Ops, corr: str = Corr):
    return await ops.queue_task(await _scope(user, workspace_id, db), A(user), aid, body.command_type, body.command, body.parameters, body.ttl_seconds, corr)


@router.get("/agents/{aid}/tasks")
@_guard
async def agent_tasks(aid: str, workspace_id: str = WS, status: Optional[str] = None, limit: int = PAGE, offset: int = OFF, user=R_AG, db=DB, ops: OpsService = Ops):
    return await ops.list_tasks(await _scope(user, workspace_id, db), A(user), agent_id=aid, status=status, limit=limit, offset=offset)


@router.get("/tasks")
@_guard
async def list_tasks(workspace_id: str = WS, campaign_id: Optional[str] = None, status: Optional[str] = None, limit: int = PAGE, offset: int = OFF, user=R_AG, db=DB, ops: OpsService = Ops):
    return await ops.list_tasks(await _scope(user, workspace_id, db), A(user), campaign_id=campaign_id, status=status, limit=limit, offset=offset)


@router.get("/tasks/{tid}")
@_guard
async def get_task(tid: str, workspace_id: str = WS, user=R_AG, db=DB, ops: OpsService = Ops):
    return await ops.get_task(await _scope(user, workspace_id, db), A(user), tid)


@router.post("/tasks/{tid}/cancel")
@_guard
async def cancel_task(tid: str, body: ReasonBody, workspace_id: str = WS, user=O_AG, db=DB, ops: OpsService = Ops, corr: str = Corr):
    return await ops.cancel_task(await _scope(user, workspace_id, db), A(user), tid, body.reason, corr)


# ------------------------------------------------------------------ sessions
@router.get("/sessions")
@_guard
async def list_sessions(workspace_id: str = WS, agent_id: Optional[str] = None, state: Optional[str] = None, campaign_id: Optional[str] = None, controller_id: Optional[str] = None,
                        limit: int = PAGE, offset: int = OFF, user=R_AG, db=DB, ops: OpsService = Ops):
    return await ops.list_sessions(await _scope(user, workspace_id, db), A(user), agent_id, state, campaign_id, controller_id, limit, offset)


@router.get("/sessions/{sid}")
@_guard
async def get_session(sid: str, workspace_id: str = WS, user=R_AG, db=DB, ops: OpsService = Ops):
    return await ops.get_session(await _scope(user, workspace_id, db), A(user), sid)


@router.post("/sessions/{sid}/terminate")
@_guard
async def terminate_session(sid: str, body: ReasonBody, workspace_id: str = WS, user=A_AG, db=DB, ops: OpsService = Ops, corr: str = Corr):
    return await ops.revoke(await _scope(user, workspace_id, db), A(user), "session", sid, body.reason, corr)


# ------------------------------------------------------------------ certificates + trust anchors
@router.get("/certificates")
@_guard
async def list_certificates(workspace_id: str = WS, purpose: Optional[str] = None, state: Optional[str] = None, bound_to_id: Optional[str] = None, limit: int = Query(100, ge=1, le=500),
                            offset: int = OFF, user=R_AG, db=DB, ops: OpsService = Ops):
    return await ops.list_certificates(await _scope(user, workspace_id, db), A(user), purpose, state, bound_to_id, limit, offset)


@router.get("/certificates/overview")
@_guard
async def certificate_overview(workspace_id: str = WS, user=R_AG, db=DB, ops: OpsService = Ops):
    return await ops.certificate_overview(await _scope(user, workspace_id, db), A(user))


@router.post("/certificates", status_code=201)
@_guard
async def register_certificate(body: CertBody, workspace_id: str = WS, user=A_AG, db=DB, ops: OpsService = Ops, corr: str = Corr):
    return await ops.register_certificate(await _scope(user, workspace_id, db), A(user), body.purpose, body.pem, body.bound_to_kind, body.bound_to_id, body.key_reference, corr)


@router.post("/certificates/{serial}/revoke")
@_guard
async def revoke_certificate(serial: str, body: ReasonBody, workspace_id: str = WS, user=A_AG, db=DB, ops: OpsService = Ops, corr: str = Corr):
    return await ops.revoke(await _scope(user, workspace_id, db), A(user), "certificate", serial, body.reason, corr)


@router.post("/certificates/validate-chain")
@_guard
async def validate_chain(body: ChainBody, workspace_id: str = WS, user=R_AG, db=DB, ops: OpsService = Ops):
    return await ops.validate_chain(await _scope(user, workspace_id, db), body.pem, body.purpose)


@router.get("/trust-anchors")
@_guard
async def list_anchors(workspace_id: str = WS, user=R_AG, db=DB, ops: OpsService = Ops):
    return {"items": [{k: v for k, v in a.items() if k != "pem"} for a in await ops.list_trust_anchors(await _scope(user, workspace_id, db))]}


@router.post("/trust-anchors", status_code=201)
@_guard
async def add_anchor(body: AnchorBody, workspace_id: str = WS, user=A_AG, db=DB, ops: OpsService = Ops, corr: str = Corr):
    return await ops.add_trust_anchor(await _scope(user, workspace_id, db), A(user), body.name, body.pem, corr)


@router.delete("/trust-anchors/{anchor_id}")
@_guard
async def remove_anchor(anchor_id: str, workspace_id: str = WS, user=A_AG, db=DB, ops: OpsService = Ops, corr: str = Corr):
    return await ops.remove_trust_anchor(await _scope(user, workspace_id, db), A(user), anchor_id, corr)


# ------------------------------------------------------------------ revocations, overview, health, audit
@router.get("/revocations")
@_guard
async def list_revocations(workspace_id: str = WS, state: Optional[str] = None, kind: Optional[str] = None, limit: int = PAGE, offset: int = OFF, user=R_AG, db=DB, ops: OpsService = Ops):
    return await ops.list_revocations(await _scope(user, workspace_id, db), A(user), state, kind, limit, offset)


@router.get("/operations/overview")
@_guard
async def overview(workspace_id: str = WS, user=R_AG, db=DB, ops: OpsService = Ops):
    return await ops.overview(await _scope(user, workspace_id, db), A(user))


@router.get("/operations/health")
@_guard
async def health_overview(workspace_id: str = WS, user=R_AG, db=DB, ops: OpsService = Ops):
    return await ops.health_overview(await _scope(user, workspace_id, db), A(user))


@router.get("/operations/audit")
@_guard
async def audit(workspace_id: str = WS, campaign_id: Optional[str] = None, actor: Optional[str] = Query(None, max_length=128), event_type: Optional[str] = Query(None, max_length=64),
                resource_kind: Optional[str] = None, resource_id: Optional[str] = Query(None, max_length=128), result: Optional[Literal["success", "failure", "denied"]] = None,
                since: Optional[float] = None, until: Optional[float] = None, q: Optional[str] = Query(None, max_length=100), limit: int = Query(100, ge=1, le=500), offset: int = OFF,
                user=R_AG, db=DB, ops: OpsService = Ops):
    return await ops.audit(await _scope(user, workspace_id, db), A(user), campaign_id, actor, event_type, resource_kind, resource_id, result, since, until, q, limit, offset)


@router.get("/operations/audit/verify")
@_guard
async def verify_audit(workspace_id: str = WS, user=R_AG, db=DB, ops: OpsService = Ops):
    return await ops.verify_audit(await _scope(user, workspace_id, db), A(user))


@router.get("/operations/audit/export")
@_guard
async def export_audit(workspace_id: str = WS, format: Literal["json", "csv"] = "json", campaign_id: Optional[str] = None, event_type: Optional[str] = Query(None, max_length=64),
                       since: Optional[float] = None, until: Optional[float] = None, user=R_AG, db=DB, ops: OpsService = Ops):
    res = await ops.export_audit(await _scope(user, workspace_id, db), A(user), format, campaign_id=campaign_id, event_type=event_type, since=since, until=until)
    if res["format"] == "csv":
        return Response(res["content"], media_type="text/csv", headers={"Content-Disposition": 'attachment; filename="operations-audit.csv"'})
    return res


# ------------------------------------------------------------------ agent gateway (token / signature gated; no work is ever returned)
def _ip(request: Request) -> str:
    return client_ip(request.client.host if request.client else None, request.headers.get("x-forwarded-for"))


@gateway.post("/enroll")
async def gw_enroll(body: GwEnrollBody, request: Request, response: Response, db=DB, ops: OpsService = Ops):
    ip = _ip(request)
    _gw_limit("enr:" + ip, 20)
    response.headers["Cache-Control"] = "no-store"
    try:
        res = await ops.enroll_agent(body.token, body.csr_pem, body.hostname, body.platform, body.version, body.architecture, ip)
        try:   # Phase 5 (additive): the agent pins the control-plane fleet signing key and release keys at enrollment; absence never breaks 4B enrollment
            from siorf.agentfleet.service import fleet_for
            fl = fleet_for(db, ops)
            res["fleet_trust"] = fl.trust_block(await fl.release_key_pems(res["workspace_id"]))
        except Exception:
            pass
        return res
    except IntelligenceError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc))


@gateway.post("/heartbeat")
async def gw_heartbeat(body: GwHeartbeatBody, request: Request, db=DB, ops: OpsService = Ops):
    ip = _ip(request)
    _gw_limit("hb:" + ip, 240)
    _gw_limit("hba:" + body.agent_id, 30)
    try:
        return await ops.heartbeat(body.agent_id, body.ts, body.report, body.signature, ip)
    except IntelligenceError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc))


@gateway.post("/tasks/result")
async def gw_task_result(body: GwTaskResultBody, request: Request, db=DB, ops: OpsService = Ops):
    ip = _ip(request)
    _gw_limit("tr:" + ip, 240)
    _gw_limit("tra:" + body.agent_id, 60)
    try:
        return await ops.report_task_result(body.agent_id, body.task_id, body.status, body.result, body.signature)
    except IntelligenceError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc))
