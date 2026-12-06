"""Identity Intelligence API (/api/v1/identity). Every route: authenticate -> RBAC -> workspace membership (`workspace_id` required) -> service,
which scopes every statement by workspace. Collection needs identity:collect, analyses/simulations need identity:analyze, reads need identity:read."""
from typing import Any, Dict, List, Literal, Optional

import os
import time
from collections import defaultdict, deque

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field

from siorf.api.auth.dependencies import require_permission
from siorf.api.auth.rbac import Permission, enforce_workspace
from siorf.api.dependencies import get_database
from siorf.identity.model import PROVIDERS
from siorf.identity.service import IdentityService
from siorf.intelligence.errors import IntelligenceError

from siorf.api.auth.dependencies import get_current_user_dependency  # noqa: E402
from siorf.billing.entitlements import release_current, require_entitlement

_hits: Dict[str, deque] = defaultdict(deque)


async def rate_gate(request: Request, user: Dict[str, Any] = Depends(get_current_user_dependency)) -> None:
    """Module-specific limit on state-changing / expensive identity calls (every POST): IDENTITY_EXPENSIVE_PER_MIN per user (default 30), a sliding one-minute window,
    ON TOP of the platform-wide middleware limits. Reads are only subject to the platform limits."""
    if request.method != "POST":
        return
    limit = int(os.getenv("IDENTITY_EXPENSIVE_PER_MIN", "30"))
    key, now = str(user.get("user_id") or user.get("username") or "anon"), time.monotonic()
    q = _hits[key]
    while q and now - q[0] > 60:
        q.popleft()
    if len(q) >= limit:
        raise HTTPException(status_code=429, detail=f"identity analysis rate limit reached ({limit} per minute per user)", headers={"Retry-After": str(max(1, int(60 - (now - q[0]))))})
    q.append(now)


router = APIRouter(prefix="/api/v1/identity", tags=["identity"], dependencies=[Depends(rate_gate)])
READ = Depends(require_permission(Permission.IDENTITY_READ))
COLLECT = Depends(require_permission(Permission.IDENTITY_COLLECT))
ANALYZE = Depends(require_permission(Permission.IDENTITY_ANALYZE))
WS = Query(..., min_length=1, max_length=128, description="Workspace (tenant) scope; membership is enforced")
DB = Depends(get_database)
_services: Dict[int, IdentityService] = {}


async def get_identity_service(db=DB) -> IdentityService:
    s = _services.get(id(db))
    if s is None:
        s = _services[id(db)] = IdentityService(db)
    return s


Svc = Depends(get_identity_service)


def _guard(fn):
    async def inner(*a, **kw):
        try:
            return await fn(*a, **kw)
        except IntelligenceError as exc:
            raise HTTPException(status_code=exc.status_code, detail=str(exc))
    inner.__name__ = fn.__name__
    return inner


def _actor(user: Dict[str, Any]) -> str:
    return str(user.get("user_id") or user.get("username") or "unknown")


async def _scope(user: Dict[str, Any], workspace_id: str, db: Any) -> str:
    ws = await enforce_workspace(user, workspace_id, db)
    if not ws:
        raise HTTPException(status_code=422, detail="workspace_id is required")
    return ws


class ConnectorBody(BaseModel):
    provider: Literal["aws", "kubernetes", "linux", "active_directory", "entra", "azure", "gcp"]
    name: str = Field(..., min_length=1, max_length=64)
    mode: Literal["import", "live"] = "import"
    scope: Optional[str] = Field(None, max_length=128)
    config: Dict[str, Any] = Field(default_factory=dict, description="non-secret settings only (profile, kubeconfig_path, context, cluster)")
    credential_ref: Optional[str] = Field(None, max_length=128, description="a REFERENCE name (e.g. an AWS profile or a secret-store key), never a secret value")


class CollectBody(BaseModel):
    payload: Optional[Any] = Field(None, description="provider document (import mode): GetAccountAuthorizationDetails, a Kubernetes List, or {host,passwd,group,sudoers}")
    idempotency_key: Optional[str] = Field(None, max_length=128)


class EvaluateBody(BaseModel):
    principal: str = Field(..., min_length=1, max_length=512)
    action: str = Field(..., min_length=1, max_length=256)
    resource: str = Field("*", min_length=1, max_length=1024)
    context: Dict[str, Any] = Field(default_factory=dict)


class AnalyzeBody(BaseModel):
    snapshot_id: Optional[str] = Field(None, max_length=64)
    start: Optional[str] = Field(None, max_length=512, description="limit the analysis to one identity (node key)")


class BlastBody(BaseModel):
    start: str = Field(..., min_length=1, max_length=512)
    snapshot_id: Optional[str] = Field(None, max_length=64)


class Change(BaseModel):
    op: Literal["remove_membership", "detach_policy", "remove_trust", "disable_principal", "remove_edge", "scope_policy"]
    member: Optional[str] = None
    group: Optional[str] = None
    principal: Optional[str] = None
    policy: Optional[str] = None
    role: Optional[str] = None
    type: Optional[str] = None
    src: Optional[str] = None
    dst: Optional[str] = None
    remove_actions: Optional[List[str]] = None


class SimBody(BaseModel):
    snapshot_id: Optional[str] = Field(None, max_length=64)
    changes: List[Change] = Field(..., min_length=1, max_length=50)


class GraphQueryBody(BaseModel):
    start: str = Field(..., min_length=1, max_length=512)
    depth: int = Field(2, ge=1, le=3)
    edge_types: Optional[List[str]] = Field(None, max_length=20)
    max_nodes: int = Field(150, ge=1, le=300)
    include_derived: bool = False
    snapshot_id: Optional[str] = Field(None, max_length=64)


class SnapshotBody(BaseModel):
    label: Optional[str] = Field(None, max_length=120)


# ---- overview / providers --------------------------------------------------------------------
@router.get("/overview")
async def overview(workspace_id: str = WS, user=READ, db=DB, svc: IdentityService = Svc):
    return await _guard(svc.overview)(await _scope(user, workspace_id, db))


@router.get("/providers")
async def providers(workspace_id: str = WS, user=READ, db=DB, svc: IdentityService = Svc):
    ws = await _scope(user, workspace_id, db)
    conns = await svc.list_connectors(ws)
    notes = {"aws": "IAM users, groups, roles, policies, boundaries and trust policies", "kubernetes": "RBAC, service accounts, workload associations", "linux": "passwd/group/sudoers", "active_directory": "users, groups (nesting), computers, trusts, SPNs, delegation, ACLs (SDDL)", "entra": "users, groups, directory roles, service principals, app permissions, consent, federation", "azure": "management groups/subscriptions/RGs, role definitions and assignments, deny assignments, managed identities", "gcp": "org/folder/project hierarchy, IAM bindings (conditional), roles, service accounts, workload identity federation"}
    return {"items": [{"provider": p, "collector": True, "scope": notes[p], "connectors": [c["name"] for c in conns if c["provider"] == p]} for p in PROVIDERS],
            "not_implemented": []}


@router.get("/providers/{provider}")
async def provider(provider: Literal["aws", "kubernetes", "linux", "active_directory", "entra", "azure", "gcp"], workspace_id: str = WS, user=READ, db=DB, svc: IdentityService = Svc):
    ws = await _scope(user, workspace_id, db)
    return {"provider": provider, "connectors": [c for c in await svc.list_connectors(ws) if c["provider"] == provider],
            "nodes": await svc.graph_nodes(ws, provider=provider, limit=1)}


@router.get("/providers/{provider}/health")
async def provider_health(provider: Literal["aws", "kubernetes", "linux", "active_directory", "entra", "azure", "gcp"], workspace_id: str = WS, user=READ, db=DB, svc: IdentityService = Svc):
    ws = await _scope(user, workspace_id, db)
    out = []
    for c in [c for c in await svc.list_connectors(ws) if c["provider"] == provider]:
        jobs = await svc.list_jobs(ws, c["connector_id"], 5)
        out.append({"connector": c["name"], "status": c["status"], "last_success": c["last_success"], "last_error": c["last_error"], "recent_jobs": [{"job_id": j["job_id"], "status": j["status"], "started_at": j["started_at"], "error": j["error"]} for j in jobs]})
    return {"provider": provider, "healthy": bool(out) and all(o["status"] == "ready" for o in out), "connectors": out}


# ---- principals ------------------------------------------------------------------------------
@router.get("/principals")
async def principals(workspace_id: str = WS, provider: Optional[str] = None, kind: Optional[str] = None, q: Optional[str] = Query(None, max_length=200), privileged: Optional[bool] = None,
                     limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0), user=READ, db=DB, svc: IdentityService = Svc):
    return await _guard(svc.principals)(await _scope(user, workspace_id, db), provider, kind, q, privileged, limit, offset)


@router.get("/principals/detail")
async def principal_detail(key: str = Query(..., max_length=512), workspace_id: str = WS, user=READ, db=DB, svc: IdentityService = Svc):
    """Principal keys are provider-qualified ids (ARNs, k8s paths) so the key is a query parameter, not a path segment."""
    return await _guard(svc.principal_detail)(await _scope(user, workspace_id, db), key)


@router.get("/principals/permissions")
async def principal_permissions(key: str = Query(..., max_length=512), workspace_id: str = WS, user=READ, db=DB, svc: IdentityService = Svc):
    d = await _guard(svc.principal_detail)(await _scope(user, workspace_id, db), key)
    return {"key": key, "capabilities_held_directly": d["capabilities_held_directly"], "policies": d["policies"], "groups": d["groups"], "caveats": d["caveats"]}


@router.get("/principals/relationships")
async def principal_relationships(key: str = Query(..., max_length=512), workspace_id: str = WS, user=READ, db=DB, svc: IdentityService = Svc):
    d = await _guard(svc.principal_detail)(await _scope(user, workspace_id, db), key)
    return {"key": key, "relationships": d["relationships"]}


@router.get("/principals/risk")
async def principal_risk(key: str = Query(..., max_length=512), workspace_id: str = WS, user=READ, db=DB, svc: IdentityService = Svc):
    ws = await _scope(user, workspace_id, db)
    return {"key": key, "paths": await svc.list_paths(ws, start=key, limit=50), "findings": [f for f in (await svc.list_findings(ws, limit=200))["items"] if f["principal"] == key]}


# ---- permissions -----------------------------------------------------------------------------
@router.post("/permissions/evaluate")
async def evaluate(body: EvaluateBody, workspace_id: str = WS, user=ANALYZE, db=DB, svc: IdentityService = Svc):
    return await _guard(svc.evaluate)(await _scope(user, workspace_id, db), body.principal, body.action, body.resource, body.context, _actor(user))


@router.get("/permissions/evaluations/{evaluation_id}")
async def get_evaluation(evaluation_id: str, workspace_id: str = WS, user=READ, db=DB, svc: IdentityService = Svc):
    return await _guard(svc.get_evaluation)(await _scope(user, workspace_id, db), evaluation_id)


# ---- graph -----------------------------------------------------------------------------------
@router.get("/graph/nodes")
async def graph_nodes(workspace_id: str = WS, provider: Optional[str] = None, kind: Optional[str] = None, q: Optional[str] = Query(None, max_length=200),
                      limit: int = Query(100, ge=1, le=500), offset: int = Query(0, ge=0), user=READ, db=DB, svc: IdentityService = Svc):
    return await _guard(svc.graph_nodes)(await _scope(user, workspace_id, db), provider, kind, q, limit, offset)


@router.get("/graph/edges")
async def graph_edges(workspace_id: str = WS, edge_type: Optional[str] = None, src: Optional[str] = None, dst: Optional[str] = None, conditional: Optional[bool] = None,
                      limit: int = Query(100, ge=1, le=500), offset: int = Query(0, ge=0), user=READ, db=DB, svc: IdentityService = Svc):
    return await _guard(svc.graph_edges)(await _scope(user, workspace_id, db), edge_type, src, dst, conditional, limit, offset)


@router.post("/graph/query")
async def graph_query(body: GraphQueryBody, workspace_id: str = WS, user=READ, db=DB, svc: IdentityService = Svc):
    return await _guard(svc.graph_query)(await _scope(user, workspace_id, db), body.start, body.depth, body.edge_types, body.max_nodes, body.include_derived, body.snapshot_id, _actor(user))


@router.get("/graph/snapshots")
async def snapshots(workspace_id: str = WS, limit: int = Query(50, ge=1, le=200), user=READ, db=DB, svc: IdentityService = Svc):
    return {"items": await svc.list_snapshots(await _scope(user, workspace_id, db), limit)}


@router.post("/graph/snapshots", status_code=201)
async def create_snapshot(body: SnapshotBody, workspace_id: str = WS, user=ANALYZE, db=DB, svc: IdentityService = Svc):
    return await _guard(svc.create_snapshot)(await _scope(user, workspace_id, db), body.label, _actor(user))


# ---- attack paths / privileges / blast radius / what-if --------------------------------------
@router.post("/attack-paths/analyze")
async def analyze(body: AnalyzeBody, workspace_id: str = WS, user=ANALYZE, db=DB, svc: IdentityService = Svc):
    return await _guard(svc.analyze)(await _scope(user, workspace_id, db), body.snapshot_id, body.start, _actor(user))


@router.get("/attack-paths")
async def list_paths(workspace_id: str = WS, snapshot_id: Optional[str] = None, classification: Optional[str] = None, severity: Optional[str] = None, start: Optional[str] = None,
                     limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0), user=READ, db=DB, svc: IdentityService = Svc):
    return await _guard(svc.list_paths)(await _scope(user, workspace_id, db), snapshot_id, classification, severity, start, limit, offset)


@router.get("/attack-paths/{path_id}")
async def get_path(path_id: str, workspace_id: str = WS, user=READ, db=DB, svc: IdentityService = Svc):
    return await _guard(svc.get_path)(await _scope(user, workspace_id, db), path_id)


@router.get("/privileges/findings")
async def findings(workspace_id: str = WS, severity: Optional[str] = None, rule_id: Optional[str] = None, status: Optional[str] = None, limit: int = Query(50, ge=1, le=200),
                   offset: int = Query(0, ge=0), user=READ, db=DB, svc: IdentityService = Svc):
    return await _guard(svc.list_findings)(await _scope(user, workspace_id, db), severity, rule_id, status, limit, offset)


@router.get("/privileges/findings/{finding_key}")
async def get_finding(finding_key: str, workspace_id: str = WS, user=READ, db=DB, svc: IdentityService = Svc):
    return await _guard(svc.get_finding)(await _scope(user, workspace_id, db), finding_key)


@router.post("/blast-radius/analyze")
async def blast(body: BlastBody, workspace_id: str = WS, user=ANALYZE, db=DB, svc: IdentityService = Svc):
    return await _guard(svc.blast)(await _scope(user, workspace_id, db), body.start, body.snapshot_id, _actor(user))


@router.get("/blast-radius/{blast_id}")
async def get_blast(blast_id: str, workspace_id: str = WS, user=READ, db=DB, svc: IdentityService = Svc):
    return await _guard(svc.get_blast)(await _scope(user, workspace_id, db), blast_id)


@router.post("/simulations", status_code=201)
async def simulate(body: SimBody, workspace_id: str = WS, user=ANALYZE, db=DB, svc: IdentityService = Svc):
    return await _guard(svc.simulate)(await _scope(user, workspace_id, db), body.snapshot_id, [c.model_dump(exclude_none=True) for c in body.changes], _actor(user))


@router.get("/simulations/{sim_id}")
async def get_simulation(sim_id: str, workspace_id: str = WS, user=READ, db=DB, svc: IdentityService = Svc):
    return await _guard(svc.get_simulation)(await _scope(user, workspace_id, db), sim_id)


@router.get("/simulations/{sim_id}/comparison")
async def simulation_comparison(sim_id: str, workspace_id: str = WS, user=READ, db=DB, svc: IdentityService = Svc):
    r = await _guard(svc.get_simulation)(await _scope(user, workspace_id, db), sim_id)
    return {"sim_id": sim_id, "before_paths": r["before_paths"], "after_paths": r["after_paths"], "eliminated": r["eliminated"], "remaining": r["remaining"], "new": r["new"], "weakened": r["weakened"],
            "operational_impact": r["operational_impact"], "live_systems_modified": False,
            "comparison_incomplete": r.get("comparison_incomplete", False), "warning": r.get("warning")}


# ---- AI-assisted explanation (grounded in stored paths/findings; never writes back, never changes permissions) ----
class AskBody(BaseModel):
    purpose: Literal["explain_attack_path", "explain_privilege_finding"]
    entity_id: str = Field(..., min_length=1, max_length=64, description="path_id or finding_key")


_gateways: Dict[int, Any] = {}


def _gateway(svc: IdentityService):
    from siorf.intelligence.ai_gateway import AIGateway
    gw = _gateways.get(id(svc))
    if gw is None:
        async def path_loader(ws: str, eid: str):
            p = await svc.get_path(ws, eid)
            return {"facts": {"path_id": p["path_id"], "start": p["start_name"], "target": p["target_name"], "capability": p["capability"], "classification": p["classification"], "hops": p["hops"],
                              "confidence": p["confidence"], "steps": [{"from": s["src_name"], "edge": s["edge_type"], "to": s["dst_name"], "class": s["class"], "conditions": s["conditions"], "mechanism": s["mechanism"]} for s in p["steps"]],
                              "assumptions": p["assumptions"], "unresolved_conditions": p["unresolved_conditions"], "remediation": p["remediation"]}, "ids": [p["path_id"]]}

        async def finding_loader(ws: str, eid: str):
            f = await svc.get_finding(ws, eid)
            return {"facts": {"finding_key": f["finding_key"], "rule": f["rule_id"], "title": f["title"], "severity": f["severity"], "identity": f["principal_name"], "supporting": f["supporting"],
                              "explanation": f["explanation"], "remediation": f["remediation"]}, "ids": [f["finding_key"]]}
        gw = _gateways[id(svc)] = AIGateway(svc.intel, loaders={"explain_attack_path": path_loader, "explain_privilege_finding": finding_loader})
    return gw


@router.post("/ai/explain")
async def ai_explain(body: AskBody, workspace_id: str = WS, user=ANALYZE, db=DB, svc: IdentityService = Svc):
    """Needs `ai_enabled` for the workspace (Intelligence settings). The answer is labelled ai_generated/unverified and is never stored in any record."""
    ws = await _scope(user, workspace_id, db)
    return await _guard(_gateway(svc).ask)(ws, _actor(user), body.purpose, body.entity_id)


class TaskBody(BaseModel):
    kind: Literal["collect", "analyze", "blast", "simulate"]
    connector_id: Optional[str] = Field(None, max_length=64, description="collect: the connector")
    payload: Optional[Any] = Field(None, description="collect (import mode): the provider document")
    snapshot_id: Optional[str] = Field(None, max_length=64)
    start: Optional[str] = Field(None, max_length=512, description="analyze (optional) / blast (required): the identity")
    changes: Optional[List[Change]] = Field(None, max_length=50, description="simulate: the proposed changes")
    idempotency_key: Optional[str] = Field(None, max_length=128)


def _launches_collection(body: Dict[str, Any]) -> bool:
    """Analyses and simulations only read stored data; a collection reaches out to a provider."""
    return body.get("kind") == "collect"


@router.post("/tasks", status_code=202, dependencies=[Depends(require_entitlement("identity_collect", when=_launches_collection))])
async def submit_task(body: TaskBody, workspace_id: str = WS, user=READ, db=DB, svc: IdentityService = Svc):
    """Queue a background task (collect | analyze | blast | simulate); poll GET /tasks/{id}. Needs identity:collect for collect, identity:analyze for the rest."""
    from siorf.api.auth.rbac import ROLE_PERMISSIONS
    need = Permission.IDENTITY_COLLECT if body.kind == "collect" else Permission.IDENTITY_ANALYZE
    perms = set(user.get("permissions") or [])
    if need.value not in perms and str(user.get("role", "")).lower() != "admin":
        raise HTTPException(status_code=403, detail=f"{need.value} permission required for a {body.kind} task")
    ws = await _scope(user, workspace_id, db)
    if body.kind == "collect" and not body.connector_id:
        raise HTTPException(status_code=422, detail="collect needs connector_id")
    if body.kind == "blast" and not body.start:
        raise HTTPException(status_code=422, detail="blast needs start")
    if body.kind == "simulate" and not body.changes:
        raise HTTPException(status_code=422, detail="simulate needs changes")
    params = {"connector_id": body.connector_id, "payload": body.payload, "snapshot_id": body.snapshot_id, "start": body.start, "changes": [c.model_dump(exclude_none=True) for c in body.changes] if body.changes else None}
    task = await _guard(svc.submit_task)(ws, body.kind, {k: v for k, v in params.items() if v is not None}, _actor(user), body.idempotency_key)
    if task.get("replayed"):
        await release_current()
    return task


@router.get("/tasks")
async def list_tasks(workspace_id: str = WS, status: Optional[str] = None, limit: int = Query(25, ge=1, le=100), user=READ, db=DB, svc: IdentityService = Svc):
    return {"items": await svc.list_tasks(await _scope(user, workspace_id, db), status, limit)}


@router.get("/tasks/{task_id}")
async def get_task(task_id: str, workspace_id: str = WS, user=READ, db=DB, svc: IdentityService = Svc):
    return await _guard(svc.get_task)(await _scope(user, workspace_id, db), task_id)


@router.post("/tasks/{task_id}/cancel")
async def cancel_task(task_id: str, workspace_id: str = WS, user=ANALYZE, db=DB, svc: IdentityService = Svc):
    """A queued task is cancelled at once; a running one at its next stage boundary (its partial results are then discarded)."""
    return await _guard(svc.cancel_task)(await _scope(user, workspace_id, db), task_id, _actor(user))


# ---- connectors / jobs -----------------------------------------------------------------------
@router.get("/connectors")
async def list_connectors(workspace_id: str = WS, user=READ, db=DB, svc: IdentityService = Svc):
    return {"items": await svc.list_connectors(await _scope(user, workspace_id, db))}


@router.post("/connectors", status_code=201)
async def create_connector(body: ConnectorBody, workspace_id: str = WS, user=COLLECT, db=DB, svc: IdentityService = Svc):
    return await _guard(svc.create_connector)(await _scope(user, workspace_id, db), body.provider, body.name, body.mode, body.scope, body.config, body.credential_ref, _actor(user))


@router.post("/connectors/{connector_id}/validate", dependencies=[Depends(require_entitlement("identity_collect", charge=False))])
async def validate_connector(connector_id: str, workspace_id: str = WS, user=COLLECT, db=DB, svc: IdentityService = Svc):
    return await _guard(svc.validate_connector)(await _scope(user, workspace_id, db), connector_id, _actor(user))


@router.post("/connectors/{connector_id}/collect", status_code=202, dependencies=[Depends(require_entitlement("identity_collect"))])
async def collect(connector_id: str, body: CollectBody, workspace_id: str = WS, user=COLLECT, db=DB, svc: IdentityService = Svc):
    """Runs a read-only collection and returns the finished job (the work is bounded: payload <= 25 MB, live fetch <= 180 s)."""
    job = await _guard(svc.collect)(await _scope(user, workspace_id, db), connector_id, body.payload, _actor(user), body.idempotency_key)
    if job.get("replayed"):
        await release_current()
    return job


@router.get("/connectors/{connector_id}/jobs")
async def connector_jobs(connector_id: str, workspace_id: str = WS, limit: int = Query(25, ge=1, le=200), user=READ, db=DB, svc: IdentityService = Svc):
    ws = await _scope(user, workspace_id, db)
    await _guard(svc.get_connector)(ws, connector_id)
    return {"items": await svc.list_jobs(ws, connector_id, limit)}


@router.get("/jobs/{job_id}")
async def get_job(job_id: str, workspace_id: str = WS, user=READ, db=DB, svc: IdentityService = Svc):
    return await _guard(svc.get_job)(await _scope(user, workspace_id, db), job_id)
