"""Unified Intelligence Core API. Every route: authenticate -> authorise (RBAC) -> enforce workspace membership.

`workspace_id` is REQUIRED on every call and is checked with the platform's existing `enforce_workspace` (admins pass,
everyone else must be an active member). The service then scopes every SQL statement by that workspace, so a valid token
for workspace A can never read workspace B's rows even if it guesses an id.
"""
import asyncio
from typing import Any, Dict, List, Literal, Optional

from fastapi import APIRouter, Depends, HTTPException, Path, Query
from pydantic import BaseModel, Field

from siorf.api.auth.dependencies import require_permission
from siorf.api.auth.rbac import Permission, enforce_workspace
from siorf.api.dependencies import get_database
from siorf.durable_queue.authz import actor
from siorf.durable_queue.runtime import launch
from siorf.intelligence import schema as sc
from siorf.intelligence.adapters import ADAPTERS
from siorf.intelligence.service import IntelligenceError, IntelligenceService
from siorf.storage.exploitdb_repository import ExploitDBRepository
from siorf.utils.logger import Logger

router = APIRouter(prefix="/api/v1/intelligence", tags=["intelligence"])
logger = Logger.get_logger(__name__)

READ = Depends(require_permission(Permission.INTELLIGENCE_READ))
INGEST = Depends(require_permission(Permission.INTELLIGENCE_INGEST))
TRIAGE = Depends(require_permission(Permission.INTELLIGENCE_TRIAGE))
WS = Query(..., min_length=1, max_length=128, description="Workspace (tenant) scope; membership is enforced")

_services: Dict[int, IntelligenceService] = {}
_tasks: set = set()


async def get_service(db=Depends(get_database)) -> IntelligenceService:
    svc = _services.get(id(db))
    if svc is None:
        svc = _services[id(db)] = IntelligenceService(db)
    return svc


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


class StatusChange(BaseModel):
    status: str = Field(..., description="|".join(sc.FINDING_STATUSES))
    comment: Optional[str] = Field(None, max_length=2000)
    expected_version: Optional[int] = Field(None, ge=1, description="optimistic concurrency: reject if the finding changed since you read it")


class RunIngestion(BaseModel):
    adapter_id: str = Field(..., max_length=64)
    workspace_id: str = Field(..., min_length=1, max_length=128)
    idempotency_key: Optional[str] = Field(None, max_length=128)
    assign_unscoped: bool = False
    since: Optional[float] = Field(None, ge=0)
    resume: bool = Field(False, description="continue from the stored per-adapter checkpoint (ignored when `since` is given)")
    limit: Optional[int] = Field(None, ge=1, le=1_000_000)


# ---- overview / quality -------------------------------------------------------------------------
@router.get("/overview")
async def overview(workspace_id: str = WS, user=READ, db=Depends(get_database), svc: IntelligenceService = Depends(get_service)):
    return await _guard(svc.overview)(await _scope(user, workspace_id, db))


@router.get("/data-quality")
async def data_quality(workspace_id: str = WS, user=READ, db=Depends(get_database), svc: IntelligenceService = Depends(get_service)):
    return await _guard(svc.data_quality)(await _scope(user, workspace_id, db))


# ---- assets -------------------------------------------------------------------------------------
@router.get("/assets")
async def list_assets(workspace_id: str = WS, q: Optional[str] = Query(None, max_length=200), asset_type: Optional[str] = None, lifecycle: Optional[str] = None,
                      limit: int = Query(50, ge=1, le=500), offset: int = Query(0, ge=0), sort: str = "last_seen", desc: bool = True,
                      user=READ, db=Depends(get_database), svc: IntelligenceService = Depends(get_service)):
    return await _guard(svc.list_assets)(await _scope(user, workspace_id, db), q, asset_type, lifecycle, limit, offset, sort, desc)


@router.get("/assets/{asset_id}")
async def get_asset(asset_id: str, workspace_id: str = WS, user=READ, db=Depends(get_database), svc: IntelligenceService = Depends(get_service)):
    return await _guard(svc.get_asset)(await _scope(user, workspace_id, db), asset_id)


@router.get("/assets/{asset_id}/findings")
async def asset_findings(asset_id: str, workspace_id: str = WS, limit: int = Query(100, ge=1, le=500), offset: int = Query(0, ge=0),
                         user=READ, db=Depends(get_database), svc: IntelligenceService = Depends(get_service)):
    return await _guard(svc.asset_findings)(await _scope(user, workspace_id, db), asset_id, limit, offset)


@router.get("/assets/{asset_id}/relationships")
async def asset_relationships(asset_id: str, workspace_id: str = WS, depth: int = Query(1, ge=1, le=2), min_confidence: float = Query(0.0, ge=0, le=1),
                              user=READ, db=Depends(get_database), svc: IntelligenceService = Depends(get_service)):
    return await _guard(svc.neighbors)(await _scope(user, workspace_id, db), "asset", asset_id, depth, None, min_confidence)


@router.get("/assets/{asset_id}/evidence")
async def asset_evidence(asset_id: str, workspace_id: str = WS, user=READ, db=Depends(get_database), svc: IntelligenceService = Depends(get_service)):
    return await _guard(svc.asset_evidence)(await _scope(user, workspace_id, db), asset_id)


@router.get("/assets/{asset_id}/history")
async def asset_history(asset_id: str, workspace_id: str = WS, user=READ, db=Depends(get_database), svc: IntelligenceService = Depends(get_service)):
    a = await _guard(svc.get_asset)(await _scope(user, workspace_id, db), asset_id)
    return {"asset_id": asset_id, "first_seen": a["first_seen"], "last_seen": a["last_seen"], "observations": a["observations"], "sources": a["sources"]}


# ---- findings -----------------------------------------------------------------------------------
@router.get("/advisories/{cve_id}/public-references")
async def advisory_public_references(
    cve_id: str = Path(..., pattern=r"^CVE-[0-9]{4}-[0-9]{4,}$", max_length=32),
    limit: int = Query(20, ge=1, le=100),
    offset: int = Query(0, ge=0),
    user=Depends(require_permission(Permission.EXPLOITDB_READ)),
    db=Depends(get_database),
):
    rows = await ExploitDBRepository(db).public_references_by_cve(cve_id, limit + 1, offset)
    return {"items": rows[:limit], "has_more": len(rows) > limit}


@router.get("/advisories/{cve_id}/observations")
async def advisory_observations(
    cve_id: str = Path(..., pattern=r"^CVE-[0-9]{4}-[0-9]{4,}$", max_length=32),
    workspace_id: str = WS,
    limit: int = Query(20, ge=1, le=100),
    offset: int = Query(0, ge=0),
    user=READ,
    db=Depends(get_database),
):
    """Return recorded findings with an exact CVE reference in the selected workspace."""
    ws = await _scope(user, workspace_id, db)
    rows = await db.fetchall(
        """SELECT f.finding_id, f.title, f.severity, f.verification_status, f.lifecycle_status,
                  f.confidence, f.last_seen, a.asset_id, a.display_name
           FROM ic_finding_refs r
           JOIN ic_findings f ON f.finding_id=r.finding_id AND f.workspace_id=r.workspace_id
           JOIN ic_assets a ON a.asset_id=f.asset_id AND a.workspace_id=f.workspace_id
           WHERE r.workspace_id=? AND r.ref_type='CVE' AND r.ref_value=?
           ORDER BY f.last_seen DESC, f.finding_id
           LIMIT ? OFFSET ?""",
        (ws, cve_id, limit + 1, offset),
    )
    return {"items": rows[:limit], "has_more": len(rows) > limit, "basis": "recorded_cve_reference"}


@router.get("/findings")
async def list_findings(workspace_id: str = WS, q: Optional[str] = Query(None, max_length=200), severity: Optional[str] = None, status: Optional[str] = None,
                        category: Optional[str] = None, asset_id: Optional[str] = None, verification: Optional[str] = None,
                        limit: int = Query(50, ge=1, le=500), offset: int = Query(0, ge=0), sort: str = "severity_rank", desc: bool = False,
                        user=READ, db=Depends(get_database), svc: IntelligenceService = Depends(get_service)):
    return await _guard(svc.list_findings)(await _scope(user, workspace_id, db), q, severity, status, category, asset_id, verification, limit, offset, sort, desc)


@router.get("/findings/{finding_id}")
async def get_finding(finding_id: str, workspace_id: str = WS, user=READ, db=Depends(get_database), svc: IntelligenceService = Depends(get_service)):
    return await _guard(svc.get_finding)(await _scope(user, workspace_id, db), finding_id)


@router.get("/findings/{finding_id}/evidence")
async def finding_evidence(finding_id: str, workspace_id: str = WS, user=READ, db=Depends(get_database), svc: IntelligenceService = Depends(get_service)):
    ws = await _scope(user, workspace_id, db)
    await _guard(svc.get_finding)(ws, finding_id)
    return await svc.finding_evidence(ws, finding_id)


@router.patch("/findings/{finding_id}/status")
async def change_finding_status(finding_id: str, body: StatusChange, workspace_id: str = WS, user=TRIAGE, db=Depends(get_database),
                                svc: IntelligenceService = Depends(get_service)):
    return await _guard(svc.transition_finding)(await _scope(user, workspace_id, db), finding_id, body.status, _actor(user), body.comment, body.expected_version)


# ---- graph --------------------------------------------------------------------------------------
@router.get("/graph/neighbors/{node_id}")
async def graph_neighbors(node_id: str, workspace_id: str = WS, kind: Literal["asset", "finding"] = "asset", depth: int = Query(1, ge=1, le=2),
                          min_confidence: float = Query(0.0, ge=0, le=1), rel_type: Optional[List[str]] = Query(None), include_rejected: bool = False,
                          max_nodes: int = Query(100, ge=1, le=200), user=READ, db=Depends(get_database), svc: IntelligenceService = Depends(get_service)):
    return await _guard(svc.neighbors)(await _scope(user, workspace_id, db), kind, node_id, depth, rel_type, min_confidence, include_rejected, max_nodes)


@router.get("/graph/relationships")
async def graph_relationships(workspace_id: str = WS, rel_type: Optional[str] = None, status: Optional[str] = None, limit: int = Query(100, ge=1, le=500),
                              offset: int = Query(0, ge=0), user=READ, db=Depends(get_database), svc: IntelligenceService = Depends(get_service)):
    return await _guard(svc.list_relationships)(await _scope(user, workspace_id, db), rel_type, status, limit, offset)


@router.get("/graph/relationship-types")
async def relationship_types(user=READ):
    """The versioned registry of allowed edge semantics."""
    return {"registry_version": sc.REGISTRY_VERSION, "statuses": list(sc.REL_STATUSES), "confidence_policy_version": sc.CONFIDENCE_POLICY_VERSION,
            "confidence_by_status": sc.CONFIDENCE_BY_STATUS,
            "types": [{"rel_type": t, "description": d, "source_kinds": sorted(s), "target_kinds": sorted(g)} for t, (d, s, g) in sc.RELATIONSHIP_TYPES.items()]}


# ---- evidence -----------------------------------------------------------------------------------
@router.get("/evidence")
async def list_evidence(workspace_id: str = WS, evidence_type: Optional[str] = None, integrity: Optional[str] = None, limit: int = Query(50, ge=1, le=500),
                        offset: int = Query(0, ge=0), sort: str = "collected_at", desc: bool = True, user=READ, db=Depends(get_database),
                        svc: IntelligenceService = Depends(get_service)):
    return await _guard(svc.list_evidence)(await _scope(user, workspace_id, db), evidence_type, integrity, limit, offset, sort, desc)


@router.get("/evidence/{evidence_id}")
async def get_evidence(evidence_id: str, workspace_id: str = WS, user=READ, db=Depends(get_database), svc: IntelligenceService = Depends(get_service)):
    return await _guard(svc.get_evidence)(await _scope(user, workspace_id, db), evidence_id)


@router.get("/evidence/{evidence_id}/integrity")
async def evidence_integrity(evidence_id: str, workspace_id: str = WS, user=READ, db=Depends(get_database), svc: IntelligenceService = Depends(get_service)):
    return await _guard(svc.verify_evidence)(await _scope(user, workspace_id, db), evidence_id)


# ---- ingestion ----------------------------------------------------------------------------------
@router.get("/ingestion/adapters")
async def list_adapters(user=READ):
    return {"items": [a.describe() for a in ADAPTERS.values()]}


@router.get("/ingestion/jobs")
async def list_jobs(workspace_id: str = WS, status: Optional[str] = None, limit: int = Query(25, ge=1, le=200), offset: int = Query(0, ge=0),
                    user=READ, db=Depends(get_database), svc: IntelligenceService = Depends(get_service)):
    return await _guard(svc.list_batches)(await _scope(user, workspace_id, db), status, limit, offset)


@router.get("/ingestion/jobs/{batch_id}")
async def get_job(batch_id: str, workspace_id: str = WS, user=READ, db=Depends(get_database), svc: IntelligenceService = Depends(get_service)):
    return await _guard(svc.get_batch)(await _scope(user, workspace_id, db), batch_id)


async def _start(svc: IntelligenceService, body: RunIngestion, ws: str, user: Dict[str, Any]) -> Dict[str, Any]:
    adapter = ADAPTERS.get(body.adapter_id)
    if adapter is None:
        raise HTTPException(status_code=404, detail=f"Unknown adapter '{body.adapter_id}'. Available: {sorted(ADAPTERS)}")
    batch, replayed = await _guard(svc.create_batch)(adapter, ws, _actor(user), body.idempotency_key)
    if replayed:
        return {**batch, "replayed": True}
    options = {"assign_unscoped": body.assign_unscoped, "since": body.since, "limit": body.limit, "resume": body.resume,
               "_admin": is_platform_admin(user)}
    await _launch_ingestion(
        [{"adapter_id": adapter.adapter_id, "batch_id": batch["batch_id"], "options": options}], ws, user,
        lambda: svc.run_batch(adapter, ws, _actor(user), options, batch["batch_id"]))
    return batch


def is_platform_admin(user: Dict[str, Any]) -> bool:
    """A person with the admin role (not an API key): may claim rows that belong to no workspace."""
    return str(user.get("role", "")).lower() == "admin" and not user.get("api_key_id")


def _keep(coroutine: Any) -> Any:
    task = asyncio.create_task(coroutine)
    _tasks.add(task)                                    # keep a reference so the task is not garbage collected mid-run
    task.add_done_callback(_tasks.discard)
    return task


async def _launch_ingestion(items: List[Dict[str, Any]], ws: str, user: Dict[str, Any], local: Any) -> None:
    await launch(
        "intel_ingest", items[0]["batch_id"], local,
        {"items": items, "actor": _actor(user),
         "who": actor(user, Permission.INTELLIGENCE_INGEST.value, workspace_id=ws)},
        owner_id=user.get("user_id"), spawn=_keep)


@router.post("/ingestion/run", status_code=202)
async def run_ingestion(body: RunIngestion, user=INGEST, db=Depends(get_database), svc: IntelligenceService = Depends(get_service)):
    """Starts an ingestion batch in the background (202). Poll /ingestion/jobs/{id}. Safe to repeat: ingestion is idempotent."""
    return await _start(svc, body, await _scope(user, body.workspace_id, db), user)


@router.get("/ingestion/readiness")
async def ingestion_readiness(workspace_id: str = WS, user=READ, db=Depends(get_database), svc: IntelligenceService = Depends(get_service)):
    """Per adapter: source rows available, already ingested, owner of an unscoped source, state and the next action. Drives the first-run guide."""
    return await _guard(svc.ingestion_readiness)(await _scope(user, workspace_id, db), ADAPTERS)


class RunAllIngestion(BaseModel):
    workspace_id: str = Field(..., min_length=1, max_length=128)
    assign_unscoped: bool = Field(False, description="confirm that sources nobody owns yet are assigned to this workspace (audited)")


def _all_options(user: Dict[str, Any], assign: bool) -> Dict[str, Any]:
    return {"assign_unscoped": assign, "since": None, "limit": None, "resume": False, "_admin": is_platform_admin(user)}


async def _run_sequentially(svc: IntelligenceService, queued: List[Any], ws: str, user: Dict[str, Any], assign: bool) -> None:
    for adapter, batch in queued:                       # one after another: ingestion writes shared tables and risk is recalculated by events
        try:
            await svc.run_batch(adapter, ws, _actor(user), _all_options(user, assign), batch["batch_id"])
        except Exception as exc:                        # run_batch records failures on the batch itself; never let one adapter stop the rest
            logger.error(f"ingest-all: adapter {adapter.adapter_id} raised {type(exc).__name__}")


@router.post("/ingestion/run-all", status_code=202)
async def run_all_ingestion(body: RunAllIngestion, user=INGEST, db=Depends(get_database), svc: IntelligenceService = Depends(get_service)):
    """Starts every adapter that has data to ingest, sequentially in the background, and says why each of the others was skipped.
    Same guarantees as /ingestion/run (idempotent, tenancy-checked); sources nobody owns are only assigned when `assign_unscoped` is true."""
    ws = await _scope(user, body.workspace_id, db)
    ready = await _guard(svc.ingestion_readiness)(ws, ADAPTERS)
    started: List[Dict[str, Any]] = []
    skipped: List[Dict[str, Any]] = []
    queued: List[Any] = []
    for it in ready["items"]:
        reason = None
        if it["running"]:
            reason = "already running"
        elif not it["runnable"]:
            reason = it["hint"]
        elif it["needs_assignment"] and not body.assign_unscoped:
            reason = "this source has no owner yet; confirm that it may be assigned to this workspace"
        if reason:
            skipped.append({"adapter_id": it["adapter_id"], "state": "needs_assignment" if it["runnable"] and it["needs_assignment"] and not it["running"] else it["state"], "reason": reason})
            continue
        adapter = ADAPTERS[it["adapter_id"]]
        batch, _replayed = await _guard(svc.create_batch)(adapter, ws, _actor(user), None)
        queued.append((adapter, batch))
        started.append(batch)
    if queued:
        await _launch_ingestion(
            [{"adapter_id": adapter.adapter_id, "batch_id": batch["batch_id"],
              "options": _all_options(user, body.assign_unscoped)}
             for adapter, batch in queued],
            ws, user, lambda: _run_sequentially(svc, queued, ws, user, body.assign_unscoped))
    return {"started": started, "skipped": skipped}


@router.post("/ingestion/jobs/{batch_id}/retry", status_code=202)
async def retry_job(batch_id: str, workspace_id: str = WS, assign_unscoped: bool = False, user=INGEST, db=Depends(get_database),
                    svc: IntelligenceService = Depends(get_service)):
    """Re-runs the adapter of a failed/partial batch as a NEW batch. Idempotency means nothing is duplicated."""
    ws = await _scope(user, workspace_id, db)
    old = await _guard(svc.get_batch)(ws, batch_id)
    if old["status"] not in ("failed", "partial"):
        raise HTTPException(status_code=409, detail=f"Only failed or partial batches can be retried (this one is '{old['status']}')")
    return await _start(svc, RunIngestion(adapter_id=old["adapter_id"], workspace_id=ws, assign_unscoped=assign_unscoped), ws, user)


# ---- events -------------------------------------------------------------------------------------
@router.get("/events")
async def list_events(workspace_id: str = WS, event_type: Optional[str] = None, status: Optional[str] = None, limit: int = Query(50, ge=1, le=500),
                      offset: int = Query(0, ge=0), sort: str = "occurred_at", desc: bool = True, user=READ, db=Depends(get_database),
                      svc: IntelligenceService = Depends(get_service)):
    return await _guard(svc.list_events)(await _scope(user, workspace_id, db), event_type, status, limit, offset, sort, desc)


@router.get("/events/{event_id}")
async def get_event(event_id: str, workspace_id: str = WS, user=READ, db=Depends(get_database), svc: IntelligenceService = Depends(get_service)):
    return await _guard(svc.get_event)(await _scope(user, workspace_id, db), event_id)


@router.post("/events/{event_id}/replay")
async def replay_event(event_id: str, workspace_id: str = WS, user=INGEST, db=Depends(get_database), svc: IntelligenceService = Depends(get_service)):
    return await _guard(svc.replay_event)(await _scope(user, workspace_id, db), event_id, _actor(user))
