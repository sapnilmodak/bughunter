"""
Change monitoring over recorded ASM data. Every route: RBAC -> workspace membership -> service,
which scopes each statement by workspace. No route here contacts a target.
"""

from functools import wraps
from typing import Any, Dict, Literal, Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field

from siorf.api.auth.dependencies import require_permission
from siorf.api.auth.rbac import Permission, enforce_workspace
from siorf.api.dependencies import get_database
from siorf.core import realtime_intelligence as ri

router = APIRouter(prefix="/api/v1/asm/monitoring", tags=["asm-monitoring"])

READ = Depends(require_permission(Permission.ASM_READ))
MANAGE = Depends(require_permission(Permission.ASM_MANAGE))
WS = Query(..., min_length=1, max_length=128, description="Workspace; membership is enforced")
DB = Depends(get_database)

_services: Dict[int, ri.RealTimeIntelligence] = {}


async def get_monitoring_service(db=Depends(get_database)) -> ri.RealTimeIntelligence:
    service = _services.get(id(db))
    if service is None or service.db is not db:
        service = _services[id(db)] = ri.RealTimeIntelligence(db)
    return service


Service = Depends(get_monitoring_service)


def _guard(handler):
    @wraps(handler)
    async def inner(*args, **kwargs):
        try:
            return await handler(*args, **kwargs)
        except ri.MonitorError as exc:
            raise HTTPException(status_code=exc.status_code, detail=str(exc))

    return inner


async def _scope(user: Dict[str, Any], workspace_id: str, db: Any) -> str:
    workspace = await enforce_workspace(user, workspace_id, db)
    if not workspace:
        raise HTTPException(status_code=422, detail="workspace_id is required")
    return workspace


def _actor(user: Dict[str, Any]) -> str:
    return str(user.get("user_id") or "unknown")


def _scheduler_status() -> Dict[str, Any]:
    from siorf.api.routers import schedules

    loop = schedules._schedule_loop
    if loop is None:
        return {"enabled": False, "running": False, "interval_seconds": None}
    status = loop.status()
    return {key: status.get(key) for key in ("enabled", "running", "interval_seconds")}


class CreateMonitor(BaseModel):
    root_target: str = Field(..., min_length=1, max_length=253)
    interval_seconds: Optional[int] = Field(None, ge=ri.MIN_INTERVAL_SECONDS, le=ri.MAX_INTERVAL_SECONDS)


class Schedule(BaseModel):
    interval_seconds: Optional[int] = Field(..., ge=ri.MIN_INTERVAL_SECONDS, le=ri.MAX_INTERVAL_SECONDS)


@router.get("/roots")
@_guard
async def list_roots(workspace_id: str = WS, user=READ, db=DB, service=Service):
    return {"items": await service.list_roots(await _scope(user, workspace_id, db), _actor(user))}


@router.get("/monitors")
@_guard
async def list_monitors(workspace_id: str = WS, user=READ, db=DB, service=Service):
    items = await service.list_monitors(await _scope(user, workspace_id, db))
    return {"items": items, "scheduler": _scheduler_status()}


@router.post("/monitors", status_code=201)
@_guard
async def create_monitor(body: CreateMonitor, workspace_id: str = WS, user=MANAGE, db=DB, service=Service):
    workspace = await _scope(user, workspace_id, db)
    return await service.create_monitor(workspace, body.root_target, body.interval_seconds, _actor(user))


@router.put("/monitors/{monitor_id}/schedule")
@_guard
async def set_schedule(
    monitor_id: str, body: Schedule, workspace_id: str = WS, user=MANAGE, db=DB, service=Service
):
    workspace = await _scope(user, workspace_id, db)
    return await service.set_schedule(workspace, monitor_id, body.interval_seconds, _actor(user))


@router.delete("/monitors/{monitor_id}")
@_guard
async def delete_monitor(monitor_id: str, workspace_id: str = WS, user=MANAGE, db=DB, service=Service):
    await service.delete_monitor(await _scope(user, workspace_id, db), monitor_id)
    return {"deleted": monitor_id}


@router.post("/monitors/{monitor_id}/run")
@_guard
async def run_monitor(monitor_id: str, workspace_id: str = WS, user=MANAGE, db=DB, service=Service):
    return await service.run(await _scope(user, workspace_id, db), monitor_id, _actor(user))


@router.get("/monitors/{monitor_id}/snapshots")
@_guard
async def list_snapshots(
    monitor_id: str, workspace_id: str = WS, limit: int = Query(30, ge=1, le=ri.SNAPSHOTS_KEPT),
    user=READ, db=DB, service=Service,
):
    workspace = await _scope(user, workspace_id, db)
    return {"items": await service.list_snapshots(workspace, monitor_id, limit)}


@router.get("/monitors/{monitor_id}/snapshots/{snapshot_id}")
@_guard
async def get_snapshot(
    monitor_id: str, snapshot_id: str, workspace_id: str = WS, user=READ, db=DB, service=Service
):
    return await service.get_snapshot(await _scope(user, workspace_id, db), monitor_id, snapshot_id)


@router.get("/alerts")
@_guard
async def list_alerts(
    workspace_id: str = WS, monitor_id: Optional[str] = Query(None, max_length=64),
    status: Optional[Literal["open", "acknowledged"]] = None, limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0), user=READ, db=DB, service=Service,
):
    workspace = await _scope(user, workspace_id, db)
    return await service.list_alerts(workspace, monitor_id, status, limit, offset)


@router.post("/alerts/{alert_id}/acknowledge")
@_guard
async def acknowledge_alert(alert_id: str, workspace_id: str = WS, user=MANAGE, db=DB, service=Service):
    await service.acknowledge_alert(await _scope(user, workspace_id, db), alert_id, _actor(user))
    return {"acknowledged": alert_id}
