"""Malware Blast-Radius Correlation API (/api/v1/blast-radius). Every route: authenticate -> RBAC ->
workspace membership (`workspace_id` required) -> service (every statement scoped by workspace).
Modeled closely on siorf/api/routers/reasoning.py. Reads need blast_radius:read, correlation needs
blast_radius:analyze. Correlation reuses the existing Phase-3 attack-path reasoning engine
(BlastRadiusService IS a ReasoningService) -- no new path-finding logic lives in this router."""
from typing import Any, Dict

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field

from siorf.api.auth.dependencies import require_permission
from siorf.api.auth.rbac import Permission, enforce_workspace
from siorf.api.dependencies import get_database
from siorf.api.services.binary_analysis_service import get_binary_analysis_service
from siorf.blast_radius.service import BlastRadiusService
from siorf.intelligence.errors import IntelligenceError

router = APIRouter(prefix="/api/v1/blast-radius", tags=["blast-radius"])
READ = Depends(require_permission(Permission.BLAST_RADIUS_READ))
ANALYZE = Depends(require_permission(Permission.BLAST_RADIUS_ANALYZE))
WS = Query(..., min_length=1, max_length=128, description="Workspace (tenant) scope; membership is enforced")
DB = Depends(get_database)
_services: Dict[int, BlastRadiusService] = {}


async def get_service(db=DB) -> BlastRadiusService:
    s = _services.get(id(db))
    if s is None:
        s = _services[id(db)] = BlastRadiusService(db)
    return s


Svc = Depends(get_service)


def _guard(fn):
    async def inner(*a, **kw):
        try:
            return await fn(*a, **kw)
        except IntelligenceError as exc:
            raise HTTPException(status_code=exc.status_code, detail=str(exc))
    inner.__name__ = getattr(fn, "__name__", "inner")
    return inner


def _actor(user: Dict[str, Any]) -> str:
    return str(user.get("user_id") or user.get("username") or "unknown")


async def _scope(user: Dict[str, Any], workspace_id: str, db: Any) -> str:
    ws = await enforce_workspace(user, workspace_id, db)
    if not ws:
        raise HTTPException(status_code=422, detail="workspace_id is required")
    return ws


class CorrelateBody(BaseModel):
    binary_analysis_id: str = Field(..., min_length=1, max_length=128)
    asset_id: str = Field(..., min_length=1, max_length=128)


@router.post("/correlate")
async def correlate(body: CorrelateBody, workspace_id: str = WS, user=ANALYZE, db=DB, svc: BlastRadiusService = Svc):
    ws = await _scope(user, workspace_id, db)
    bas = await get_binary_analysis_service()
    analysis = await bas.get_analysis(body.binary_analysis_id)
    if not analysis:
        raise HTTPException(status_code=404, detail=f"Binary analysis {body.binary_analysis_id!r} not found")
    results = analysis.get("results") if isinstance(analysis.get("results"), dict) else {}
    return await _guard(svc.correlate)(ws, body.binary_analysis_id, body.asset_id, results, _actor(user))


@router.get("/{correlation_id}")
async def get_correlation(correlation_id: str, workspace_id: str = WS, user=READ, db=DB, svc: BlastRadiusService = Svc):
    ws = await _scope(user, workspace_id, db)
    correlation = await _guard(svc.get_correlation)(ws, correlation_id)
    analysis_id = correlation.get("analysis_id")
    analysis, paths = None, None
    if analysis_id:
        # BlastRadiusService IS a ReasoningService, so the linked analysis/paths come straight
        # from the existing Phase-3 engine's own storage -- no separate lookup path to maintain.
        analysis = await _guard(svc.get_analysis)(ws, analysis_id)
        paths = await _guard(svc.list_paths)(ws, analysis_id)
    return {"correlation": correlation, "behaviors": correlation.get("behaviors", []), "analysis": analysis, "paths": paths}


# Both spellings: the web app's proxy strips a trailing slash, and the app-wide OPTIONS
# catch-all turns the unmatched slashless GET into a 405 instead of redirecting it.
@router.get("")
@router.get("/", include_in_schema=False)
async def list_correlations(workspace_id: str = WS, limit: int = Query(25, ge=1, le=100), user=READ, db=DB, svc: BlastRadiusService = Svc):
    return {"items": await _guard(svc.list_correlations)(await _scope(user, workspace_id, db), limit)}
