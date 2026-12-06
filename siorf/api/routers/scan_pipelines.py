"""
Scan Pipeline API Router

Saves node graphs (Git repository / recon -> scanners -> filter -> quality gate -> report) and runs
them. Running a pipeline needs ``pipelines:run`` plus the permission of every scanner node in it.
"""

from typing import Any, Dict, List

from fastapi import APIRouter, Depends, File, HTTPException, UploadFile
from pydantic import BaseModel, Field

from siorf.api.auth.dependencies import require_permission
from siorf.api.auth.rbac import Permission, TenantScope
from siorf.api.services.file_service import FileService, get_file_service
from siorf.api.services.scan_tenancy import scan_scope
from siorf.scan_pipeline import runners
from siorf.scan_pipeline.graph import CATALOG, PipelineError
from siorf.scan_pipeline.runners import PipelineForbidden
from siorf.scan_pipeline.service import (
    PipelineBusy,
    PipelineConflict,
    PipelineNotFound,
    ScanPipelineService,
    get_scan_pipeline_service,
)

router = APIRouter(prefix="/api/v1/pipelines", tags=["pipelines"])

_STATUS = {
    PipelineError: 400, PipelineForbidden: 403, PipelineNotFound: 404, PipelineConflict: 409, PipelineBusy: 429,
}


class PipelineBody(BaseModel):
    name: str = Field(..., min_length=1, max_length=120)
    graph: Dict[str, Any]


async def _call(awaitable):
    try:
        return await awaitable
    except tuple(_STATUS) as exc:
        code = next(status for kind, status in _STATUS.items() if isinstance(exc, kind))
        raise HTTPException(status_code=code, detail=str(exc)) from exc


@router.get("/node-types")
async def node_types(
    current_user: Dict[str, Any] = Depends(require_permission(Permission.PIPELINE_READ)),
) -> Dict[str, Any]:
    """The nodes the editor can place, their parameters and allowed connections."""
    return CATALOG


class GraphBody(BaseModel):
    graph: Dict[str, Any]


@router.post("/preflight")
async def preflight(
    body: GraphBody,
    service: ScanPipelineService = Depends(get_scan_pipeline_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.PIPELINE_RUN)),
    scope: TenantScope = Depends(scan_scope),
) -> Dict[str, Any]:
    """The checks a run must pass, without starting one. A refusal is an answer, not an error."""
    try:
        return await _call(service.check(body.graph, scope, current_user))
    except HTTPException as exc:
        return {"ok": False, "problem": str(exc.detail), "code": exc.status_code}


@router.post("/files", status_code=201)
async def upload_node_file(
    file: UploadFile = File(...),
    file_service: FileService = Depends(get_file_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.PIPELINE_RUN)),
) -> Dict[str, Any]:
    """Upload the APK, IPA or binary a node analyses. Only the uploader (or an administrator) can use it."""
    return await file_service.upload_file(
        file, str(current_user.get("user_id", "unknown")), allow_any_type=True)


@router.get("/options")
async def editor_choices(
    service: ScanPipelineService = Depends(get_scan_pipeline_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.PIPELINE_READ)),
    scope: TenantScope = Depends(scan_scope),
) -> Dict[str, Any]:
    """Scanner modules, login profiles and purple-team phases the nodes can pick from."""
    return await _call(runners.choices(runners.Context(db=service.db, scope=scope, user=current_user)))


@router.post("/runs/{run_id}/cancel")
async def cancel_run(
    run_id: str,
    service: ScanPipelineService = Depends(get_scan_pipeline_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.PIPELINE_RUN)),
    scope: TenantScope = Depends(scan_scope),
) -> Dict[str, Any]:
    return await _call(service.cancel_run(run_id, scope))


@router.get("")
async def list_pipelines(
    service: ScanPipelineService = Depends(get_scan_pipeline_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.PIPELINE_READ)),
    scope: TenantScope = Depends(scan_scope),
) -> List[Dict[str, Any]]:
    return await _call(service.list_pipelines(scope))


@router.post("", status_code=201)
async def create_pipeline(
    body: PipelineBody,
    service: ScanPipelineService = Depends(get_scan_pipeline_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.PIPELINE_MANAGE)),
    scope: TenantScope = Depends(scan_scope),
) -> Dict[str, Any]:
    return await _call(service.create_pipeline(
        body.name, body.graph, scope, str(current_user.get("user_id", "unknown"))))


@router.get("/runs/{run_id}")
async def get_run(
    run_id: str,
    service: ScanPipelineService = Depends(get_scan_pipeline_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.PIPELINE_READ)),
    scope: TenantScope = Depends(scan_scope),
) -> Dict[str, Any]:
    """Run status with per-node state; the report is in the report node's detail."""
    return await _call(service.get_run(run_id, scope))


@router.get("/{pipeline_id}")
async def get_pipeline(
    pipeline_id: str,
    service: ScanPipelineService = Depends(get_scan_pipeline_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.PIPELINE_READ)),
    scope: TenantScope = Depends(scan_scope),
) -> Dict[str, Any]:
    return await _call(service.get_pipeline(pipeline_id, scope))


@router.put("/{pipeline_id}")
async def update_pipeline(
    pipeline_id: str,
    body: PipelineBody,
    service: ScanPipelineService = Depends(get_scan_pipeline_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.PIPELINE_MANAGE)),
    scope: TenantScope = Depends(scan_scope),
) -> Dict[str, Any]:
    return await _call(service.update_pipeline(pipeline_id, body.name, body.graph, scope))


@router.delete("/{pipeline_id}")
async def delete_pipeline(
    pipeline_id: str,
    service: ScanPipelineService = Depends(get_scan_pipeline_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.PIPELINE_MANAGE)),
    scope: TenantScope = Depends(scan_scope),
) -> Dict[str, str]:
    await _call(service.delete_pipeline(pipeline_id, scope))
    return {"status": "deleted", "pipeline_id": pipeline_id}


@router.post("/{pipeline_id}/runs", status_code=202)
async def start_run(
    pipeline_id: str,
    service: ScanPipelineService = Depends(get_scan_pipeline_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.PIPELINE_RUN)),
    scope: TenantScope = Depends(scan_scope),
) -> Dict[str, Any]:
    """Start a run in the background. Poll GET /runs/{run_id}."""
    return await _call(service.start_run(pipeline_id, scope, current_user))


@router.get("/{pipeline_id}/runs")
async def list_runs(
    pipeline_id: str,
    service: ScanPipelineService = Depends(get_scan_pipeline_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.PIPELINE_READ)),
    scope: TenantScope = Depends(scan_scope),
) -> List[Dict[str, Any]]:
    return await _call(service.list_runs(pipeline_id, scope))
