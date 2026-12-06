"""
CSPM API Router

Three independent scan modes, each with its own analyze endpoint:
- POST /analyze/terraform - .tf/.tf.json files, or a zip of them
- POST /analyze/cloudformation - CloudFormation JSON/YAML templates
- POST /analyze/helm - a Helm chart directory (values.yaml + templates/) as a zip

Pure static parsing - never executes, imports, or subprocesses uploaded
content, never shells out to terraform/aws/helm binaries.
"""

import asyncio
import hashlib
import uuid
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, File, HTTPException, Query, Response, UploadFile
from pydantic import BaseModel, Field

from siorf.durable_queue.runtime import launch_upload_scan
from siorf.api.auth.dependencies import require_permission
from siorf.api.auth.rbac import Permission, TenantScope
from siorf.api.services.ai_review_service import AIReviewService
from siorf.api.services.cspm_service import CSPMService, get_cspm_service
from siorf.api.services.scan_tenancy import scan_scope
from siorf.code_audit.git_source import GitSourceError, clone_git_source_to_zip
from siorf.config import Config
from siorf.cspm import CSPMEngine
from siorf.utils.logger import Logger
from siorf.finding_validation.scanner_evidence import with_scanner_evidence
from siorf.billing.entitlements import require_entitlement

router = APIRouter(prefix="/api/v1/cspm", tags=["cspm"])
logger = Logger.get_logger(__name__)


class GitAnalyzeRequest(BaseModel):
    repo_url: str = Field(..., description="HTTPS/SSH/git/file URL. Local paths are config-gated.")
    ref: Optional[str] = Field(None, description="Optional branch, tag, or commit-ish")
    modes: Optional[List[str]] = Field(None, description="Optional subset: terraform, cloudformation, helm")


def _cspm_config() -> Dict[str, Any]:
    return Config().config.get("cspm", {})


async def _read_upload(file: UploadFile, max_size: int) -> tuple:
    sha256 = hashlib.sha256()
    chunks = []
    total_size = 0
    await file.seek(0)
    while chunk := await file.read(81920):
        total_size += len(chunk)
        if total_size > max_size:
            raise HTTPException(
                status_code=413, detail=f"Upload exceeds max size of {max_size} bytes"
            )
        sha256.update(chunk)
        chunks.append(chunk)
    data = b"".join(chunks)
    if not data:
        raise HTTPException(status_code=400, detail="Uploaded file is empty")
    return data, sha256.hexdigest()


async def _start_scan(
    scan_mode: str, filename: str, data: bytes, file_hash: str, cspm_service: CSPMService,
    tenant_workspace_id: str,
) -> Dict[str, Any]:
    scan_id = str(uuid.uuid4())
    await cspm_service.save_scan(
        scan_id=scan_id, scan_mode=scan_mode, file_path=filename, file_hash=file_hash,
        results={}, status="running", progress={"stage": "queued", "progress": 0.0},
        tenant_workspace_id=tenant_workspace_id,
    )
    await launch_upload_scan(
        "cspm", _run_scan_background, dict(
            scan_id=scan_id,
            scan_mode=scan_mode,
            data=data,
            filename=filename,
            file_hash=file_hash,
            cspm_service=cspm_service,
        ), spawn=asyncio.create_task,
    )
    return {"scan_id": scan_id, "status": "running", "message": f"{scan_mode} scan started"}


async def _run_scan_background(
    scan_id: str, scan_mode: str, data: bytes, filename: str, file_hash: str,
    cspm_service: CSPMService,
) -> None:
    cfg = _cspm_config()
    timeout_seconds = float(cfg.get("timeout_seconds", 300.0))
    engine = CSPMEngine(config=cfg)

    async def progress_callback(stage: str, progress: float) -> None:
        try:
            await cspm_service.update_scan_status(
                scan_id, "running",
                {"stage": stage, "progress": progress, "percentage": int(progress * 100)},
            )
        except Exception as exc:  # noqa: BLE001
            logger.debug("Progress callback error for %s: %s", scan_id, exc)

    try:
        if scan_mode == "terraform":
            coro = engine.scan_terraform(data, filename, progress_callback=progress_callback)
        elif scan_mode == "cloudformation":
            coro = engine.scan_cloudformation(data, filename, progress_callback=progress_callback)
        else:
            coro = engine.scan_helm(data, filename, progress_callback=progress_callback)
        results = await asyncio.wait_for(coro, timeout=timeout_seconds)
        results = await AIReviewService().enrich_module_results("cspm", results)
        await cspm_service.save_scan(
            scan_id=scan_id, scan_mode=scan_mode, file_path=filename, file_hash=file_hash,
            results=results, status="completed",
            progress={"stage": "complete", "progress": 1.0, "percentage": 100},
        )
    except asyncio.TimeoutError:
        logger.error("CSPM scan timeout for %s after %ss", scan_id, timeout_seconds)
        await cspm_service.update_scan_status(
            scan_id, "failed",
            {"stage": "timeout", "error": f"Scan timed out after {timeout_seconds}s"},
        )
    except ValueError as exc:
        logger.warning("CSPM scan validation error for %s: %s", scan_id, exc)
        await cspm_service.update_scan_status(
            scan_id, "failed", {"stage": "failed", "error": str(exc)}
        )
    except Exception as exc:  # noqa: BLE001
        logger.error("Background CSPM scan failed for %s: %s", scan_id, exc, exc_info=True)
        await cspm_service.update_scan_status(
            scan_id, "failed", {"stage": "failed", "error": str(exc)}
        )


@router.post("/analyze/terraform", dependencies=[Depends(require_entitlement("cspm"))])
async def analyze_terraform(
    file: UploadFile = File(...),
    cspm_service: CSPMService = Depends(get_cspm_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.CSPM_CREATE)),
    scope: TenantScope = Depends(scan_scope),
) -> Dict[str, Any]:
    """Upload a .tf/.tf.json file (or a zip of them) and start a Terraform misconfig scan."""
    filename = file.filename or "main.tf"
    cfg = _cspm_config()
    max_size = int(cfg.get("max_zip_size_bytes", 50 * 1024 * 1024))
    data, file_hash = await _read_upload(file, max_size)
    return await _start_scan("terraform", filename, data, file_hash, cspm_service, scope.workspace_id)


@router.post("/analyze/cloudformation", dependencies=[Depends(require_entitlement("cspm"))])
async def analyze_cloudformation(
    file: UploadFile = File(...),
    cspm_service: CSPMService = Depends(get_cspm_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.CSPM_CREATE)),
    scope: TenantScope = Depends(scan_scope),
) -> Dict[str, Any]:
    """Upload a CloudFormation template (JSON/YAML, or a zip of them) and start a scan."""
    filename = file.filename or "template.json"
    cfg = _cspm_config()
    max_size = int(cfg.get("max_zip_size_bytes", 50 * 1024 * 1024))
    data, file_hash = await _read_upload(file, max_size)
    return await _start_scan("cloudformation", filename, data, file_hash, cspm_service, scope.workspace_id)


@router.post("/analyze/helm", dependencies=[Depends(require_entitlement("cspm"))])
async def analyze_helm(
    file: UploadFile = File(...),
    cspm_service: CSPMService = Depends(get_cspm_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.CSPM_CREATE)),
    scope: TenantScope = Depends(scan_scope),
) -> Dict[str, Any]:
    """
    Upload a Helm chart as a zip (values.yaml + templates/) and start a scan.
    Template files using Go-template control flow (if/range/with/define)
    are skipped rather than guessed at - see siorf/cspm/helm_parser.py.
    """
    filename = file.filename or "chart.zip"
    if not filename.lower().endswith(".zip"):
        raise HTTPException(status_code=400, detail="Helm charts must be uploaded as a .zip")
    cfg = _cspm_config()
    max_size = int(cfg.get("max_zip_size_bytes", 50 * 1024 * 1024))
    data, file_hash = await _read_upload(file, max_size)
    return await _start_scan("helm", filename, data, file_hash, cspm_service, scope.workspace_id)


@router.post("/analyze-git", dependencies=[Depends(require_entitlement("cspm"))])
async def analyze_git_repository(
    payload: GitAnalyzeRequest,
    cspm_service: CSPMService = Depends(get_cspm_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.CSPM_CREATE)),
    scope: TenantScope = Depends(scan_scope),
) -> Dict[str, Any]:
    """Clone a Git repository and start Terraform/CloudFormation/Helm scans over the snapshot."""
    cfg = _cspm_config()
    if not cfg.get("git_enabled", True):
        raise HTTPException(status_code=403, detail="Git ingestion is disabled")
    try:
        snapshot = await clone_git_source_to_zip(
            payload.repo_url,
            ref=payload.ref,
            timeout_seconds=float(cfg.get("git_timeout_seconds", 120.0)),
            max_zip_size_bytes=int(cfg.get("git_max_zip_size_bytes", cfg.get("max_zip_size_bytes", 50 * 1024 * 1024))),
            allow_local_paths=bool(cfg.get("git_allow_local_paths", False)),
        )
    except GitSourceError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    requested = set(payload.modes or ["terraform", "cloudformation", "helm"])
    valid = {"terraform", "cloudformation", "helm"}
    modes = [mode for mode in ("terraform", "cloudformation", "helm") if mode in requested and mode in valid]
    if not modes:
        raise HTTPException(status_code=400, detail="No valid CSPM modes requested")

    file_hash = hashlib.sha256(snapshot.zip_bytes).hexdigest()
    scans = []
    for mode in modes:
        started = await _start_scan(
            mode,
            f"git:{payload.repo_url}@{snapshot.resolved_ref}:{snapshot.filename}",
            snapshot.zip_bytes,
            file_hash,
            cspm_service,
            scope.workspace_id,
        )
        scans.append({**started, "scan_mode": mode})

    return {
        "status": "running",
        "source": "git",
        "resolved_ref": snapshot.resolved_ref,
        "scan_ids": [scan["scan_id"] for scan in scans],
        "scans": scans,
        "message": f"Started {len(scans)} CSPM scan(s) from Git repository",
    }


@router.get("")
async def list_scans(
    scan_mode: Optional[str] = Query(None, description="Filter by scan_mode"),
    status: Optional[str] = Query(None, description="Filter by status"),
    limit: int = Query(50, ge=1, le=1000),
    offset: int = Query(0, ge=0),
    cspm_service: CSPMService = Depends(get_cspm_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.CSPM_READ)),
    scope: TenantScope = Depends(scan_scope),
) -> List[Dict[str, Any]]:
    """List CSPM scans (lightweight - no full findings payload)."""
    return await cspm_service.list_scans(
        scan_mode=scan_mode, status=status, limit=limit, offset=offset, scope=scope
    )


@router.get("/{scan_id}")
async def get_scan_results(
    scan_id: str,
    cspm_service: CSPMService = Depends(get_cspm_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.CSPM_READ)),
    scope: TenantScope = Depends(scan_scope),
) -> Dict[str, Any]:
    """Get full CSPM scan results."""
    result = await cspm_service.get_scan(scan_id, scope)
    if not result:
        raise HTTPException(status_code=404, detail="Scan not found")
    return with_scanner_evidence(result, {"findings": "cspm"})


@router.get("/{scan_id}/progress")
async def get_scan_progress(
    scan_id: str,
    cspm_service: CSPMService = Depends(get_cspm_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.CSPM_READ)),
    scope: TenantScope = Depends(scan_scope),
) -> Dict[str, Any]:
    """Lightweight polling endpoint - status/progress/statistics only, no full findings list."""
    result = await cspm_service.get_scan_progress_only(scan_id, scope)
    if not result:
        raise HTTPException(status_code=404, detail="Scan not found")
    return result


@router.get("/{scan_id}/export.pdf")
async def export_scan_pdf(
    scan_id: str,
    cspm_service: CSPMService = Depends(get_cspm_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.CSPM_READ)),
    scope: TenantScope = Depends(scan_scope),
) -> Response:
    """Download a professional Anaveshak CSPM report."""
    result = await cspm_service.get_scan(scan_id, scope)
    if not result:
        raise HTTPException(status_code=404, detail="Scan not found")
    from siorf.reporting.module_report import build_module_report_pdf

    pdf = build_module_report_pdf(
        module_name="CSPM",
        target=str(result.get("file_path") or result.get("scan_mode") or scan_id),
        result=result,
        item_keys=("findings", "issues", "misconfigurations", "resources"),
    )
    return Response(
        content=pdf,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="anaveshak-cspm-{scan_id}.pdf"'},
    )


@router.delete("/{scan_id}")
async def delete_scan(
    scan_id: str,
    cspm_service: CSPMService = Depends(get_cspm_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.CSPM_DELETE)),
    scope: TenantScope = Depends(scan_scope),
) -> Dict[str, Any]:
    """Delete a CSPM scan record."""
    existing = await cspm_service.get_scan(scan_id, scope)
    if not existing:
        raise HTTPException(status_code=404, detail="Scan not found")
    await cspm_service.delete_scan(scan_id, scope)
    return {"status": "deleted", "scan_id": scan_id}
