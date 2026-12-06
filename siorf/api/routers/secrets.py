"""
Secrets Scan API Router

Accepts an uploaded repository zip and runs secrets detection over the
working tree plus, if a .git directory is present, full commit history
(loose objects + packfiles). Pure static/parsing analysis - never
executes, imports, or subprocesses uploaded content, never shells out to
a real git binary.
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
from siorf.api.services.secrets_service import SecretsService, get_secrets_service
from siorf.api.services.scan_tenancy import scan_scope
from siorf.config import Config
from siorf.code_audit.git_source import GitSourceError, clone_git_source_to_zip
from siorf.secrets_scan import SecretsScanEngine
from siorf.utils.logger import Logger
from siorf.finding_validation.scanner_evidence import with_scanner_evidence
from siorf.billing.entitlements import require_entitlement

router = APIRouter(prefix="/api/v1/secrets", tags=["secrets"])
logger = Logger.get_logger(__name__)


class GitAnalyzeRequest(BaseModel):
    repo_url: str = Field(..., description="HTTPS/SSH/git/file URL. Local paths are config-gated.")
    ref: Optional[str] = Field(None, description="Optional branch, tag, or commit-ish")


def _secrets_config() -> Dict[str, Any]:
    return Config().config.get("secrets", {})


@router.post("/analyze", dependencies=[Depends(require_entitlement("secrets"))])
async def analyze_repository(
    file: UploadFile = File(...),
    secrets_service: SecretsService = Depends(get_secrets_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SECRETS_CREATE)),
    scope: TenantScope = Depends(scan_scope),
) -> Dict[str, Any]:
    """
    Upload a repository zip (working tree, optionally including .git) and
    start a secrets scan.

    Returns immediately with a scan_id; the scan runs in the background.
    Poll GET /{scan_id} or GET /{scan_id}/progress for results.
    """
    filename = file.filename or "upload.zip"
    if not filename.lower().endswith(".zip"):
        raise HTTPException(status_code=400, detail="Only .zip uploads are supported")

    cfg = _secrets_config()
    max_zip_size = int(cfg.get("max_zip_size_bytes", 300 * 1024 * 1024))

    sha256 = hashlib.sha256()
    chunks = []
    total_size = 0
    await file.seek(0)
    while chunk := await file.read(81920):
        total_size += len(chunk)
        if total_size > max_zip_size:
            raise HTTPException(
                status_code=413,
                detail=f"Upload exceeds max size of {max_zip_size} bytes",
            )
        sha256.update(chunk)
        chunks.append(chunk)
    zip_bytes = b"".join(chunks)

    if not zip_bytes:
        raise HTTPException(status_code=400, detail="Uploaded file is empty")

    file_hash = sha256.hexdigest()
    scan_id = str(uuid.uuid4())

    await secrets_service.save_scan(
        scan_id=scan_id,
        file_path=filename,
        file_hash=file_hash,
        results={},
        status="running",
        tenant_workspace_id=scope.workspace_id,
        progress={"stage": "queued", "progress": 0.0},
    )

    await launch_upload_scan(
        "secrets", _run_scan_background, dict(
            scan_id=scan_id,
            zip_bytes=zip_bytes,
            filename=filename,
            file_hash=file_hash,
            secrets_service=secrets_service,
        ), spawn=asyncio.create_task,
    )

    return {
        "scan_id": scan_id,
        "status": "running",
        "message": "Secrets scan started",
    }


@router.post("/analyze-git", dependencies=[Depends(require_entitlement("secrets"))])
async def analyze_git_repository(
    payload: GitAnalyzeRequest,
    secrets_service: SecretsService = Depends(get_secrets_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SECRETS_CREATE)),
    scope: TenantScope = Depends(scan_scope),
) -> Dict[str, Any]:
    """Clone a Git repository and start a working-tree + .git-history secrets scan."""
    cfg = _secrets_config()
    if not cfg.get("git_enabled", True):
        raise HTTPException(status_code=403, detail="Git ingestion is disabled")
    try:
        snapshot = await clone_git_source_to_zip(
            payload.repo_url,
            ref=payload.ref,
            clone_depth=int(cfg.get("git_clone_depth", 0)),
            timeout_seconds=float(cfg.get("git_timeout_seconds", 120.0)),
            max_zip_size_bytes=int(cfg.get("git_max_zip_size_bytes", cfg.get("max_zip_size_bytes", 300 * 1024 * 1024))),
            allow_local_paths=bool(cfg.get("git_allow_local_paths", False)),
        )
    except GitSourceError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    file_hash = hashlib.sha256(snapshot.zip_bytes).hexdigest()
    scan_id = str(uuid.uuid4())
    await secrets_service.save_scan(
        scan_id=scan_id,
        file_path=f"git:{payload.repo_url}@{snapshot.resolved_ref}",
        file_hash=file_hash,
        results={},
        status="running",
        tenant_workspace_id=scope.workspace_id,
        progress={"stage": "queued", "progress": 0.0, "source": "git"},
    )
    await launch_upload_scan(
        "secrets", _run_scan_background, dict(
            scan_id=scan_id,
            zip_bytes=snapshot.zip_bytes,
            filename=snapshot.filename,
            file_hash=file_hash,
            secrets_service=secrets_service,
        ), spawn=asyncio.create_task,
    )
    return {
        "scan_id": scan_id,
        "status": "running",
        "source": "git",
        "resolved_ref": snapshot.resolved_ref,
        "message": "Git secrets scan started",
    }


async def _run_scan_background(
    scan_id: str,
    zip_bytes: bytes,
    filename: str,
    file_hash: str,
    secrets_service: SecretsService,
) -> None:
    cfg = _secrets_config()
    timeout_seconds = float(cfg.get("timeout_seconds", 600.0))
    engine = SecretsScanEngine(config=cfg)

    async def progress_callback(stage: str, progress: float) -> None:
        try:
            await secrets_service.update_scan_status(
                scan_id,
                "running",
                {"stage": stage, "progress": progress, "percentage": int(progress * 100)},
            )
        except Exception as exc:  # noqa: BLE001
            logger.debug("Progress callback error for %s: %s", scan_id, exc)

    try:
        results = await asyncio.wait_for(
            engine.analyze_upload(zip_bytes, filename, progress_callback=progress_callback),
            timeout=timeout_seconds,
        )
        results = await AIReviewService().enrich_module_results("secrets", results)
        await secrets_service.save_scan(
            scan_id=scan_id,
            file_path=filename,
            file_hash=file_hash,
            results=results,
            status="completed",
            progress={"stage": "complete", "progress": 1.0, "percentage": 100},
        )
    except asyncio.TimeoutError:
        logger.error("Secrets scan timeout for %s after %ss", scan_id, timeout_seconds)
        await secrets_service.update_scan_status(
            scan_id,
            "failed",
            {"stage": "timeout", "error": f"Scan timed out after {timeout_seconds}s"},
        )
    except ValueError as exc:
        logger.warning("Secrets scan validation error for %s: %s", scan_id, exc)
        await secrets_service.update_scan_status(
            scan_id, "failed", {"stage": "failed", "error": str(exc)}
        )
    except Exception as exc:  # noqa: BLE001
        logger.error("Background secrets scan failed for %s: %s", scan_id, exc, exc_info=True)
        await secrets_service.update_scan_status(
            scan_id, "failed", {"stage": "failed", "error": str(exc)}
        )


@router.get("")
async def list_scans(
    status: Optional[str] = Query(None, description="Filter by status"),
    limit: int = Query(50, ge=1, le=1000),
    offset: int = Query(0, ge=0),
    secrets_service: SecretsService = Depends(get_secrets_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SECRETS_READ)),
    scope: TenantScope = Depends(scan_scope),
) -> List[Dict[str, Any]]:
    """List secrets scans (lightweight - no full findings payload)."""
    return await secrets_service.list_scans(status=status, limit=limit, offset=offset, scope=scope)


@router.get("/{scan_id}")
async def get_scan_results(
    scan_id: str,
    secrets_service: SecretsService = Depends(get_secrets_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SECRETS_READ)),
    scope: TenantScope = Depends(scan_scope),
) -> Dict[str, Any]:
    """Get full secrets scan results."""
    result = await secrets_service.get_scan(scan_id, scope)
    if not result:
        raise HTTPException(status_code=404, detail="Scan not found")
    return with_scanner_evidence(result, {"findings": "secret"})


@router.get("/{scan_id}/progress")
async def get_scan_progress(
    scan_id: str,
    secrets_service: SecretsService = Depends(get_secrets_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SECRETS_READ)),
    scope: TenantScope = Depends(scan_scope),
) -> Dict[str, Any]:
    """Lightweight polling endpoint - status/progress/statistics only, no full findings list."""
    result = await secrets_service.get_scan_progress_only(scan_id, scope)
    if not result:
        raise HTTPException(status_code=404, detail="Scan not found")
    return result


@router.get("/{scan_id}/export.pdf")
async def export_scan_pdf(
    scan_id: str,
    secrets_service: SecretsService = Depends(get_secrets_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SECRETS_READ)),
    scope: TenantScope = Depends(scan_scope),
) -> Response:
    """Download a professional Anaveshak secrets report."""
    result = await secrets_service.get_scan(scan_id, scope)
    if not result:
        raise HTTPException(status_code=404, detail="Scan not found")
    from siorf.reporting.module_report import build_module_report_pdf

    pdf = build_module_report_pdf(
        module_name="Secrets",
        target=str(result.get("file_path") or scan_id),
        result=result,
        item_keys=("findings", "secrets", "leaks"),
    )
    return Response(
        content=pdf,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="anaveshak-secrets-{scan_id}.pdf"'},
    )


@router.delete("/{scan_id}")
async def delete_scan(
    scan_id: str,
    secrets_service: SecretsService = Depends(get_secrets_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SECRETS_DELETE)),
    scope: TenantScope = Depends(scan_scope),
) -> Dict[str, Any]:
    """Delete a secrets scan record."""
    existing = await secrets_service.get_scan(scan_id, scope)
    if not existing:
        raise HTTPException(status_code=404, detail="Scan not found")
    await secrets_service.delete_scan(scan_id, scope)
    return {"status": "deleted", "scan_id": scan_id}
