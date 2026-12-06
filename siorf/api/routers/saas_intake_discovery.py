"""
SaaS Intake Discovery API Router - auto-populates a SaaS intake profile from
a URL/domain (via the recon engine) or an uploaded codebase zip (via the
same static route/auth-keyword detection code_audit uses).

Every discovery run only ever produces a stored "candidate" suggestion - it
is never written into an intake automatically. POST /{job_id}/apply is the
sole path data can reach an intake through, and it requires the caller to
explicitly say which top-level fields to accept. URL discovery reuses the
exact authorized_targets gate recon.py enforces: a target that isn't listed
there is rejected before any network I/O, same as recon.
"""

import asyncio
import hashlib
import uuid
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile
from pydantic import BaseModel, Field

from siorf.api.auth.dependencies import require_permission
from siorf.api.auth.rbac import Permission, TenantScope
from siorf.api.routers.saas_intake import intake_scope
from siorf.api.services.recon_service import ReconService, get_recon_service
from siorf.api.services.saas_intake_discovery_mapping import (
    map_recon_to_intake_candidate,
    map_zip_analysis_to_intake_candidate,
)
from siorf.api.services.saas_intake_discovery_service import (
    SaaSIntakeDiscoveryService,
    get_saas_intake_discovery_service,
)
from siorf.api.services.saas_intake_service import SaaSIntakeService, get_saas_intake_service
from siorf.code_audit.deep_review import detect_auth_business_controls, detect_routes
from siorf.code_audit.tree_walker import ExtractedFile, ZipBombError, extract_source_files
from siorf.config import Config
from siorf.durable_queue.authz import actor
from siorf.durable_queue.runtime import launch
from siorf.recon import ReconEngine, ReconError
from siorf.storage.authorized_targets_repository import AuthorizedTargetsRepository
from siorf.utils.logger import Logger
from siorf.billing.entitlements import require_entitlement

router = APIRouter(prefix="/api/v1/saas-intake-discovery", tags=["saas-intake-discovery"])
logger = Logger.get_logger(__name__)

_authorized_targets_repo: Optional[AuthorizedTargetsRepository] = None


async def _get_authorized_targets_repo() -> AuthorizedTargetsRepository:
    global _authorized_targets_repo
    if _authorized_targets_repo is None:
        from siorf.api.dependencies import get_database

        db = await get_database()
        _authorized_targets_repo = AuthorizedTargetsRepository(db)
    return _authorized_targets_repo


def _discovery_config() -> Dict[str, Any]:
    return Config().config.get("saas_intake_discovery", {})


class UrlDiscoveryRequest(BaseModel):
    target: str = Field(..., description="Root domain/URL to run recon against - must be an active authorized_targets entry")
    intake_id: Optional[str] = Field(None, description="Existing intake to associate this discovery job with")
    deep_scan: bool = Field(False, description="Reserved for parity with /recon/start; not used by discovery mapping today")


class ApplyDiscoveryRequest(BaseModel):
    intake_id: str = Field(..., description="Intake to merge accepted discovery fields into")
    accepted_fields: Dict[str, bool] = Field(
        default_factory=dict,
        description="Per top-level-field accept flags, e.g. {'domains': true, 'api_endpoints': false}",
    )


@router.post("/url", dependencies=[Depends(require_entitlement("recon"))])
async def start_url_discovery(
    body: UrlDiscoveryRequest,
    discovery_service: SaaSIntakeDiscoveryService = Depends(get_saas_intake_discovery_service),
    recon_service: ReconService = Depends(get_recon_service),
    intake_service: SaaSIntakeService = Depends(get_saas_intake_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SAAS_INTAKE_DISCOVERY_CREATE)),
    scope: TenantScope = Depends(intake_scope),
) -> Dict[str, Any]:
    """
    Start a recon-backed discovery run against an authorized target.

    Returns immediately with a job_id; discovery runs in the background.
    Poll GET /{job_id}/progress or GET /{job_id} for the resulting candidate.
    """
    target = (body.target or "").strip()
    if not target:
        raise HTTPException(status_code=400, detail="Target must not be empty")

    cfg = _discovery_config()
    if not cfg.get("enabled", True):
        raise HTTPException(status_code=403, detail="SaaS intake discovery is disabled on this instance")

    tenant_workspace_id: Optional[str] = scope.workspace_id
    if body.intake_id:
        intake = await intake_service.get_profile(body.intake_id, scope=scope)
        if not intake:
            raise HTTPException(status_code=404, detail="SaaS intake profile not found")
        # A job follows its intake: one for a legacy intake stays administrator-only.
        tenant_workspace_id = intake["tenant_workspace_id"]

    authorized_targets_repo = await _get_authorized_targets_repo()
    is_authorized, _ = await authorized_targets_repo.is_authorized(target)
    if not is_authorized:
        raise HTTPException(
            status_code=403,
            detail={
                "error": "target_not_authorized",
                "target": target,
                "message": f"{target} is not an authorized target. Add it under Authorized Targets before running discovery.",
            },
        )

    job_id = str(uuid.uuid4())
    await discovery_service.save_job(
        job_id=job_id,
        intake_id=body.intake_id,
        source_type="url_recon",
        source_ref=target,
        status="running",
        progress={"stage": "queued", "progress": 0.0},
        created_by=current_user.get("user_id", "unknown"),
        tenant_workspace_id=tenant_workspace_id,
    )

    job = {"job_id": job_id, "target": target, "created_by": current_user.get("user_id", "unknown"),
           "tenant_workspace_id": tenant_workspace_id}
    await launch(
        "saas_url", job_id,
        lambda: _run_url_discovery_background(
            discovery_service=discovery_service, recon_service=recon_service,
            authorized_targets_repo=authorized_targets_repo, **job),
        {"args": job, "who": actor(
            current_user, Permission.SAAS_INTAKE_DISCOVERY_CREATE.value,
            workspace_id=tenant_workspace_id)},
        owner_id=current_user.get("user_id"), spawn=asyncio.create_task,
    )

    return {"job_id": job_id, "status": "running", "message": "Discovery started"}


async def _run_url_discovery_background(
    job_id: str,
    target: str,
    discovery_service: SaaSIntakeDiscoveryService,
    recon_service: ReconService,
    authorized_targets_repo: AuthorizedTargetsRepository,
    created_by: str,
    tenant_workspace_id: Optional[str] = None,
) -> None:
    cfg = _discovery_config()
    timeout_seconds = float(cfg.get("url_timeout_seconds", 1800.0))
    engine = ReconEngine(config=Config().config.get("recon", {}), authorized_targets_repo=authorized_targets_repo)

    updates: set = set()  # progress writes still in flight

    def progress_callback(stage: str, progress: float) -> None:
        async def _update() -> None:
            try:
                await discovery_service.update_job_status(
                    job_id,
                    "running",
                    {"stage": stage, "progress": progress, "percentage": int(progress * 100)},
                )
            except Exception as exc:  # noqa: BLE001
                logger.debug("Progress callback error for %s: %s", job_id, exc)

        try:
            task = asyncio.create_task(_update())
            updates.add(task)
            task.add_done_callback(updates.discard)
        except Exception as exc:  # noqa: BLE001
            logger.debug("Progress callback scheduling error for %s: %s", job_id, exc)

    try:
        try:
            recon_results = await asyncio.wait_for(
                engine.run_recon(target, progress_callback=progress_callback),
                timeout=timeout_seconds,
            )
        finally:
            await asyncio.gather(*updates, return_exceptions=True)
        recon_scan_id = str(uuid.uuid4())
        await recon_service.save_scan(
            scan_id=recon_scan_id,
            target=target,
            results=recon_results,
            status="completed",
            progress={"stage": "complete", "progress": 1.0, "percentage": 100},
            created_by=created_by,
            tenant_workspace_id=tenant_workspace_id,
        )
        candidate = map_recon_to_intake_candidate(target, recon_results)
        await discovery_service.complete_job(
            job_id=job_id,
            candidate=candidate,
            progress={"stage": "complete", "progress": 1.0, "percentage": 100},
            recon_scan_id=recon_scan_id,
        )
    except ReconError as exc:
        logger.warning("Discovery recon %s failed for %s: %s", exc.code, job_id, exc)
        await discovery_service.update_job_status(job_id, "failed", {"stage": exc.code, "error": str(exc)})
    except asyncio.TimeoutError:
        logger.error("Discovery recon timeout for %s after %ss", job_id, timeout_seconds)
        await discovery_service.update_job_status(
            job_id, "failed", {"stage": "timeout", "error": f"Discovery timed out after {timeout_seconds}s"}
        )
    except Exception as exc:  # noqa: BLE001
        logger.error("Background URL discovery failed for %s: %s", job_id, exc, exc_info=True)
        await discovery_service.update_job_status(job_id, "failed", {"stage": "failed", "error": str(exc)})


@router.post("/zip", dependencies=[Depends(require_entitlement("code_audit"))])
async def start_zip_discovery(
    file: UploadFile = File(...),
    intake_id: Optional[str] = Form(None),
    discovery_service: SaaSIntakeDiscoveryService = Depends(get_saas_intake_discovery_service),
    intake_service: SaaSIntakeService = Depends(get_saas_intake_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SAAS_INTAKE_DISCOVERY_CREATE)),
    scope: TenantScope = Depends(intake_scope),
) -> Dict[str, Any]:
    """
    Upload a codebase zip and start a static route/auth-keyword discovery run.

    Returns immediately with a job_id; analysis runs in the background.
    Poll GET /{job_id}/progress or GET /{job_id} for the resulting candidate.
    """
    filename = file.filename or "upload.zip"
    if not filename.lower().endswith(".zip"):
        raise HTTPException(status_code=400, detail="Only .zip uploads are supported")

    cfg = _discovery_config()
    if not cfg.get("enabled", True):
        raise HTTPException(status_code=403, detail="SaaS intake discovery is disabled on this instance")
    max_zip_size = int(cfg.get("max_zip_size_bytes", 100 * 1024 * 1024))

    tenant_workspace_id: Optional[str] = scope.workspace_id
    if intake_id:
        intake = await intake_service.get_profile(intake_id, scope=scope)
        if not intake:
            raise HTTPException(status_code=404, detail="SaaS intake profile not found")
        tenant_workspace_id = intake["tenant_workspace_id"]

    sha256 = hashlib.sha256()
    chunks = []
    total_size = 0
    await file.seek(0)
    while chunk := await file.read(81920):
        total_size += len(chunk)
        if total_size > max_zip_size:
            raise HTTPException(status_code=413, detail=f"Upload exceeds max size of {max_zip_size} bytes")
        sha256.update(chunk)
        chunks.append(chunk)
    zip_bytes = b"".join(chunks)

    if not zip_bytes:
        raise HTTPException(status_code=400, detail="Uploaded file is empty")

    job_id = str(uuid.uuid4())
    await discovery_service.save_job(
        job_id=job_id,
        intake_id=intake_id,
        source_type="codebase_zip",
        source_ref=filename,
        status="running",
        progress={"stage": "queued", "progress": 0.0},
        created_by=current_user.get("user_id", "unknown"),
        tenant_workspace_id=tenant_workspace_id,
    )

    await launch(
        "saas_zip", job_id,
        lambda: _run_zip_discovery_background(
            job_id=job_id, zip_bytes=zip_bytes, discovery_service=discovery_service),
        {"job_id": job_id}, blob=zip_bytes, owner_id=current_user.get("user_id"),
        spawn=asyncio.create_task,
    )

    return {"job_id": job_id, "status": "running", "message": "Discovery started"}


async def _run_zip_discovery_background(
    job_id: str,
    zip_bytes: bytes,
    discovery_service: SaaSIntakeDiscoveryService,
) -> None:
    cfg = _discovery_config()
    timeout_seconds = float(cfg.get("zip_timeout_seconds", 300.0))

    async def _analyze() -> Dict[str, Any]:
        files: List[ExtractedFile]
        files, skipped = extract_source_files(
            zip_bytes,
            max_total_uncompressed_bytes=int(cfg.get("max_total_uncompressed_bytes", 200 * 1024 * 1024)),
            max_file_count=int(cfg.get("max_file_count", 5000)),
            max_file_size_bytes=int(cfg.get("max_file_size_bytes", 2 * 1024 * 1024)),
            max_depth=int(cfg.get("max_depth", 20)),
        )
        texts = {f.path: f.content for f in files}
        routes = detect_routes(texts)
        auth_signals = detect_auth_business_controls(texts)
        return map_zip_analysis_to_intake_candidate(
            routes=routes,
            auth_signals=auth_signals,
            files_scanned=len(files),
            files_skipped=skipped,
        )

    try:
        candidate = await asyncio.wait_for(_analyze(), timeout=timeout_seconds)
        await discovery_service.complete_job(
            job_id=job_id,
            candidate=candidate,
            progress={"stage": "complete", "progress": 1.0, "percentage": 100},
        )
    except (ZipBombError, ValueError) as exc:
        logger.warning("Zip discovery rejected for %s: %s", job_id, exc)
        await discovery_service.update_job_status(job_id, "failed", {"stage": "invalid_archive", "error": str(exc)})
    except asyncio.TimeoutError:
        logger.error("Zip discovery timeout for %s after %ss", job_id, timeout_seconds)
        await discovery_service.update_job_status(
            job_id, "failed", {"stage": "timeout", "error": f"Discovery timed out after {timeout_seconds}s"}
        )
    except Exception as exc:  # noqa: BLE001
        logger.error("Background zip discovery failed for %s: %s", job_id, exc, exc_info=True)
        await discovery_service.update_job_status(job_id, "failed", {"stage": "failed", "error": str(exc)})


@router.get("/intake/{intake_id}")
async def list_discovery_jobs_for_intake(
    intake_id: str,
    discovery_service: SaaSIntakeDiscoveryService = Depends(get_saas_intake_discovery_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SAAS_INTAKE_DISCOVERY_READ)),
    intake_service: SaaSIntakeService = Depends(get_saas_intake_service),
    scope: TenantScope = Depends(intake_scope),
) -> List[Dict[str, Any]]:
    """List discovery jobs run against an intake, most recent first."""
    if not await intake_service.get_profile(intake_id, scope=scope):
        raise HTTPException(status_code=404, detail="SaaS intake profile not found")
    return await discovery_service.list_jobs_for_intake(intake_id, scope=scope)


@router.get("/{job_id}")
async def get_discovery_job(
    job_id: str,
    discovery_service: SaaSIntakeDiscoveryService = Depends(get_saas_intake_discovery_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SAAS_INTAKE_DISCOVERY_READ)),
    scope: TenantScope = Depends(intake_scope),
) -> Dict[str, Any]:
    """Get a full discovery job, including its candidate suggestion payload."""
    result = await discovery_service.get_job(job_id, scope=scope)
    if not result:
        raise HTTPException(status_code=404, detail="Discovery job not found")
    return result


@router.get("/{job_id}/progress")
async def get_discovery_job_progress(
    job_id: str,
    discovery_service: SaaSIntakeDiscoveryService = Depends(get_saas_intake_discovery_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SAAS_INTAKE_DISCOVERY_READ)),
    scope: TenantScope = Depends(intake_scope),
) -> Dict[str, Any]:
    """Lightweight polling endpoint - status/progress only, no candidate payload."""
    result = await discovery_service.get_job_progress_only(job_id, scope=scope)
    if not result:
        raise HTTPException(status_code=404, detail="Discovery job not found")
    return result


@router.post("/{job_id}/apply")
async def apply_discovery_job(
    job_id: str,
    body: ApplyDiscoveryRequest,
    discovery_service: SaaSIntakeDiscoveryService = Depends(get_saas_intake_discovery_service),
    intake_service: SaaSIntakeService = Depends(get_saas_intake_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SAAS_INTAKE_DISCOVERY_APPLY)),
    scope: TenantScope = Depends(intake_scope),
) -> Dict[str, Any]:
    """
    Merge accepted candidate fields from a completed discovery job into an
    intake. Only fields explicitly listed as true in accepted_fields are
    applied; list-valued fields are unioned with the intake's existing
    values (never overwritten), and auth_methods flags are only ever set to
    true when accepted - never forced false from an absent signal.
    """
    job = await discovery_service.get_job(job_id, scope=scope)
    if not job:
        raise HTTPException(status_code=404, detail="Discovery job not found")
    if job.get("status") != "completed":
        raise HTTPException(status_code=409, detail="Discovery job is not completed yet")
    if job.get("intake_id") and job["intake_id"] != body.intake_id:
        raise HTTPException(status_code=409, detail="Discovery job belongs to a different SaaS intake profile")

    intake = await intake_service.get_profile(body.intake_id, scope=scope)
    if not intake:
        raise HTTPException(status_code=404, detail="SaaS intake profile not found")

    candidate_fields: Dict[str, Any] = (job.get("candidate") or {}).get("fields") or {}
    applied_keys: List[str] = []
    skipped_keys: List[str] = []
    payload: Dict[str, Any] = {}

    list_fields = {"domains", "subdomains", "api_endpoints", "mobile_api_endpoints", "cloud_assets"}

    for key, field in candidate_fields.items():
        if not body.accepted_fields.get(key):
            skipped_keys.append(key)
            continue
        suggested = field.get("suggested")
        if key in list_fields and isinstance(suggested, list):
            existing = intake.get(key) or []
            merged = list(existing)
            seen = {str(v).strip().lower() for v in existing}
            for value in suggested:
                normalized = str(value).strip()
                if normalized and normalized.lower() not in seen:
                    merged.append(normalized)
                    seen.add(normalized.lower())
            payload[key] = merged
            applied_keys.append(key)
        elif key == "auth_methods" and isinstance(suggested, dict):
            existing_auth = dict(intake.get("auth_methods") or {})
            for method_key, enabled in suggested.items():
                if enabled:
                    existing_auth[method_key] = True
            note_prefix = f"[auto-suggested from {job.get('source_type')}] "
            existing_note = str(existing_auth.get("notes") or "")
            addition = f"{note_prefix}{', '.join(k for k, v in suggested.items() if v)} keyword match found."
            existing_auth["notes"] = f"{existing_note}\n{addition}".strip() if existing_note else addition
            payload["auth_methods"] = existing_auth
            applied_keys.append(key)
        else:
            skipped_keys.append(key)

    updated = await intake_service.update_profile(
        body.intake_id, payload, user_id=current_user.get("user_id"), scope=scope
    )
    await discovery_service.mark_applied(job_id, applied_by=current_user.get("user_id"))

    return {
        "intake": updated,
        "apply_summary": {"applied_fields": applied_keys, "skipped_fields": skipped_keys},
    }


@router.delete("/{job_id}")
async def delete_discovery_job(
    job_id: str,
    discovery_service: SaaSIntakeDiscoveryService = Depends(get_saas_intake_discovery_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SAAS_INTAKE_DISCOVERY_DELETE)),
    scope: TenantScope = Depends(intake_scope),
) -> Dict[str, Any]:
    """Delete a discovery job record."""
    existing = await discovery_service.get_job(job_id, scope=scope)
    if not existing:
        raise HTTPException(status_code=404, detail="Discovery job not found")
    await discovery_service.delete_job(job_id)
    return {"status": "deleted", "job_id": job_id}
