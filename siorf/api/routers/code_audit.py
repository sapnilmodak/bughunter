"""
Code Audit API Router

Accepts an uploaded codebase zip and runs a static "honesty" audit: what's
genuinely implemented vs mocked/dummy/hardcoded/random-fake-verdict, and
whether any external LLM API is referenced. Pure static pattern matching -
never executes, imports, or subprocesses uploaded content.
"""

import asyncio
import hashlib
import uuid
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field
from fastapi import APIRouter, Depends, File, HTTPException, Query, Response, UploadFile

from siorf.api.auth.dependencies import require_permission
from siorf.api.auth.rbac import Permission, TenantScope
from siorf.api.services.ai_review_service import AIReviewService
from siorf.api.services.code_audit_service import CodeAuditService, get_code_audit_service
from siorf.api.services.scan_tenancy import scan_scope
from siorf.code_audit import CodeAuditEngine, CodeAuditPDFExporter
from siorf.code_audit.deep_review import enrich_code_audit_results, refresh_review_indexes
from siorf.code_audit.professional_export import build_professional_pdf, build_professional_sarif, build_professional_xlsx
from siorf.code_audit.sca_enrichment import enrich_dependency_risk_with_osv
from siorf.code_audit.workbook_import import import_code_audit_workbook
from siorf.code_audit.git_source import GitSourceError, clone_git_source_to_zip
from siorf.code_audit import suppressions as fp_suppressions
from siorf.config import Config
from siorf.durable_queue.runtime import launch
from siorf.sast.engine import SASTEngine
from siorf.utils.logger import Logger
from siorf.billing.entitlements import require_entitlement

router = APIRouter(prefix="/api/v1/code-audit", tags=["code-audit"])
logger = Logger.get_logger(__name__)


def _code_audit_config() -> Dict[str, Any]:
    return Config().config.get("code_audit", {})


class GitAuditRequest(BaseModel):
    repo_url: str = Field(..., description="HTTPS/SSH/git/file URL. Local paths are config-gated.")
    ref: Optional[str] = Field(None, description="Optional branch, tag, or ref to clone")
    reviewer_mode: str = Field("production_readiness", description="strict_security, buyer_due_diligence, owasp_sast, production_readiness")
    include_full_git_history: bool = Field(False, description="Include .git history where scanner limits allow it")
    monorepo_path: Optional[str] = Field(None, description="Optional subdirectory to audit inside a monorepo")
    private_token: Optional[str] = Field(None, description="Optional HTTPS token for private Git repositories")


class SuppressionCreate(BaseModel):
    """A persistent false-positive rule. See siorf/code_audit/suppressions.py for scope semantics."""
    scope: str = Field(..., description="'finding' (exact rule_id+file+line), 'file' (rule_id+file), or 'rule' (rule_id everywhere)")
    rule_id: str = Field(..., min_length=1)
    file: Optional[str] = Field(None, description="Required for scope 'finding' and 'file'")
    line: Optional[int] = Field(None, ge=1, description="Required for scope 'finding'")
    reason: str = Field(..., min_length=1, max_length=500)


# ----------------------------------------------------------------------------
# False-positive suppression rules. Registered ahead of the /{audit_id} routes
# below so "/suppressions" is never captured as a path parameter.
# ----------------------------------------------------------------------------

@router.get("/suppressions")
async def list_suppressions(
    audit_service: CodeAuditService = Depends(get_code_audit_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.CODE_AUDIT_READ)),
    scope: TenantScope = Depends(scan_scope),
) -> Dict[str, Any]:
    """List the workspace's false-positive suppression rules."""
    rules = await fp_suppressions.list_rules(audit_service.db, scope)
    return {"rules": rules, "count": len(rules)}


@router.post("/suppressions", status_code=201)
async def create_suppression(
    body: SuppressionCreate,
    audit_service: CodeAuditService = Depends(get_code_audit_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.CODE_AUDIT_CREATE)),
    scope: TenantScope = Depends(scan_scope),
) -> Dict[str, Any]:
    """
    Mark a finding (or every finding of a rule, in one file or everywhere) as a
    false positive. Takes effect immediately on the findings of every audit in the
    workspace, already-completed ones included - no re-scan needed.
    """
    try:
        rule = await fp_suppressions.add_rule(
            audit_service.db,
            scope=body.scope,
            rule_id=body.rule_id,
            file=body.file,
            line=body.line,
            reason=body.reason,
            created_by=str(current_user.get("user_id", "system")),
            tenant_workspace_id=scope.workspace_id,
        )
        return {"status": "success", "rule": rule}
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        logger.error(f"Failed to create suppression rule: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


@router.delete("/suppressions/{suppression_id}")
async def delete_suppression(
    suppression_id: str,
    audit_service: CodeAuditService = Depends(get_code_audit_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.CODE_AUDIT_CREATE)),
    scope: TenantScope = Depends(scan_scope),
) -> Dict[str, Any]:
    """Remove a suppression rule. Findings it was hiding reappear immediately."""
    removed = await fp_suppressions.remove_rule(audit_service.db, suppression_id, scope)
    if not removed:
        raise HTTPException(status_code=404, detail=f"Suppression rule {suppression_id} not found")
    return {"status": "success", "suppression_id": suppression_id}


@router.post("/analyze", dependencies=[Depends(require_entitlement("code_audit"))])
async def analyze_codebase(
    file: UploadFile = File(...),
    audit_service: CodeAuditService = Depends(get_code_audit_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.CODE_AUDIT_CREATE)),
    scope: TenantScope = Depends(scan_scope),
) -> Dict[str, Any]:
    """
    Upload a codebase zip and start a code-honesty audit.

    Returns immediately with an audit_id; the scan runs in the background.
    Poll GET /{audit_id} or GET /{audit_id}/progress for results.
    """
    filename = file.filename or "upload.zip"
    if not filename.lower().endswith(".zip"):
        raise HTTPException(status_code=400, detail="Only .zip uploads are supported")

    cfg = _code_audit_config()
    max_zip_size = int(cfg.get("max_zip_size_bytes", 100 * 1024 * 1024))

    sha256 = hashlib.sha256()
    buffer = bytearray()
    total_size = 0
    await file.seek(0)
    # Read in 1 MiB chunks straight into one growable buffer: this avoids the
    # list-of-chunks + b"".join() pattern, which transiently holds two full
    # copies of a multi-GB upload in RAM at once.
    while chunk := await file.read(1024 * 1024):
        total_size += len(chunk)
        if total_size > max_zip_size:
            raise HTTPException(
                status_code=413,
                detail=f"Upload exceeds max size of {max_zip_size} bytes",
            )
        sha256.update(chunk)
        buffer.extend(chunk)
    zip_bytes = bytes(buffer)

    if not zip_bytes:
        raise HTTPException(status_code=400, detail="Uploaded file is empty")

    file_hash = sha256.hexdigest()
    audit_id = str(uuid.uuid4())

    await audit_service.save_audit(
        audit_id=audit_id,
        tenant_workspace_id=scope.workspace_id,
        file_path=filename,
        file_hash=file_hash,
        results={},
        status="running",
        progress={"stage": "queued", "progress": 0.0},
    )

    job = {"audit_id": audit_id, "filename": filename, "file_hash": file_hash}
    await launch(
        "code_audit", audit_id,
        lambda: _run_audit_background(zip_bytes=zip_bytes, audit_service=audit_service, **job),
        job, blob=zip_bytes, owner_id=current_user.get("user_id"), spawn=asyncio.create_task,
    )

    return {
        "audit_id": audit_id,
        "status": "running",
        "message": "Code audit started",
    }


@router.post("/import-workbook", dependencies=[Depends(require_entitlement("code_audit"))])
async def import_audit_workbook(
    file: UploadFile = File(...),
    audit_service: CodeAuditService = Depends(get_code_audit_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.CODE_AUDIT_CREATE)),
    scope: TenantScope = Depends(scan_scope),
) -> Dict[str, Any]:
    """Import a deep audit XLSX workbook as an evidence-first completed audit."""
    filename = file.filename or "audit.xlsx"
    if not filename.lower().endswith(".xlsx"):
        raise HTTPException(status_code=400, detail="Only .xlsx workbook uploads are supported")

    cfg = _code_audit_config()
    max_workbook_size = int(cfg.get("max_workbook_size_bytes", 25 * 1024 * 1024))
    content = await file.read()
    if not content:
        raise HTTPException(status_code=400, detail="Uploaded workbook is empty")
    if len(content) > max_workbook_size:
        raise HTTPException(status_code=413, detail=f"Workbook exceeds max size of {max_workbook_size} bytes")

    audit_id = str(uuid.uuid4())
    file_hash = hashlib.sha256(content).hexdigest()
    try:
        results = import_code_audit_workbook(content, filename)
        results = await AIReviewService().enrich_module_results("code_audit", results)
    except Exception as exc:  # noqa: BLE001
        logger.error("Workbook import failed: %s", exc, exc_info=True)
        raise HTTPException(status_code=400, detail=f"Could not import workbook: {exc}") from exc

    await audit_service.save_audit(
        audit_id=audit_id,
        tenant_workspace_id=scope.workspace_id,
        file_path=filename,
        file_hash=file_hash,
        results=results,
        status="completed",
        progress={"stage": "complete", "progress": 1.0, "percentage": 100, "source": "xlsx_workbook"},
    )
    return {
        "audit_id": audit_id,
        "status": "completed",
        "message": "Audit workbook imported",
    }


@router.post("/analyze-git", dependencies=[Depends(require_entitlement("code_audit"))])
async def analyze_git_repository(
    payload: GitAuditRequest,
    audit_service: CodeAuditService = Depends(get_code_audit_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.CODE_AUDIT_CREATE)),
    scope: TenantScope = Depends(scan_scope),
) -> Dict[str, Any]:
    """
    Clone a Git repository and start the same low-noise code audit pipeline.

    Network/local-path access is controlled by code_audit config. The clone is
    shallow, bounded, non-interactive, and uses subprocess argument lists only.
    """
    cfg = _code_audit_config()
    if not cfg.get("git_enabled", True):
        raise HTTPException(status_code=403, detail="Git code-audit ingestion is disabled")

    try:
        snapshot = await clone_git_source_to_zip(
            payload.repo_url,
            ref=payload.ref,
            clone_depth=0 if payload.include_full_git_history else 1,
            timeout_seconds=float(cfg.get("git_timeout_seconds", 120.0)),
            max_zip_size_bytes=int(cfg.get("git_max_zip_size_bytes", cfg.get("max_zip_size_bytes", 100 * 1024 * 1024))),
            allow_local_paths=bool(cfg.get("git_allow_local_paths", False)),
            private_token=payload.private_token,
            monorepo_path=payload.monorepo_path,
        )
    except GitSourceError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    file_hash = hashlib.sha256(snapshot.zip_bytes).hexdigest()
    audit_id = str(uuid.uuid4())
    await audit_service.save_audit(
        audit_id=audit_id,
        tenant_workspace_id=scope.workspace_id,
        file_path=f"git:{payload.repo_url}@{snapshot.resolved_ref}",
        file_hash=file_hash,
        results={},
        status="running",
        progress={"stage": "queued", "progress": 0.0, "source": "git"},
    )
    job = {"audit_id": audit_id, "filename": snapshot.filename, "file_hash": file_hash,
           "reviewer_mode": payload.reviewer_mode, "repo_url": payload.repo_url,
           "ref": snapshot.resolved_ref}
    await launch(
        "code_audit", audit_id,
        lambda: _run_audit_background(zip_bytes=snapshot.zip_bytes, audit_service=audit_service, **job),
        job, blob=snapshot.zip_bytes, owner_id=current_user.get("user_id"), spawn=asyncio.create_task,
    )
    return {
        "audit_id": audit_id,
        "status": "running",
        "source": "git",
        "resolved_ref": snapshot.resolved_ref,
        "message": "Git code audit started",
    }


async def _run_sast_pass(zip_bytes: bytes, filename: str) -> Dict[str, Any]:
    """
    Vulnerability scan (built-in rules + Semgrep taint + CodeQL dataflow when
    their CLIs are runnable) over the same upload. Engine availability is
    recorded so the report states exactly which engines ran.
    """
    sast_cfg = dict(Config().config.get("sast", {}))
    try:
        result = await asyncio.to_thread(
            lambda: asyncio.run(SASTEngine(config=sast_cfg).analyze_upload(zip_bytes, filename))
        )
    except Exception as exc:  # noqa: BLE001
        logger.warning("SAST pass failed for %s: %s", filename, exc)
        return {"findings": [], "error": str(exc)[:500], "engines": {}}
    result["engines"] = {
        "pattern_rules": {"ran": True},
        "semgrep": {
            "enabled": bool(sast_cfg.get("enable_semgrep")),
            "ran": bool((result.get("semgrep") or {}).get("available")),
            "reason": (result.get("semgrep") or {}).get("reason") or (result.get("semgrep") or {}).get("error"),
        },
        "codeql": {
            "enabled": bool(sast_cfg.get("enable_codeql")),
            "ran": bool((result.get("codeql") or {}).get("available")),
            "reason": (result.get("codeql") or {}).get("reason") or (result.get("codeql") or {}).get("error"),
        },
    }
    return result


async def _run_audit_background(
    audit_id: str,
    zip_bytes: bytes,
    filename: str,
    file_hash: str,
    audit_service: CodeAuditService,
    reviewer_mode: str = "production_readiness",
    repo_url: Optional[str] = None,
    ref: Optional[str] = None,
) -> None:
    cfg = _code_audit_config()
    timeout_seconds = float(cfg.get("timeout_seconds", 300.0))
    engine = CodeAuditEngine(config=cfg)

    async def progress_callback(stage: str, progress: float) -> None:
        try:
            await audit_service.update_audit_status(
                audit_id,
                "running",
                {"stage": stage, "progress": progress, "percentage": int(progress * 100)},
            )
        except Exception as exc:  # noqa: BLE001
            logger.debug("Progress callback error for %s: %s", audit_id, exc)

    try:
        results = await asyncio.wait_for(
            engine.analyze_upload(zip_bytes, filename, progress_callback=progress_callback),
            timeout=timeout_seconds,
        )
        results = enrich_code_audit_results(
            results,
            zip_bytes,
            reviewer_mode=reviewer_mode,
            repo_url=repo_url,
            ref=ref,
        )
        results["dependency_risk"] = await enrich_dependency_risk_with_osv(results.get("dependency_risk") or {})
        await progress_callback("sast", 0.9)
        results["sast"] = await _run_sast_pass(zip_bytes, filename)
        results = refresh_review_indexes(results)
        results = await AIReviewService().enrich_module_results("code_audit", results)
        await audit_service.save_audit(
            audit_id=audit_id,
            file_path=filename,
            file_hash=file_hash,
            results=results,
            status="completed",
            progress={"stage": "complete", "progress": 1.0, "percentage": 100},
        )
    except asyncio.TimeoutError:
        logger.error("Code audit timeout for %s after %ss", audit_id, timeout_seconds)
        await audit_service.update_audit_status(
            audit_id,
            "failed",
            {"stage": "timeout", "error": f"Audit timed out after {timeout_seconds}s"},
        )
    except Exception as exc:  # noqa: BLE001
        logger.error("Background code audit failed for %s: %s", audit_id, exc, exc_info=True)
        await audit_service.update_audit_status(
            audit_id, "failed", {"stage": "failed", "error": str(exc)}
        )


@router.get("")
async def list_audits(
    status: Optional[str] = Query(None, description="Filter by status"),
    limit: int = Query(50, ge=1, le=1000),
    offset: int = Query(0, ge=0),
    audit_service: CodeAuditService = Depends(get_code_audit_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.CODE_AUDIT_READ)),
    scope: TenantScope = Depends(scan_scope),
) -> List[Dict[str, Any]]:
    """List code audits (lightweight - no full findings payload)."""
    return await audit_service.list_audits(status=status, limit=limit, offset=offset, scope=scope)


async def _load_audit(
    audit_service: CodeAuditService, audit_id: str, scope: TenantScope
) -> Optional[Dict[str, Any]]:
    """A stored audit with the current false-positive rules applied (view, exports, CI gate)."""
    result = await audit_service.get_audit(audit_id, scope)
    if not result:
        return None
    try:
        rules = await fp_suppressions.rules_for_audit(audit_service.db, result.get("tenant_workspace_id"))
        fp_suppressions.apply_to_results(result.get("results"), rules)
    except Exception as exc:  # noqa: BLE001 - suppression rules must never break reading results
        logger.warning(f"Could not apply suppression rules to audit {audit_id}: {exc}")
    return result


@router.get("/{audit_id}")
async def get_audit_results(
    audit_id: str,
    audit_service: CodeAuditService = Depends(get_code_audit_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.CODE_AUDIT_READ)),
    scope: TenantScope = Depends(scan_scope),
) -> Dict[str, Any]:
    """Get full code audit results."""
    result = await _load_audit(audit_service, audit_id, scope)
    if not result:
        raise HTTPException(status_code=404, detail="Audit not found")
    return result


@router.get("/{audit_id}/export.pdf")
async def export_audit_pdf(
    audit_id: str,
    audit_service: CodeAuditService = Depends(get_code_audit_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.CODE_AUDIT_READ)),
    scope: TenantScope = Depends(scan_scope),
    lang: str = Query("en", pattern="^(en|ja)$", description="Report language"),
) -> Response:
    """
    Export a completed audit as a PDF report. Falls back to a Markdown
    download if reportlab isn't installed on the server.
    """
    audit = await _load_audit(audit_service, audit_id, scope)
    if not audit:
        raise HTTPException(status_code=404, detail="Audit not found")
    if audit.get("status") != "completed":
        raise HTTPException(status_code=409, detail="Audit is not completed yet")

    content, media_type, extension = build_professional_pdf(audit.get("results") or {}, title="Code Audit Professional Report", lang=lang)
    return Response(
        content=content,
        media_type=media_type,
        headers={
            "Content-Disposition": f'attachment; filename="code-audit-{audit_id}.{extension}"'
        },
    )


@router.get("/{audit_id}/export.xlsx")
async def export_audit_xlsx(
    audit_id: str,
    audit_service: CodeAuditService = Depends(get_code_audit_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.CODE_AUDIT_READ)),
    scope: TenantScope = Depends(scan_scope),
    lang: str = Query("en", pattern="^(en|ja)$", description="Report language"),
) -> Response:
    audit = await _load_audit(audit_service, audit_id, scope)
    if not audit:
        raise HTTPException(status_code=404, detail="Audit not found")
    if audit.get("status") != "completed":
        raise HTTPException(status_code=409, detail="Audit is not completed yet")
    content, media_type, extension = build_professional_xlsx(audit.get("results") or {}, title="Code Audit Professional Report", lang=lang)
    return Response(content=content, media_type=media_type, headers={"Content-Disposition": f'attachment; filename="code-audit-{audit_id}.{extension}"'})


@router.get("/{audit_id}/export.sarif")
async def export_audit_sarif(
    audit_id: str,
    audit_service: CodeAuditService = Depends(get_code_audit_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.CODE_AUDIT_READ)),
    scope: TenantScope = Depends(scan_scope),
) -> Response:
    audit = await _load_audit(audit_service, audit_id, scope)
    if not audit:
        raise HTTPException(status_code=404, detail="Audit not found")
    if audit.get("status") != "completed":
        raise HTTPException(status_code=409, detail="Audit is not completed yet")
    content, media_type, extension = build_professional_sarif(audit.get("results") or {})
    return Response(content=content, media_type=media_type, headers={"Content-Disposition": f'attachment; filename="code-audit-{audit_id}.{extension}"'})


@router.get("/{audit_id}/progress")
async def get_audit_progress(
    audit_id: str,
    audit_service: CodeAuditService = Depends(get_code_audit_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.CODE_AUDIT_READ)),
    scope: TenantScope = Depends(scan_scope),
) -> Dict[str, Any]:
    """Lightweight polling endpoint - status/progress/statistics only, no full findings list."""
    result = await audit_service.get_audit_progress_only(audit_id, scope)
    if not result:
        raise HTTPException(status_code=404, detail="Audit not found")
    return result


@router.delete("/{audit_id}")
async def delete_audit(
    audit_id: str,
    audit_service: CodeAuditService = Depends(get_code_audit_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.CODE_AUDIT_DELETE)),
    scope: TenantScope = Depends(scan_scope),
) -> Dict[str, Any]:
    """Delete a code audit record."""
    existing = await audit_service.get_audit(audit_id, scope)
    if not existing:
        raise HTTPException(status_code=404, detail="Audit not found")
    await audit_service.delete_audit(audit_id, scope)
    return {"status": "deleted", "audit_id": audit_id}
