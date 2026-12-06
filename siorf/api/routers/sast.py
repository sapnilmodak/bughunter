"""
SAST API Router

Accepts an uploaded codebase zip and runs static vulnerability-pattern
scanning: SQL injection, command injection, path traversal, SSRF, insecure
deserialization, XSS sinks, hardcoded/weak cryptography. Pure static
pattern matching - never executes, imports, or subprocesses uploaded content.
"""

import asyncio
import hashlib
import json
import time
import uuid
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, Response, UploadFile
from pydantic import BaseModel, Field

from siorf.durable_queue.runtime import launch_upload_scan
from siorf.api.auth.dependencies import require_permission
from siorf.api.auth.rbac import Permission, TenantScope
from siorf.api.services.ai_review_service import AIReviewService
from siorf.api.services.sast_service import SASTService, get_sast_service
from siorf.api.services.scan_tenancy import scan_scope
from siorf.config import Config
from siorf.code_audit.git_source import GitSourceError, clone_git_source_to_zip
from siorf.sast import SASTEngine
from siorf.sast.engine import _SEVERITY_ORDER
from siorf.utils.logger import Logger
from siorf.finding_validation.scanner_evidence import with_scanner_evidence
from siorf.billing.entitlements import require_entitlement

logger = Logger.get_logger(__name__)

_HEARTBEAT_SECONDS = 30.0
_RECOVERY_INTERVAL_SECONDS = 60.0
_last_recovery = 0.0
# Strong references: asyncio only keeps weak ones to running tasks.
_background_tasks: set = set()


async def recover_stale_scans(sast_service: SASTService = Depends(get_sast_service)) -> None:
    """Persist "running" scans that lost their process (restart, crash) as failed.

    Runs on the first SAST request after startup, then at most once a minute.
    Live scans, in this or another worker, keep updated_at fresh.
    """
    global _last_recovery
    now = time.time()
    if now - _last_recovery < _RECOVERY_INTERVAL_SECONDS:
        return
    _last_recovery = now
    try:
        await sast_service._ensure_table_exists()
        await sast_service.db.execute(
            "UPDATE sast_scans SET status = ?, progress = ?, updated_at = ? "
            "WHERE status = 'running' AND updated_at < ?",
            (
                "failed",
                json.dumps({"stage": "interrupted", "error": "Scan was interrupted before it finished"}),
                now,
                now - sast_service.stale_running_seconds,
            ),
        )
    except Exception as exc:  # noqa: BLE001
        logger.warning("Could not recover stale SAST scans: %s", exc)


async def _heartbeat(scan_id: str, sast_service: SASTService) -> None:
    while True:
        await asyncio.sleep(_HEARTBEAT_SECONDS)
        try:
            await sast_service.db.execute(
                "UPDATE sast_scans SET updated_at = ? WHERE scan_id = ? AND status = 'running'",
                (time.time(), scan_id),
            )
        except Exception as exc:  # noqa: BLE001
            logger.debug("SAST heartbeat failed for %s: %s", scan_id, exc)


def _spawn(coroutine) -> None:
    task = asyncio.create_task(coroutine)
    if task is None:
        return
    _background_tasks.add(task)
    task.add_done_callback(_background_tasks.discard)


router = APIRouter(prefix="/api/v1/sast", tags=["sast"], dependencies=[Depends(recover_stale_scans)])

# Only these new "deep" bug-class categories are eligible for LLM
# enrichment - the existing 8 categories are never sent to the LLM, to
# keep enrichment cheap, scoped, and predictable.
_LLM_ENRICHABLE_CATEGORIES = {
    "integer_overflow", "buffer_overflow", "use_after_free",
    "race_condition_toctou", "tainted_flow",
}


class GitAnalyzeRequest(BaseModel):
    repo_url: str = Field(..., description="HTTPS/SSH/git/file URL. Local paths are config-gated.")
    ref: Optional[str] = Field(None, description="Optional branch, tag, or commit-ish")
    deep_scan: bool = Field(False, description="Also run the Semgrep AST/dataflow taint pass")


def _sast_config() -> Dict[str, Any]:
    return Config().config.get("sast", {})


async def _enrich_findings_with_llm(results: Dict[str, Any], cfg: Dict[str, Any]) -> Dict[str, Any]:
    """
    Best-effort local-LLM enrichment of a capped, category-scoped subset of
    findings with a short explanation + exploitability estimate. Never
    raises and never blocks the scan beyond llm_enrichment_timeout_seconds
    - if Ollama is down/slow/unreachable, findings are returned unenriched
    (llm_available stays False) rather than failing the scan.
    """
    if not cfg.get("llm_enrichment_enabled", True):
        return results
    findings = results.get("findings") or []
    if not findings:
        return results

    min_severity_rank = _SEVERITY_ORDER.get(cfg.get("llm_enrichment_min_severity", "medium"), 2)
    max_findings = int(cfg.get("llm_enrichment_max_findings", 20))
    enrichment_timeout = float(cfg.get("llm_enrichment_timeout_seconds", 60.0))

    candidates = [
        f for f in findings
        if f.get("category") in _LLM_ENRICHABLE_CATEGORIES
        and _SEVERITY_ORDER.get(f.get("severity"), 0) >= min_severity_rank
    ][:max_findings]

    if not candidates:
        return results

    from siorf.api.services.local_llm_service import LocalLLMService

    llm = LocalLLMService()

    async def _enrich_one(finding: Dict[str, Any]) -> None:
        try:
            verdict = await llm.explain_sast_finding(finding)
        except Exception as exc:  # noqa: BLE001
            logger.debug("SAST LLM enrichment error for %s: %s", finding.get("rule_id"), exc)
            verdict = {"available": False}
        finding["llm_available"] = bool(verdict.get("available"))
        if verdict.get("available"):
            finding["llm_explanation"] = verdict.get("explanation")
            finding["llm_exploitability"] = verdict.get("exploitability")

    try:
        await asyncio.wait_for(
            asyncio.gather(*(_enrich_one(f) for f in candidates)),
            timeout=enrichment_timeout,
        )
    except asyncio.TimeoutError:
        logger.warning(
            "SAST LLM enrichment timed out after %ss, returning partially-enriched results",
            enrichment_timeout,
        )

    return results


@router.post("/analyze", dependencies=[Depends(require_entitlement("sast"))])
async def analyze_codebase(
    file: UploadFile = File(...),
    deep_scan: bool = Form(False),
    sast_service: SASTService = Depends(get_sast_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SAST_CREATE)),
    scope: TenantScope = Depends(scan_scope),
) -> Dict[str, Any]:
    """
    Upload a codebase zip and start a static vulnerability-pattern scan.

    When ``deep_scan`` is true, the scan also runs the Semgrep AST/dataflow
    pass (interprocedural taint-tracking) on top of the built-in pattern
    rules, where the Semgrep CLI is available in the runtime. Returns
    immediately with a scan_id; the scan runs in the background. Poll
    GET /{scan_id} or GET /{scan_id}/progress for results.
    """
    filename = file.filename or "upload.zip"
    if not filename.lower().endswith(".zip"):
        raise HTTPException(status_code=400, detail="Only .zip uploads are supported")

    cfg = _sast_config()
    max_zip_size = int(cfg.get("max_zip_size_bytes", 100 * 1024 * 1024))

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

    await sast_service.save_scan(
        scan_id=scan_id,
        file_path=filename,
        file_hash=file_hash,
        results={},
        status="running",
        tenant_workspace_id=scope.workspace_id,
        progress={"stage": "queued", "progress": 0.0},
    )

    await launch_upload_scan(
        "sast", _run_scan_background, dict(
            scan_id=scan_id,
            zip_bytes=zip_bytes,
            filename=filename,
            file_hash=file_hash,
            sast_service=sast_service,
            deep_scan=deep_scan,
        ), spawn=_spawn,
    )

    return {
        "scan_id": scan_id,
        "status": "running",
        "deep_scan": deep_scan,
        "message": "SAST scan started",
    }


@router.post("/analyze-git", dependencies=[Depends(require_entitlement("sast"))])
async def analyze_git_repository(
    payload: GitAnalyzeRequest,
    sast_service: SASTService = Depends(get_sast_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SAST_CREATE)),
    scope: TenantScope = Depends(scan_scope),
) -> Dict[str, Any]:
    """Clone a Git repository and start a SAST scan."""
    cfg = _sast_config()
    if not cfg.get("git_enabled", True):
        raise HTTPException(status_code=403, detail="Git ingestion is disabled")
    try:
        snapshot = await clone_git_source_to_zip(
            payload.repo_url,
            ref=payload.ref,
            timeout_seconds=float(cfg.get("git_timeout_seconds", 120.0)),
            max_zip_size_bytes=int(cfg.get("git_max_zip_size_bytes", cfg.get("max_zip_size_bytes", 100 * 1024 * 1024))),
            allow_local_paths=bool(cfg.get("git_allow_local_paths", False)),
        )
    except GitSourceError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    file_hash = hashlib.sha256(snapshot.zip_bytes).hexdigest()
    scan_id = str(uuid.uuid4())
    await sast_service.save_scan(
        scan_id=scan_id,
        file_path=f"git:{payload.repo_url}@{snapshot.resolved_ref}",
        file_hash=file_hash,
        results={},
        status="running",
        tenant_workspace_id=scope.workspace_id,
        progress={"stage": "queued", "progress": 0.0, "source": "git"},
    )
    await launch_upload_scan(
        "sast", _run_scan_background, dict(
            scan_id=scan_id,
            zip_bytes=snapshot.zip_bytes,
            filename=snapshot.filename,
            file_hash=file_hash,
            sast_service=sast_service,
            deep_scan=payload.deep_scan,
        ), spawn=_spawn,
    )
    return {
        "scan_id": scan_id,
        "status": "running",
        "source": "git",
        "resolved_ref": snapshot.resolved_ref,
        "deep_scan": payload.deep_scan,
        "message": "Git SAST scan started",
    }


async def _run_scan_background(
    scan_id: str,
    zip_bytes: bytes,
    filename: str,
    file_hash: str,
    sast_service: SASTService,
    deep_scan: bool = False,
) -> None:
    cfg = _sast_config()
    if deep_scan:
        # Per-scan opt-in: enable the deep dataflow engines (Semgrep always;
        # CodeQL too where its CLI is provisioned) for this run without
        # mutating the shared global config. Each degrades independently if
        # its tooling is absent.
        cfg = {**cfg, "enable_semgrep": True, "enable_codeql": True}
    timeout_seconds = float(cfg.get("timeout_seconds", 300.0))
    engine = SASTEngine(config=cfg)

    async def progress_callback(stage: str, progress: float) -> None:
        try:
            await sast_service.update_scan_status(
                scan_id,
                "running",
                {"stage": stage, "progress": progress, "percentage": int(progress * 100)},
            )
        except Exception as exc:  # noqa: BLE001
            logger.debug("Progress callback error for %s: %s", scan_id, exc)

    heartbeat = asyncio.create_task(_heartbeat(scan_id, sast_service))
    try:
        results = await asyncio.wait_for(
            engine.analyze_upload(zip_bytes, filename, progress_callback=progress_callback),
            timeout=timeout_seconds,
        )
        results = await _enrich_findings_with_llm(results, cfg)
        results = await AIReviewService().enrich_module_results("sast", results)
        await sast_service.save_scan(
            scan_id=scan_id,
            file_path=filename,
            file_hash=file_hash,
            results=results,
            status="completed",
            progress={"stage": "complete", "progress": 1.0, "percentage": 100},
        )
    except asyncio.TimeoutError:
        logger.error("SAST scan timeout for %s after %ss", scan_id, timeout_seconds)
        await sast_service.update_scan_status(
            scan_id,
            "failed",
            {"stage": "timeout", "error": f"Scan timed out after {timeout_seconds}s"},
        )
    except ValueError as exc:
        logger.warning("SAST scan validation error for %s: %s", scan_id, exc)
        await sast_service.update_scan_status(
            scan_id, "failed", {"stage": "failed", "error": str(exc)}
        )
    except Exception as exc:  # noqa: BLE001
        logger.error("Background SAST scan failed for %s: %s", scan_id, exc, exc_info=True)
        await sast_service.update_scan_status(
            scan_id, "failed", {"stage": "failed", "error": str(exc)}
        )
    finally:
        heartbeat.cancel()


@router.get("")
async def list_scans(
    status: Optional[str] = Query(None, description="Filter by status"),
    limit: int = Query(50, ge=1, le=1000),
    offset: int = Query(0, ge=0),
    sast_service: SASTService = Depends(get_sast_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SAST_READ)),
    scope: TenantScope = Depends(scan_scope),
) -> List[Dict[str, Any]]:
    """List SAST scans (lightweight - no full findings payload)."""
    return await sast_service.list_scans(status=status, limit=limit, offset=offset, scope=scope)


@router.get("/{scan_id}")
async def get_scan_results(
    scan_id: str,
    sast_service: SASTService = Depends(get_sast_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SAST_READ)),
    scope: TenantScope = Depends(scan_scope),
) -> Dict[str, Any]:
    """Get full SAST scan results."""
    result = await sast_service.get_scan(scan_id, scope)
    if not result:
        raise HTTPException(status_code=404, detail="Scan not found")
    return with_scanner_evidence(result, {"findings": "sast", "advisory_findings": "sast"})


@router.get("/{scan_id}/progress")
async def get_scan_progress(
    scan_id: str,
    sast_service: SASTService = Depends(get_sast_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SAST_READ)),
    scope: TenantScope = Depends(scan_scope),
) -> Dict[str, Any]:
    """Lightweight polling endpoint - status/progress/statistics only, no full findings list."""
    result = await sast_service.get_scan_progress_only(scan_id, scope)
    if not result:
        raise HTTPException(status_code=404, detail="Scan not found")
    return result


@router.get("/{scan_id}/export.pdf")
async def export_scan_pdf(
    scan_id: str,
    sast_service: SASTService = Depends(get_sast_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SAST_READ)),
    scope: TenantScope = Depends(scan_scope),
) -> Response:
    """Download a professional Anaveshak SAST report."""
    result = await sast_service.get_scan(scan_id, scope)
    if not result:
        raise HTTPException(status_code=404, detail="Scan not found")
    from siorf.reporting.module_report import build_module_report_pdf

    pdf = build_module_report_pdf(
        module_name="SAST",
        target=str(result.get("file_path") or scan_id),
        result=result,
    )
    return Response(
        content=pdf,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="anaveshak-sast-{scan_id}.pdf"'},
    )


@router.delete("/{scan_id}")
async def delete_scan(
    scan_id: str,
    sast_service: SASTService = Depends(get_sast_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SAST_DELETE)),
    scope: TenantScope = Depends(scan_scope),
) -> Dict[str, Any]:
    """Delete a SAST scan record."""
    existing = await sast_service.get_scan(scan_id, scope)
    if not existing:
        raise HTTPException(status_code=404, detail="Scan not found")
    await sast_service.delete_scan(scan_id, scope)
    return {"status": "deleted", "scan_id": scan_id}
