"""
Container/IaC Scan API Router

Three independent upload modes, each with its own analyze endpoint since
the upload shapes differ (a Dockerfile is a small text file, an image tar
export can be gigabytes, a K8s manifest is a YAML text file):
- POST /analyze/dockerfile - lint an uploaded Dockerfile
- POST /analyze/image - scan a `docker save`-exported image tar for CVEs
  in installed OS packages, via the live OSV.dev API. No Docker daemon
  access from this process - the tar is parsed as plain files.
- POST /analyze/k8s - lint an uploaded Kubernetes manifest for
  misconfigurations and RBAC over-permission
"""

import asyncio
import hashlib
import zipfile
from io import BytesIO
import uuid
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, File, HTTPException, Query, Response, UploadFile
from pydantic import BaseModel, Field

from siorf.api.auth.dependencies import require_permission
from siorf.api.auth.rbac import Permission, TenantScope
from siorf.api.services.ai_review_service import AIReviewService
from siorf.api.services.container_service import ContainerService, get_container_service
from siorf.api.services.scan_tenancy import scan_scope
from siorf.code_audit.git_source import GitSourceError, clone_git_source_to_zip
from siorf.config import Config
from siorf.container import ContainerScanEngine
from siorf.durable_queue.runtime import launch
from siorf.utils.logger import Logger
from siorf.finding_validation.scanner_evidence import with_scanner_evidence
from siorf.billing.entitlements import require_entitlement

router = APIRouter(prefix="/api/v1/container", tags=["container"])
logger = Logger.get_logger(__name__)


class GitAnalyzeRequest(BaseModel):
    repo_url: str = Field(..., description="HTTPS/SSH/git/file URL. Local paths are config-gated.")
    ref: Optional[str] = Field(None, description="Optional branch, tag, or commit-ish")


def _container_config() -> Dict[str, Any]:
    return Config().config.get("container", {})


def _repo_container_candidates(zip_bytes: bytes, max_files: int = 25) -> List[tuple[str, str, bytes]]:
    candidates: List[tuple[str, str, bytes]] = []
    with zipfile.ZipFile(BytesIO(zip_bytes)) as zf:
        for info in zf.infolist():
            if info.is_dir() or info.file_size > 5 * 1024 * 1024:
                continue
            name = info.filename.replace("\\", "/")
            lower = name.lower()
            basename = lower.rsplit("/", 1)[-1]
            if ".." in name.split("/"):
                continue
            if basename == "dockerfile" or basename.endswith(".dockerfile"):
                candidates.append(("dockerfile", name, zf.read(info)))
            elif lower.endswith((".yaml", ".yml")):
                raw = zf.read(info)
                text = raw[:4096].decode("utf-8", errors="ignore").lower()
                is_compose_name = (
                    basename.startswith("docker-compose") or basename.startswith("compose.")
                    or basename in ("docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml")
                )
                looks_compose = "services:" in text and (
                    "image:" in text or "build:" in text or "privileged" in text
                    or "network_mode" in text or "docker.sock" in text
                )
                if "kind:" in text and "apiversion:" in text:
                    candidates.append(("k8s_manifest", name, raw))
                elif is_compose_name or looks_compose:
                    candidates.append(("compose", name, raw))
            if len(candidates) >= max_files:
                break
    return candidates


async def _read_upload(file: UploadFile, max_size: int) -> tuple:
    sha256 = hashlib.sha256()
    chunks = []
    total_size = 0
    await file.seek(0)
    while chunk := await file.read(1024 * 1024):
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
    scan_mode: str,
    filename: str,
    data: bytes,
    file_hash: str,
    container_service: ContainerService,
    tenant_workspace_id: str,
) -> Dict[str, Any]:
    scan_id = str(uuid.uuid4())
    await container_service.save_scan(
        scan_id=scan_id,
        scan_mode=scan_mode,
        file_path=filename,
        file_hash=file_hash,
        results={},
        status="running",
        progress={"stage": "queued", "progress": 0.0},
        tenant_workspace_id=tenant_workspace_id,
    )
    job = {"scan_id": scan_id, "scan_mode": scan_mode, "filename": filename, "file_hash": file_hash}
    await launch(
        "container", scan_id,
        lambda: _run_scan_background(data=data, container_service=container_service, **job),
        job, blob=data, spawn=asyncio.create_task,
    )
    return {"scan_id": scan_id, "status": "running", "message": f"{scan_mode} scan started"}


async def _run_scan_background(
    scan_id: str,
    scan_mode: str,
    data: bytes,
    filename: str,
    file_hash: str,
    container_service: ContainerService,
) -> None:
    cfg = _container_config()
    timeout_seconds = float(cfg.get("timeout_seconds", 600.0))
    engine = ContainerScanEngine(config=cfg)

    async def progress_callback(stage: str, progress: float) -> None:
        try:
            await container_service.update_scan_status(
                scan_id,
                "running",
                {"stage": stage, "progress": progress, "percentage": int(progress * 100)},
            )
        except Exception as exc:  # noqa: BLE001
            logger.debug("Progress callback error for %s: %s", scan_id, exc)

    try:
        if scan_mode == "dockerfile":
            coro = engine.scan_dockerfile(data, progress_callback=progress_callback)
        elif scan_mode == "k8s_manifest":
            coro = engine.scan_k8s_manifest(data, progress_callback=progress_callback)
        elif scan_mode == "compose":
            coro = engine.scan_compose(data, progress_callback=progress_callback)
        elif scan_mode == "sshd_config":
            coro = engine.scan_sshd_config(data, progress_callback=progress_callback)
        elif scan_mode == "nginx":
            coro = engine.scan_nginx(data, progress_callback=progress_callback)
        else:
            coro = engine.scan_image(data, progress_callback=progress_callback)
        results = await asyncio.wait_for(coro, timeout=timeout_seconds)
        results = await AIReviewService().enrich_module_results("container", results)
        await container_service.save_scan(
            scan_id=scan_id, scan_mode=scan_mode, file_path=filename, file_hash=file_hash,
            results=results, status="completed",
            progress={"stage": "complete", "progress": 1.0, "percentage": 100},
        )
    except asyncio.TimeoutError:
        logger.error("Container scan timeout for %s after %ss", scan_id, timeout_seconds)
        await container_service.update_scan_status(
            scan_id, "failed",
            {"stage": "timeout", "error": f"Scan timed out after {timeout_seconds}s"},
        )
    except ValueError as exc:
        logger.warning("Container scan validation error for %s: %s", scan_id, exc)
        await container_service.update_scan_status(
            scan_id, "failed", {"stage": "failed", "error": str(exc)}
        )
    except Exception as exc:  # noqa: BLE001
        logger.error("Background container scan failed for %s: %s", scan_id, exc, exc_info=True)
        await container_service.update_scan_status(
            scan_id, "failed", {"stage": "failed", "error": str(exc)}
        )


@router.post("/analyze/dockerfile", dependencies=[Depends(require_entitlement("container"))])
async def analyze_dockerfile(
    file: UploadFile = File(...),
    container_service: ContainerService = Depends(get_container_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.CONTAINER_CREATE)),
    scope: TenantScope = Depends(scan_scope),
) -> Dict[str, Any]:
    """Upload a Dockerfile and start a static lint scan."""
    filename = file.filename or "Dockerfile"
    cfg = _container_config()
    max_size = int(cfg.get("max_dockerfile_size_bytes", 1 * 1024 * 1024))
    data, file_hash = await _read_upload(file, max_size)
    return await _start_scan("dockerfile", filename, data, file_hash, container_service, scope.workspace_id)


@router.post("/analyze/k8s", dependencies=[Depends(require_entitlement("container"))])
async def analyze_k8s_manifest(
    file: UploadFile = File(...),
    container_service: ContainerService = Depends(get_container_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.CONTAINER_CREATE)),
    scope: TenantScope = Depends(scan_scope),
) -> Dict[str, Any]:
    """Upload a Kubernetes manifest (YAML, possibly multi-document) and start a misconfig scan."""
    filename = file.filename or "manifest.yaml"
    if not filename.lower().endswith((".yaml", ".yml")):
        raise HTTPException(status_code=400, detail="Only .yaml/.yml uploads are supported")
    cfg = _container_config()
    max_size = int(cfg.get("max_k8s_manifest_size_bytes", 5 * 1024 * 1024))
    data, file_hash = await _read_upload(file, max_size)
    return await _start_scan("k8s_manifest", filename, data, file_hash, container_service, scope.workspace_id)


@router.post("/analyze/compose", dependencies=[Depends(require_entitlement("container"))])
async def analyze_compose(
    file: UploadFile = File(...),
    container_service: ContainerService = Depends(get_container_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.CONTAINER_CREATE)),
    scope: TenantScope = Depends(scan_scope),
) -> Dict[str, Any]:
    """Upload a docker-compose file and start a container-escape / isolation
    misconfiguration scan (each finding includes a reproducible PoC)."""
    filename = file.filename or "docker-compose.yml"
    if not filename.lower().endswith((".yaml", ".yml")):
        raise HTTPException(status_code=400, detail="Only .yaml/.yml compose files are supported")
    cfg = _container_config()
    max_size = int(cfg.get("max_k8s_manifest_size_bytes", 5 * 1024 * 1024))
    data, file_hash = await _read_upload(file, max_size)
    return await _start_scan("compose", filename, data, file_hash, container_service, scope.workspace_id)


@router.post("/analyze/sshd", dependencies=[Depends(require_entitlement("container"))])
async def analyze_sshd_config(
    file: UploadFile = File(...),
    container_service: ContainerService = Depends(get_container_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.CONTAINER_CREATE)),
    scope: TenantScope = Depends(scan_scope),
) -> Dict[str, Any]:
    """Upload an sshd_config for a static SSH hardening audit (PoC per finding)."""
    filename = file.filename or "sshd_config"
    cfg = _container_config()
    max_size = int(cfg.get("max_k8s_manifest_size_bytes", 5 * 1024 * 1024))
    data, file_hash = await _read_upload(file, max_size)
    return await _start_scan("sshd_config", filename, data, file_hash, container_service, scope.workspace_id)


@router.post("/analyze/nginx", dependencies=[Depends(require_entitlement("container"))])
async def analyze_nginx(
    file: UploadFile = File(...),
    container_service: ContainerService = Depends(get_container_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.CONTAINER_CREATE)),
    scope: TenantScope = Depends(scan_scope),
) -> Dict[str, Any]:
    """Upload an nginx.conf for a static web/TLS/proxy security review (PoC per finding)."""
    filename = file.filename or "nginx.conf"
    cfg = _container_config()
    max_size = int(cfg.get("max_k8s_manifest_size_bytes", 5 * 1024 * 1024))
    data, file_hash = await _read_upload(file, max_size)
    return await _start_scan("nginx", filename, data, file_hash, container_service, scope.workspace_id)


@router.post("/analyze/image", dependencies=[Depends(require_entitlement("container"))])
async def analyze_image(
    file: UploadFile = File(...),
    container_service: ContainerService = Depends(get_container_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.CONTAINER_CREATE)),
    scope: TenantScope = Depends(scan_scope),
) -> Dict[str, Any]:
    """
    Upload a Docker image tar export (`docker save image:tag -o image.tar`)
    and start a package/CVE scan. No Docker daemon access is used - the tar
    is parsed as plain layer archives.
    """
    filename = file.filename or "image.tar"
    if not filename.lower().endswith((".tar", ".tar.gz", ".tgz")):
        raise HTTPException(
            status_code=400,
            detail="Only .tar/.tar.gz uploads are supported (output of `docker save`)",
        )
    cfg = _container_config()
    max_size = int(cfg.get("max_image_tar_size_bytes", 2 * 1024 * 1024 * 1024))
    data, file_hash = await _read_upload(file, max_size)
    return await _start_scan("image", filename, data, file_hash, container_service, scope.workspace_id)


@router.post("/analyze-git", dependencies=[Depends(require_entitlement("container"))])
async def analyze_git_repository(
    payload: GitAnalyzeRequest,
    container_service: ContainerService = Depends(get_container_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.CONTAINER_CREATE)),
    scope: TenantScope = Depends(scan_scope),
) -> Dict[str, Any]:
    """Clone a Git repository and scan Dockerfiles plus Kubernetes manifests found inside."""
    cfg = _container_config()
    if not cfg.get("git_enabled", True):
        raise HTTPException(status_code=403, detail="Git ingestion is disabled")
    try:
        snapshot = await clone_git_source_to_zip(
            payload.repo_url,
            ref=payload.ref,
            timeout_seconds=float(cfg.get("git_timeout_seconds", 120.0)),
            max_zip_size_bytes=int(cfg.get("git_max_zip_size_bytes", 100 * 1024 * 1024)),
            allow_local_paths=bool(cfg.get("git_allow_local_paths", False)),
        )
        candidates = _repo_container_candidates(
            snapshot.zip_bytes,
            max_files=int(cfg.get("git_max_container_files", 25)),
        )
    except GitSourceError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except zipfile.BadZipFile as exc:
        raise HTTPException(status_code=400, detail="Cloned repository snapshot could not be read") from exc

    if not candidates:
        raise HTTPException(status_code=400, detail="No Dockerfile or Kubernetes YAML files found in repository")

    scans = []
    for scan_mode, filename, data in candidates:
        file_hash = hashlib.sha256(data).hexdigest()
        started = await _start_scan(
            scan_mode,
            f"git:{payload.repo_url}@{snapshot.resolved_ref}:{filename}",
            data,
            file_hash,
            container_service,
            scope.workspace_id,
        )
        scans.append({**started, "scan_mode": scan_mode, "file_path": filename})

    return {
        "status": "running",
        "source": "git",
        "resolved_ref": snapshot.resolved_ref,
        "scan_ids": [scan["scan_id"] for scan in scans],
        "scans": scans,
        "message": f"Started {len(scans)} container/IaC scan(s) from Git repository",
    }


@router.get("")
async def list_scans(
    scan_mode: Optional[str] = Query(None, description="Filter by scan_mode"),
    status: Optional[str] = Query(None, description="Filter by status"),
    limit: int = Query(50, ge=1, le=1000),
    offset: int = Query(0, ge=0),
    container_service: ContainerService = Depends(get_container_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.CONTAINER_READ)),
    scope: TenantScope = Depends(scan_scope),
) -> List[Dict[str, Any]]:
    """List container/IaC scans (lightweight - no full findings payload)."""
    return await container_service.list_scans(
        scan_mode=scan_mode, status=status, limit=limit, offset=offset, scope=scope
    )


@router.get("/{scan_id}")
async def get_scan_results(
    scan_id: str,
    container_service: ContainerService = Depends(get_container_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.CONTAINER_READ)),
    scope: TenantScope = Depends(scan_scope),
) -> Dict[str, Any]:
    """Get full container/IaC scan results."""
    result = await container_service.get_scan(scan_id, scope)
    if not result:
        raise HTTPException(status_code=404, detail="Scan not found")
    return with_scanner_evidence(result, {
        "dockerfile_findings": "dockerfile",
        "k8s_findings": "k8s",
        "compose_findings": "compose",
        "image_findings": "image",
    })


@router.get("/{scan_id}/progress")
async def get_scan_progress(
    scan_id: str,
    container_service: ContainerService = Depends(get_container_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.CONTAINER_READ)),
    scope: TenantScope = Depends(scan_scope),
) -> Dict[str, Any]:
    """Lightweight polling endpoint - status/progress/statistics only, no full findings list."""
    result = await container_service.get_scan_progress_only(scan_id, scope)
    if not result:
        raise HTTPException(status_code=404, detail="Scan not found")
    return result


@router.get("/{scan_id}/export.pdf")
async def export_scan_pdf(
    scan_id: str,
    container_service: ContainerService = Depends(get_container_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.CONTAINER_READ)),
    scope: TenantScope = Depends(scan_scope),
) -> Response:
    """Download a professional Anaveshak container/IaC report."""
    result = await container_service.get_scan(scan_id, scope)
    if not result:
        raise HTTPException(status_code=404, detail="Scan not found")
    from siorf.reporting.module_report import build_module_report_pdf

    pdf = build_module_report_pdf(
        module_name="Container/IaC",
        target=str(result.get("file_path") or result.get("scan_mode") or scan_id),
        result=result,
        item_keys=("findings", "vulnerabilities", "misconfigurations", "packages"),
    )
    return Response(
        content=pdf,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="anaveshak-container-{scan_id}.pdf"'},
    )


@router.delete("/{scan_id}")
async def delete_scan(
    scan_id: str,
    container_service: ContainerService = Depends(get_container_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.CONTAINER_DELETE)),
    scope: TenantScope = Depends(scan_scope),
) -> Dict[str, Any]:
    """Delete a container/IaC scan record."""
    existing = await container_service.get_scan(scan_id, scope)
    if not existing:
        raise HTTPException(status_code=404, detail="Scan not found")
    await container_service.delete_scan(scan_id, scope)
    return {"status": "deleted", "scan_id": scan_id}
