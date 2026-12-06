"""Execution of the individual pipeline nodes.

Each runner calls the same background function as the module's own API route, so a node also
creates the module's normal record and applies its engine configuration. The authorization checks
the route performs are repeated here: ``preflight`` before a run starts, and again just before a
network node sends traffic.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import io
import time
import uuid
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, AsyncIterator, Awaitable, Callable, Dict, List, Optional, Tuple

from siorf.api.auth.rbac import Permission, TenantScope, check_permission
from siorf.config import Config
from siorf.controller.scan_profiles import SCAN_PROFILES
from siorf.scan_pipeline import graph as g
from siorf.storage.authorized_targets_repository import AuthorizedTargetsRepository
from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)

WEB_POLL_SECONDS = 5.0
WEB_TIMEOUT_SECONDS = 6 * 3600.0
CODE_AUDIT_COMMENT_CAP = 250
PURPLE_POLL_SECONDS = 2.0
PURPLE_TIMEOUT_SECONDS = 600.0
CANCEL_REASON = "Cancelled from a scan pipeline"
# exploit_poc needs a per-run confirmation token and binary_exploit_dev its own endpoint.
PURPLE_AUTOMATED_KINDS = ("recon", "exposed_service", "initial_access")
_MODULE_NOT_RUN = ("configuration_required", "_unavailable")


class PipelineForbidden(PermissionError):
    pass


@dataclass(frozen=True)
class Context:
    db: Any
    scope: TenantScope
    user: Dict[str, Any]

    @property
    def user_id(self) -> str:
        return str(self.user.get("user_id") or "unknown")


def module_config(name: str) -> Dict[str, Any]:
    return Config().config.get(name, {})


def _require_completed(record: Optional[Dict[str, Any]], label: str) -> Dict[str, Any]:
    if not record or record.get("status") != "completed":
        reason = ((record or {}).get("progress") or {}).get("error")
        raise RuntimeError(reason or f"The {label} scan did not complete")
    return record


@contextlib.asynccontextmanager
async def _tracked(mark_cancelled: Callable[[], Awaitable[Any]]) -> AsyncIterator[None]:
    """If the run is cancelled, close the module record instead of leaving it "running"."""
    try:
        yield
    except asyncio.CancelledError:
        try:
            await mark_cancelled()
        except Exception as exc:  # noqa: BLE001
            logger.warning("Could not mark a cancelled scan record: %s", exc)
        raise


def _cancelled_progress() -> Dict[str, Any]:
    return {"stage": "cancelled", "error": CANCEL_REASON}


# ---------------------------------------------------------------------- checks

async def preflight(node: Dict[str, Any], consumers: List[str], context: Context) -> None:
    node_type, params = node["type"], node["params"]
    definition = g.CATALOG[node_type]
    if definition["config"]:
        if not module_config(definition["config"]).get("enabled", definition["enabled_default"]):
            raise PipelineForbidden(f"{definition['label']} is disabled on this instance")

    if node_type == "git_source":
        configs = [module_config(g.CATALOG[m]["config"]) for m in consumers if m in g.REPO_SCANNERS]
        for module, config in zip([m for m in consumers if m in g.REPO_SCANNERS], configs):
            if not config.get("git_enabled", True):
                raise PipelineForbidden(f"Git ingestion is disabled for {g.CATALOG[module]['label']}")
        g.check_repo_url(
            params["repo_url"],
            allow_local_paths=bool(configs) and all(bool(c.get("git_allow_local_paths", False)) for c in configs))
    elif node_type in ("recon", "asm"):
        await _authorize_domain(params, context)
    elif node_type == "network_discovery":
        await _authorize_network(params, context)
    elif node_type == "web_scan":
        _scan_service()
        await _authorize_web(params, context)
    elif node_type == "authz_diff":
        await _authorize_authz(params, context)
    elif node_type in ("auth_dast", "scanner_module"):
        await _authorize_module(*_module_request(node_type, params), params, context)
    elif node_type == "purple_phase":
        await _purple_phase_of(params, context)
    elif node_type == "mobile":
        await _uploaded_file(params["file_id"], context, g.MOBILE_EXTENSIONS,
                             int(module_config("mobile").get("max_upload_bytes", 250 * 1024 * 1024)))
    elif node_type == "binary":
        await _uploaded_file(params["file_id"], context)


async def _campaign_gate(params: Dict[str, Any], target: str, engine: str, context: Context) -> None:
    from siorf.campaigns.gate import enforce_campaign_gate

    await enforce_campaign_gate(
        context.db, context.user, context.scope.workspace_id, params.get("campaign_id") or None, target, engine)


def _domain(node_target: str) -> str:
    return AuthorizedTargetsRepository._extract_domain(node_target).lstrip("*.")


def _forbidden_message(target: str, decision: Any) -> str:
    """Human message for a denied TargetAuthorizationService decision, keeping
    the familiar 'add it to authorized targets' wording for the common case."""
    if getattr(decision, "code", None) == "not_authorized":
        return f"{target} is not an authorized target. Add it to authorized targets first."
    return f"{target} refused by target authorization: {decision.reason}"


async def _authorize_domain(params: Dict[str, Any], context: Context) -> None:
    from siorf.core.target_authorization import authorize_target, RECON

    target = params["target"]
    decision = await authorize_target(
        AuthorizedTargetsRepository(context.db), target, operation=RECON, soft_resolution=True)
    if not decision.allowed:
        raise PipelineForbidden(_forbidden_message(target, decision))
    await _campaign_gate(params, target, "recon", context)


async def _authorize_network(params: Dict[str, Any], context: Context) -> None:
    target = params["target"]
    authorized, _ = await AuthorizedTargetsRepository(context.db).is_network_authorized(target)
    if not authorized:
        raise PipelineForbidden(
            f"{target} is not fully contained in an authorized IP/CIDR range. Add it to authorized targets first.")
    await _campaign_gate(params, target, "network_discovery", context)


def _scan_service() -> Any:
    from siorf.api.dependencies import get_scan_service

    service = get_scan_service()
    if service is None:
        raise PipelineForbidden("Web Scan: the scan service is not ready")
    return service


async def _authorize_web(params: Dict[str, Any], context: Context) -> Tuple[Dict[str, Any], Optional[str]]:
    """The checks of POST /scans: allow-list, workspace, quota and campaign."""
    from siorf.api.services.scan_launch import authorize_scan_launch

    from siorf.core.target_authorization import authorize_target, WEB_SCAN

    target = params["target"]
    if not target.lower().startswith(("http://", "https://")):
        raise g.PipelineError("Web Scan: the target must be an http or https URL")
    # Full gate (registry + governance + fail-closed IP/DNS-rebinding policy),
    # consistent with POST /scans. create_scan re-applies it at launch, so this
    # is an early, governance-aware reject. soft_resolution keeps a registered
    # but momentarily-unresolvable host launchable (matches scan_service).
    decision = await authorize_target(
        AuthorizedTargetsRepository(context.db), target, operation=WEB_SCAN, soft_resolution=True)
    if not decision.allowed:
        raise PipelineForbidden(_forbidden_message(target, decision))
    profile = params["profile"]
    config: Dict[str, Any] = {"profile": profile, "scan_profile": SCAN_PROFILES[profile]}
    if params.get("campaign_id"):
        config["campaign_id"] = params["campaign_id"]
    return await authorize_scan_launch(context.db, context.user, target, config, context.scope.workspace_id)


async def _uploaded_file(
    file_id: str, context: Context, extensions: Optional[tuple] = None, max_bytes: Optional[int] = None,
) -> Tuple[Path, Dict[str, Any]]:
    """An uploaded file the caller owns (administrators may use any)."""
    from siorf.api.services.file_service import FileService

    metadata = await context.db.get_file_metadata(file_id)
    is_admin = str(context.user.get("role", "")).lower() == "admin"
    if not metadata or (metadata.get("uploaded_by") != context.user_id and not is_admin):
        raise g.PipelineError("The uploaded file was not found")
    path = FileService(context.db).file_storage._get_stored_path(file_id)
    if not path.exists():
        raise g.PipelineError("The uploaded file is no longer in storage")
    name = str(metadata.get("original_filename") or "")
    if extensions and not name.lower().endswith(extensions):
        raise g.PipelineError(f"{name}: expected a {' or '.join(extensions)} file")
    if max_bytes and path.stat().st_size > max_bytes:
        raise g.PipelineError(f"{name} exceeds the maximum size of {max_bytes} bytes")
    return path, metadata


# ---------------------------------------------------------------------- plan limits

_BILLING_ALIASES = {"purple_phase": "purple_team", "auth_dast": "scanner_module"}


async def reserve_plan(graph: Dict[str, Any], context: Context) -> Dict[str, str]:
    """Takes one scan of the workspace's plan for every node that launches a module, the same way
    the module's own route does. All or nothing. Returns node id -> usage id (empty when not enforced)."""
    from siorf.billing.entitlements import MODULE_PACK, release, reserve

    taken: Dict[str, str] = {}
    try:
        for node in graph["nodes"]:
            module = _BILLING_ALIASES.get(node["type"], node["type"])
            if module not in MODULE_PACK:
                continue
            usage_id = await reserve(context.db, context.user, (context.scope.workspace_id,), module)
            if usage_id:
                taken[node["id"]] = usage_id
    except BaseException:
        for usage_id in taken.values():
            await release(context.db, usage_id)
        raise
    return taken


async def release_plan(usage_ids: List[str], context: Context) -> None:
    from siorf.billing.entitlements import release

    for usage_id in usage_ids:
        await release(context.db, usage_id)


# ---------------------------------------------------------------------- repository

def strip_git_directory(zip_bytes: bytes) -> bytes:
    """Only the secrets scanner reads history; leaving ``.git`` out keeps the others within their size caps."""
    target = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(zip_bytes)) as source, \
            zipfile.ZipFile(target, "w", compression=zipfile.ZIP_DEFLATED) as destination:
        for info in source.infolist():
            if ".git" not in info.filename.split("/"):
                destination.writestr(info, source.read(info))
    return target.getvalue()


async def clone(params: Dict[str, Any], consumers: List[str], context: Context) -> Dict[str, Any]:
    from siorf.code_audit.git_source import clone_git_source_to_zip

    configs = {m: module_config(g.CATALOG[m]["config"]) for m in consumers if m in g.REPO_SCANNERS}
    history = "secrets" in configs
    # git runs as a blocking subprocess, so the clone gets its own thread and event loop.
    snapshot = await asyncio.to_thread(asyncio.run, clone_git_source_to_zip(
        params["repo_url"],
        ref=params.get("ref") or None,
        clone_depth=int(configs["secrets"].get("git_clone_depth", 0)) if history else 1,
        timeout_seconds=max(float(c.get("git_timeout_seconds", 120.0)) for c in configs.values()),
        max_zip_size_bytes=max(
            int(c.get("git_max_zip_size_bytes", c.get("max_zip_size_bytes", 100 * 1024 * 1024)))
            for c in configs.values()),
        allow_local_paths=all(bool(c.get("git_allow_local_paths", False)) for c in configs.values()),
    ))
    return {
        "zip": snapshot.zip_bytes, "filename": snapshot.filename,
        "resolved_ref": snapshot.resolved_ref, "repo_url": params["repo_url"],
    }


async def scan_repository(
    module: str, params: Dict[str, Any], snapshot: Dict[str, Any], context: Context, detail: Dict[str, Any],
) -> Dict[str, Any]:
    data = snapshot["zip"]
    if module != "secrets":
        data = await asyncio.to_thread(strip_git_directory, data)
    if module == "container":
        return await _scan_containers(data, snapshot, context, detail)
    if module == "code_audit":
        return await _code_audit(data, snapshot, context, detail)

    filename = snapshot["filename"]
    file_hash = hashlib.sha256(data).hexdigest()
    scan_id = str(uuid.uuid4())
    record = {
        "scan_id": scan_id, "file_path": f"git:{snapshot['repo_url']}@{snapshot['resolved_ref']}",
        "file_hash": file_hash, "results": {}, "status": "running",
        "tenant_workspace_id": context.scope.workspace_id,
        "progress": {"stage": "queued", "progress": 0.0, "source": "pipeline"},
    }
    job: Dict[str, Any] = {"scan_id": scan_id, "filename": filename, "file_hash": file_hash}

    if module == "sast":
        from siorf.api.routers.sast import _run_scan_background
        from siorf.api.services.sast_service import get_sast_service
        service = await get_sast_service()
        job.update(zip_bytes=data, sast_service=service, deep_scan=params["deep_scan"])
    elif module == "sca":
        from siorf.api.routers.sca import _run_scan_background
        from siorf.api.services.sca_service import get_sca_service
        service = await get_sca_service()
        job.update(file_bytes=data, sca_service=service)
    elif module == "secrets":
        from siorf.api.routers.secrets import _run_scan_background
        from siorf.api.services.secrets_service import get_secrets_service
        service = await get_secrets_service()
        job.update(zip_bytes=data, secrets_service=service)
    else:
        from siorf.api.routers.cspm import _run_scan_background
        from siorf.api.services.cspm_service import get_cspm_service
        service = await get_cspm_service()
        record["scan_mode"] = params["mode"]
        job.update(data=data, cspm_service=service, scan_mode=params["mode"])

    await service.save_scan(**record)
    detail["scan_id"] = scan_id
    async with _tracked(lambda: service.update_scan_status(scan_id, "failed", _cancelled_progress())):
        await _run_scan_background(**job)
    return _require_completed(await service.get_scan(scan_id, context.scope), module)["results"]


async def _scan_containers(
    data: bytes, snapshot: Dict[str, Any], context: Context, detail: Dict[str, Any],
) -> Dict[str, Any]:
    from siorf.api.routers.container import _repo_container_candidates, _run_scan_background
    from siorf.api.services.container_service import get_container_service

    limit = int(module_config("container").get("git_max_container_files", 25))
    candidates = _repo_container_candidates(data, max_files=limit)
    findings: List[Dict[str, Any]] = []
    incomplete: List[str] = []
    if not candidates:
        incomplete.append("no Dockerfile, Compose file or Kubernetes manifest was found")
    if len(candidates) >= limit:
        incomplete.append(f"only the first {limit} container files were scanned")
    service = await get_container_service()
    detail["scan_ids"] = []
    for mode, name, content in candidates:
        scan_id, file_hash = str(uuid.uuid4()), hashlib.sha256(content).hexdigest()
        file_path = f"git:{snapshot['repo_url']}@{snapshot['resolved_ref']}:{name}"
        await service.save_scan(
            scan_id=scan_id, scan_mode=mode, file_path=file_path, file_hash=file_hash, results={},
            status="running", progress={"stage": "queued", "progress": 0.0, "source": "pipeline"},
            tenant_workspace_id=context.scope.workspace_id)
        detail["scan_ids"].append(scan_id)
        async with _tracked(lambda: service.update_scan_status(scan_id, "failed", _cancelled_progress())):
            await _run_scan_background(
                scan_id=scan_id, scan_mode=mode, data=content, filename=file_path, file_hash=file_hash,
                container_service=service)
        results = _require_completed(await service.get_scan(scan_id, context.scope), "container")["results"]
        if results.get("truncated"):
            incomplete.append(f"{name}: results were truncated")
        for key, value in results.items():
            if isinstance(value, list) and (key == "findings" or key.endswith("_findings")):
                findings.extend({**item, "file": name} for item in value if isinstance(item, dict))
    return {"findings": findings, "incomplete": incomplete}


async def _code_audit(
    data: bytes, snapshot: Dict[str, Any], context: Context, detail: Dict[str, Any],
) -> Dict[str, Any]:
    from siorf.api.routers.code_audit import _load_audit, _run_audit_background
    from siorf.api.services.code_audit_service import get_code_audit_service

    service = await get_code_audit_service()
    audit_id, file_hash = str(uuid.uuid4()), hashlib.sha256(data).hexdigest()
    await service.save_audit(
        audit_id=audit_id, tenant_workspace_id=context.scope.workspace_id,
        file_path=f"git:{snapshot['repo_url']}@{snapshot['resolved_ref']}", file_hash=file_hash,
        results={}, status="running", progress={"stage": "queued", "progress": 0.0, "source": "pipeline"})
    detail["scan_id"] = audit_id
    async with _tracked(lambda: service.update_audit_status(audit_id, "failed", _cancelled_progress())):
        await _run_audit_background(
            audit_id=audit_id, zip_bytes=data, filename=snapshot["filename"], file_hash=file_hash,
            audit_service=service, repo_url=snapshot["repo_url"], ref=snapshot["resolved_ref"])
    # _load_audit applies the false-positive suppression rules, as the audit views do.
    results = _require_completed(await _load_audit(service, audit_id, context.scope), "code audit")["results"]
    comments = results.get("pr_comments") or []
    incomplete: List[str] = []
    if len(comments) >= CODE_AUDIT_COMMENT_CAP:
        incomplete.append(f"only the first {CODE_AUDIT_COMMENT_CAP} review findings are available")
    if results.get("truncated"):
        incomplete.append("not every file was audited")
    if (results.get("sast") or {}).get("error"):
        incomplete.append("the SAST pass failed")
    return {
        "findings": [
            {"rule_id": c.get("rule_id") or c.get("category"), "description": c.get("issue"),
             "file": c.get("file"), "line": c.get("line"), "severity": c.get("severity"),
             "confidence_tier": c.get("confidence")}
            for c in comments
        ],
        "incomplete": incomplete,
    }


# ---------------------------------------------------------------------- discovery

async def _recon(params: Dict[str, Any], context: Context, detail: Dict[str, Any]) -> Dict[str, Any]:
    from siorf.api.routers.recon import _run_recon_background
    from siorf.api.services.recon_service import get_recon_service

    # Authorization can be revoked or expire while earlier nodes run.
    await _authorize_domain(params, context)
    service = await get_recon_service()
    target, scan_id = params["target"], str(uuid.uuid4())
    await service.save_scan(
        scan_id=scan_id, target=target, results={}, status="running",
        progress={"stage": "queued", "progress": 0.0}, created_by=context.user_id,
        tenant_workspace_id=context.scope.workspace_id)
    detail["scan_id"] = scan_id
    async with _tracked(lambda: service.update_scan_status(scan_id, "failed", _cancelled_progress())):
        await _run_recon_background(
            scan_id=scan_id, target=target, recon_service=service, scan_service=None,
            authorized_targets_repo=AuthorizedTargetsRepository(context.db), created_by=context.user_id,
            deep_scan=False, max_web_scans=1)
    record = _require_completed(await service.get_scan(scan_id), "recon")
    return (record.get("results") or {}).get("counts") or {}


async def _asm(params: Dict[str, Any], context: Context, detail: Dict[str, Any]) -> Dict[str, Any]:
    from siorf.api.routers.asm import _run_asm_scan_background
    from siorf.api.services.asm_service import get_asm_service
    from siorf.api.services.recon_service import get_recon_service

    await _authorize_domain(params, context)
    recon_service = await get_recon_service()
    target, scan_id = _domain(params["target"]), str(uuid.uuid4())
    await recon_service.save_scan(
        scan_id=scan_id, target=target, results={}, status="running",
        progress={"stage": "queued", "progress": 0.0}, created_by=context.user_id,
        tenant_workspace_id=context.scope.workspace_id)
    detail["scan_id"] = scan_id
    asm_service = await get_asm_service()
    async with _tracked(lambda: recon_service.update_scan_status(scan_id, "failed", _cancelled_progress())):
        await _run_asm_scan_background(
            recon_scan_id=scan_id, target=target, created_by=context.user_id,
            asm_service=asm_service, recon_service=recon_service,
            authorized_targets_repo=AuthorizedTargetsRepository(context.db),
            tenant_workspace_id=context.scope.workspace_id)
    record = _require_completed(await recon_service.get_scan(scan_id), "attack surface")
    return (record.get("results") or {}).get("counts") or {}


async def _network(params: Dict[str, Any], context: Context, detail: Dict[str, Any]) -> Dict[str, Any]:
    from siorf.api.routers.network_discovery import _run_network_discovery_background
    from siorf.api.services.network_discovery_service import get_network_discovery_service

    await _authorize_network(params, context)
    service = await get_network_discovery_service()
    target, scan_id = params["target"], str(uuid.uuid4())
    await service.save_scan(
        scan_id=scan_id, target=target, results={}, status="running",
        progress={"stage": "queued", "progress": 0.0}, created_by=context.user_id,
        tenant_workspace_id=context.scope.workspace_id)
    detail["scan_id"] = scan_id
    async with _tracked(lambda: service.update_scan_status(scan_id, "failed", _cancelled_progress())):
        await _run_network_discovery_background(
            scan_id=scan_id, target=target, network_discovery_service=service,
            authorized_targets_repo=AuthorizedTargetsRepository(context.db))
    record = _require_completed(await service.get_scan(scan_id), "network discovery")
    return (record.get("results") or {}).get("counts") or {}


# ---------------------------------------------------------------------- application

async def _web_scan(params: Dict[str, Any], context: Context, detail: Dict[str, Any]) -> Dict[str, Any]:
    from siorf.api.services.scan_launch import stamp_workspace

    service = _scan_service()
    config, workspace_id = await _authorize_web(params, context)
    job, reused = await service.create_scan(target=params["target"], config=config, requesting_user=context.user)
    incomplete: List[str] = []
    if reused:
        if (job.config or {}).get("_workspace_id") != context.scope.workspace_id:
            raise RuntimeError("A scan of this target is already running outside this workspace")
        incomplete.append("attached to an already running scan of this target, whose profile may differ")
    else:
        await stamp_workspace(context.db, workspace_id, job.job_id)
    detail["scan_id"] = job.job_id
    if reused:
        detail["reused"] = True  # attached to an existing scan: its plan unit is given back

    async def cancel() -> None:
        # A scan that someone else started and this run merely attached to keeps going.
        if not reused:
            await service.cancel_scan(job.job_id, requesting_user=context.user)

    deadline = time.time() + WEB_TIMEOUT_SECONDS
    async with _tracked(cancel):
        while True:
            current = await service.get_scan(job.job_id, requesting_user=context.user)
            state = current.state.value if current else None
            if state in ("completed", "failed", "cancelled"):
                break
            if time.time() > deadline:
                raise RuntimeError(
                    f"The web scan was still {state or 'unreadable'} when the pipeline stopped waiting")
            await asyncio.sleep(WEB_POLL_SECONDS)
    if state != "completed":
        raise RuntimeError(f"The web scan ended as {state}")
    findings = await service.get_findings(
        job.job_id, limit=g.MAX_FINDINGS + 1, offset=0, requesting_user=context.user)
    return {"findings": findings, "incomplete": incomplete}


async def _mobile(params: Dict[str, Any], context: Context, detail: Dict[str, Any]) -> Dict[str, Any]:
    from siorf.api.routers.mobile import _run_scan_background
    from siorf.api.services.mobile_service import get_mobile_service

    path, metadata = await _uploaded_file(
        params["file_id"], context, g.MOBILE_EXTENSIONS,
        int(module_config("mobile").get("max_upload_bytes", 250 * 1024 * 1024)))
    filename = metadata["original_filename"]
    platform = "android" if filename.lower().endswith(".apk") else "ios"
    data = await asyncio.to_thread(path.read_bytes)
    file_hash, scan_id = hashlib.sha256(data).hexdigest(), str(uuid.uuid4())
    service = await get_mobile_service()
    await service.save_scan(
        scan_id=scan_id, platform=platform, file_path=filename, file_hash=file_hash, results={},
        status="running", progress={"stage": "queued", "progress": 0.0},
        owner_id=context.user_id, tenant_workspace_id=context.scope.workspace_id)
    detail["scan_id"] = scan_id
    async with _tracked(lambda: service.update_scan_status(scan_id, "failed", _cancelled_progress())):
        await _run_scan_background(
            scan_id=scan_id, platform=platform, data=data, filename=filename, file_hash=file_hash,
            mobile_service=service, actor=context.user_id)
    return _require_completed(await service.get_scan(scan_id), "mobile")["results"]


async def _binary(params: Dict[str, Any], context: Context, detail: Dict[str, Any]) -> Dict[str, Any]:
    from siorf.api.routers.binary_analysis import _recover_vulnerabilities, _run_analysis_background
    from siorf.api.services.binary_analysis_service import get_binary_analysis_service

    path, metadata = await _uploaded_file(params["file_id"], context)
    filename = metadata["original_filename"]
    file_hash = await asyncio.to_thread(_hash_file, path)
    analysis_id = str(uuid.uuid4())
    source = {"file_id": params["file_id"], "storage_path": str(path), "filename": filename, "temporary": False}
    service = await get_binary_analysis_service()
    await service.save_analysis(
        analysis_id=analysis_id, file_path=filename, file_hash=file_hash, analysis_type="comprehensive",
        results={"file_size": path.stat().st_size, "analysis_source": source}, status="running",
        progress={"stage": "initializing", "progress": 0.0}, uploaded_by=context.user_id)
    detail["scan_id"] = analysis_id
    # cleanup_temp_file=False: the path is the user's stored upload.
    async with _tracked(lambda: service.update_analysis_status(analysis_id, "failed", _cancelled_progress())):
        await _run_analysis_background(
            analysis_id=analysis_id, tmp_path=str(path), analysis_type="comprehensive", profile=params["profile"],
            filename=filename, file_hash=file_hash, analysis_service=service, source_metadata=source,
            cleanup_temp_file=False)
    results = _require_completed(await service.get_analysis(analysis_id), "binary analysis").get("results") or {}
    return {"findings": [
        {**item, "file": filename, "confidence_tier": item.get("confidence_tier") or "needs_review"}
        for item in _recover_vulnerabilities(results) if isinstance(item, dict)
    ]}


def _hash_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


# ---------------------------------------------------------------------- authorization diff

def _require(context: Context, permission: Permission, label: str) -> None:
    if not check_permission(context.user.get("permissions", []), permission):
        raise PipelineForbidden(f"{label} needs the {permission.value} permission")


async def record_access_of(context: Context) -> Any:
    """What this run may read: records of its workspace, and the caller's own unassigned ones."""
    from siorf.api.services.record_tenancy import resolve_record_access

    return await resolve_record_access(context.user, context.scope.workspace_id, None, context.db)


async def _login_profile(profile_id: str, context: Context) -> Dict[str, Any]:
    from siorf.api.services.authenticated_dast_service import get_authenticated_dast_profile_service

    service = await _dast_service(get_authenticated_dast_profile_service)
    profile = await service.get_profile(profile_id, await record_access_of(context))
    if not profile:
        # The same answer for a missing profile and for another workspace's profile.
        raise g.PipelineError("A selected login profile cannot be loaded")
    return profile


async def _dast_service(provider: Callable[[], Any]) -> Any:
    service = provider()
    return await service if asyncio.iscoroutine(service) else service


async def _authorize_authz(params: Dict[str, Any], context: Context) -> None:
    """The target, every endpoint and both login pages must be authorized targets."""
    _require(context, Permission.AUTH_DAST_PROFILE_READ, "Authz Diff")
    endpoints = g.authz_endpoints_of(params["endpoints"])
    urls = [params["target"], *[e["url"] for e in endpoints]]
    for role in ("role_a", "role_b"):
        urls.append(str((await _login_profile(params[role], context)).get("login_url") or ""))
    from siorf.core.target_authorization import authorize_target, DAST

    repo = AuthorizedTargetsRepository(context.db)
    for url in dict.fromkeys(urls):
        decision = await authorize_target(repo, url, operation=DAST, soft_resolution=True)
        if not decision.allowed:
            raise PipelineForbidden(_forbidden_message(url, decision))
        await _campaign_gate(params, url, "authz_diff", context)


async def _authz_diff(params: Dict[str, Any], context: Context, detail: Dict[str, Any]) -> Dict[str, Any]:
    from siorf.api.routers.authz_diff import AuthzDiffRunRequest, run_authz_diff
    from siorf.attack_engine.authz_diff_engine import AuthzDiffEngine
    from siorf.scanner_modules.p1_handlers import _resolve_role_headers

    await _authorize_authz(params, context)
    roles = []
    for key in ("role_a", "role_b"):
        profile = await _login_profile(params[key], context)
        headers = await _resolve_role_headers(params[key], params["target"])
        if not headers:
            raise RuntimeError(f"Sign-in with the login profile '{profile.get('name')}' returned no session")
        roles.append({"name": str(profile.get("name") or key), "headers": headers})
    body = AuthzDiffRunRequest(
        target=params["target"], endpoints=g.authz_endpoints_of(params["endpoints"]), roles=roles)
    result = await run_authz_diff(
        body=body, current_user=context.user, engine=AuthzDiffEngine(),
        x_workspace_id=context.scope.workspace_id, workspace_id=None)
    detail["scan_id"] = result["run_id"]
    incomplete = [] if result.get("matrix") else ["no endpoint was replayed"]
    return {"findings": result.get("findings") or [], "incomplete": incomplete}


# ---------------------------------------------------------------------- scanner modules

def _module_request(node_type: str, params: Dict[str, Any]) -> Tuple[str, Dict[str, Any]]:
    if node_type == "scanner_module":
        return params["module_id"], g.module_config_of(params["config"])
    config: Dict[str, Any] = {"login_profile_id": params["login_profile"]}
    if params.get("role_b"):
        config.update(role_b_profile_id=params["role_b"], role_diff_enabled=True)
    return "authenticated-browser-dast", config


async def _authorize_module(
    module_id: str, config: Dict[str, Any], params: Dict[str, Any], context: Context,
) -> Dict[str, Any]:
    """The checks of POST /scanner-modules/runs."""
    from siorf.scanner_modules import get_scanner_module
    from siorf.scanner_modules.access import (
        ScannerAccessDenied, campaign_targets, check_record_references, check_run_access)

    module = get_scanner_module(module_id)
    if not module or module.get("maturity") != "live-safe":
        raise g.PipelineError(f"Scanner module '{module_id}' is not available")
    if module_id == "authenticated-browser-dast" or any(k.endswith("_profile_id") for k in config):
        _require(context, Permission.AUTH_DAST_PROFILE_READ, module.get("name", module_id))
    try:
        # Narrower than the route check: a member of two workspaces must not mix their records.
        await check_record_references(context.db, await record_access_of(context), module_id, config)
        await check_run_access(context.db, context.user, module_id, params["target"], config)
        targets = await campaign_targets(module_id, params["target"], config)
    except ScannerAccessDenied as exc:
        raise PipelineForbidden(str(exc)) from exc
    if targets:
        from siorf.campaigns.gate import enforce_campaign_gate

        extra = {"extra_targets": targets[1:]} if len(targets) > 1 else {}
        await enforce_campaign_gate(
            context.db, context.user, context.scope.workspace_id, params.get("campaign_id") or None,
            targets[0], "scanner_module", **extra)
    return module


async def _run_module(
    node_type: str, params: Dict[str, Any], context: Context, detail: Dict[str, Any],
) -> Dict[str, Any]:
    from siorf.api.routers.scanner_modules import (
        ScannerModuleRunCreate, _encrypt_sensitive_config, _run_background)
    from siorf.api.services.scanner_modules_service import get_scanner_modules_service
    from siorf.attack_engine.oob_collaborator import oob_owner

    module_id, config = _module_request(node_type, params)
    await _authorize_module(module_id, config, params, context)
    service = await get_scanner_modules_service()
    run_id = str(uuid.uuid4())
    payload = ScannerModuleRunCreate(
        module_id=module_id, target=params["target"], config=_encrypt_sensitive_config(config))
    await service.save_run(
        run_id=run_id, module_id=module_id, target=params["target"], config=payload.config, results={},
        status="running", progress={"stage": "queued", "progress": 0.0, "percentage": 0, "queue_state": "queued"},
        created_by=context.user_id, tenant_workspace_id=context.scope.workspace_id)
    detail["scan_id"] = run_id
    async with _tracked(lambda: service.update_status(run_id, "failed", _cancelled_progress())):
        with oob_owner(context.user_id, context.scope.workspace_id):
            await _run_background(run_id, payload, service)
    results = _require_completed(await service.get_run(run_id), "scanner module")["results"]
    findings = results.get("findings") or []
    incomplete = [
        str(f.get("title"))[:200] for f in findings
        if isinstance(f, dict) and any(marker in str(f.get("id")) for marker in _MODULE_NOT_RUN)
    ]
    # A crawl that never signed in must not read as a clean authenticated result.
    if node_type == "auth_dast" and not (results.get("execution_summary") or {}).get("authenticated"):
        incomplete.append("sign-in did not succeed, so the application was not tested as a signed-in user")
    return {"findings": findings, "incomplete": incomplete}


async def _auth_dast(params: Dict[str, Any], context: Context, detail: Dict[str, Any]) -> Dict[str, Any]:
    return await _run_module("auth_dast", params, context, detail)


async def _scanner_module(params: Dict[str, Any], context: Context, detail: Dict[str, Any]) -> Dict[str, Any]:
    return await _run_module("scanner_module", params, context, detail)


# ---------------------------------------------------------------------- purple team

async def _purple_phase_of(params: Dict[str, Any], context: Context) -> Tuple[Any, str, str]:
    """The checks of the phase execute route that can be made before a run starts."""
    from siorf.api.routers.purple_team import _phase_definition, _visible_run
    from siorf.api.services.purple_team_service import get_purple_team_service
    from siorf.purple_team.phase_executors import _kill_switch_enabled

    # The phase executors' scope check cannot read a bare host name.
    if not params["target"].lower().startswith(("http://", "https://")):
        raise g.PipelineError("Purple Team Phase: the target must be an http or https URL")
    run_id, _, phase_id = params["phase"].partition(":")
    service = await get_purple_team_service()
    run = await _visible_run(service, run_id, context.user)
    if run.get("workspace_id") and run["workspace_id"] != context.scope.workspace_id:
        raise PipelineForbidden("That purple-team run belongs to another workspace")
    phase = _phase_definition(run, phase_id)
    if not phase or phase.get("execution_kind") not in PURPLE_AUTOMATED_KINDS:
        raise g.PipelineError("Purple Team Phase: pick an automated phase")
    if not _kill_switch_enabled():
        raise PipelineForbidden(
            "Purple-team phase execution is disabled on this instance (PURPLE_TEAM_EXECUTION_ENABLED)")
    authorized, _ = await AuthorizedTargetsRepository(context.db).is_authorized(params["target"])
    if not authorized:
        raise PipelineForbidden(f"{params['target']} is not an authorized target. Add it to authorized targets first.")
    await _campaign_gate(params, params["target"], "purple_team", context)
    return service, run_id, phase_id


async def _purple_phase(params: Dict[str, Any], context: Context, detail: Dict[str, Any]) -> Dict[str, Any]:
    from siorf.api.routers.purple_team import PhaseExecuteRequest, _phase_state, execute_run_phase

    service, run_id, phase_id = await _purple_phase_of(params, context)
    body = PhaseExecuteRequest(
        target=params["target"], workspace_id=context.scope.workspace_id,
        campaign_id=params.get("campaign_id") or None)
    await execute_run_phase(
        run_id=run_id, phase_id=phase_id, body=body, svc=service, current_user=context.user, db=context.db)
    detail["scan_id"] = run_id
    deadline = time.time() + PURPLE_TIMEOUT_SECONDS
    while True:
        state = _phase_state(await service.get_run(run_id) or {}, phase_id) or {}
        if state.get("execution_status") != "running":
            break
        if time.time() > deadline:
            raise RuntimeError("The phase was still running when the pipeline stopped waiting")
        await asyncio.sleep(PURPLE_POLL_SECONDS)
    log = await service.get_phase_execution_log(run_id, phase_id) or {}
    if not log.get("success"):
        raise RuntimeError(log.get("error") or state.get("last_error") or "The phase did not succeed")
    detail["summary"] = log.get("summary")
    return {"findings": (log.get("engine_output") or {}).get("findings") or []}


# ---------------------------------------------------------------------- editor choices

async def choices(context: Context) -> Dict[str, List[Dict[str, str]]]:
    """Values for the editor's ``choice`` parameters, limited to what this user may read."""
    from siorf.scanner_modules import list_scanner_modules

    permissions = context.user.get("permissions", [])
    out: Dict[str, List[Dict[str, str]]] = {"scanner_modules": [], "dast_profiles": [], "purple_phases": []}
    if not check_permission(permissions, Permission.SCANS_READ):
        return out
    out["scanner_modules"] = [
        {"value": m["module_id"], "label": f"{m['name']} ({m.get('category', '')})"}
        for m in list_scanner_modules() if m.get("maturity") == "live-safe"
    ]
    if check_permission(permissions, Permission.AUTH_DAST_PROFILE_READ):
        from siorf.api.services.authenticated_dast_service import get_authenticated_dast_profile_service

        service = await _dast_service(get_authenticated_dast_profile_service)
        out["dast_profiles"] = [
            {"value": str(p.get("profile_id") or p.get("id")), "label": str(p.get("name"))}
            for p in await service.list_profiles(await record_access_of(context))
        ]

    from siorf.api.routers.purple_team import _is_admin, _phase_definition
    from siorf.api.services.purple_team_service import get_purple_team_service

    purple = await get_purple_team_service()
    viewer = None if _is_admin(context.user) else context.user_id
    for summary in await purple.list_runs(limit=30, viewer=viewer):
        run = await purple.get_run(summary["run_id"]) or {}
        if run.get("workspace_id") not in (None, "", context.scope.workspace_id):
            continue
        for state in run.get("phases_state") or []:
            phase = _phase_definition(run, state.get("phase_id")) or {}
            if phase.get("execution_kind") in PURPLE_AUTOMATED_KINDS:
                out["purple_phases"].append({
                    "value": f"{summary['run_id']}:{state['phase_id']}",
                    "label": f"{summary['title']} · {phase.get('name') or phase.get('title') or state['phase_id']}",
                })
    return out


INVENTORY_RUNNERS = {"recon": _recon, "asm": _asm, "network_discovery": _network}
SCAN_RUNNERS = {
    "web_scan": _web_scan, "authz_diff": _authz_diff, "auth_dast": _auth_dast,
    "scanner_module": _scanner_module, "purple_phase": _purple_phase, "mobile": _mobile, "binary": _binary,
}
