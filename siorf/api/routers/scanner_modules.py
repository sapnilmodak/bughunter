"""Advanced scanner module API."""

from __future__ import annotations

import asyncio
import uuid
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Body, Depends, Header, HTTPException, Query, Response
from pydantic import BaseModel, Field

from siorf.api.auth.dependencies import require_permission
from siorf.api.auth.rbac import Permission
from siorf.api.dependencies import get_database
from siorf.attack_engine.oob_collaborator import current_oob_owner, oob_owner
from siorf.api.services.scanner_modules_service import (
    ScannerModulesService,
    get_scanner_modules_service,
)
from siorf.api.services.record_tenancy import RecordAccess, named_workspace, record_access, resolve_record_access
from siorf.campaigns.gate import enforce_campaign_gate
from siorf.durable_queue.authz import actor
from siorf.durable_queue.jobs import scanner_module_replay_safe
from siorf.durable_queue.runtime import launch
from siorf.scanner_modules import ScannerModuleEngine, get_scanner_module, list_scanner_modules
from siorf.scanner_modules.access import ScannerAccessDenied, campaign_targets, check_run_access
from siorf.utils.credential_crypto import encrypt_credential
from siorf.utils.logger import Logger
from siorf.billing.entitlements import release_current, require_entitlement

router = APIRouter(prefix="/api/v1/scanner-modules", tags=["scanner-modules"])
logger = Logger.get_logger(__name__)

# Same sensitive-key marker list ScannerModuleEngine._redact_config uses for
# the display copy in results.config - reused here to encrypt those same
# values (e.g. active-directory-ldap's bind_password, credentialed-
# infrastructure's ssh_password) before ANY persistence, since this
# top-level `config` DB column is written immediately at scan start,
# before engine.run() ever produces a redacted results.config. Mirrors
# siorf/utils/credential_crypto.py's existing contract: "must never reach
# storage or a log line in plaintext."
_SENSITIVE_CONFIG_KEY_MARKERS = ("password", "token", "secret", "key", "authorization", "auth_header")


def _encrypt_sensitive_config(config: Dict[str, Any]) -> Dict[str, Any]:
    encrypted = {}
    for key, value in config.items():
        if isinstance(value, str) and any(marker in key.lower() for marker in _SENSITIVE_CONFIG_KEY_MARKERS):
            encrypted[key] = encrypt_credential(value)
        else:
            encrypted[key] = value
    return encrypted


def _findings_from_sarif(runs: List[Any]) -> List[Dict[str, Any]]:
    """Normalise SARIF results into module findings; 400 on a malformed document."""
    severities = {"error": "high", "warning": "medium", "note": "low", "none": "info"}

    def obj(value: Any, where: str) -> Dict[str, Any]:
        if value is None:
            return {}
        if not isinstance(value, dict):
            raise HTTPException(status_code=400, detail=f"Invalid SARIF payload: {where} must be an object")
        return value

    findings: List[Dict[str, Any]] = []
    for run_index, run in enumerate(runs):
        if not isinstance(run, dict):
            raise HTTPException(status_code=400, detail=f"Invalid SARIF payload: runs[{run_index}] must be an object")
        driver = obj(obj(run.get("tool"), "tool").get("driver"), "tool.driver")
        tool = str(driver.get("name") or "external-sarif")
        results = run.get("results") or []
        if not isinstance(results, list):
            raise HTTPException(status_code=400, detail=f"Invalid SARIF payload: runs[{run_index}].results must be an array")
        for result in results:
            result = obj(result, "result")
            rule_id = str(result.get("ruleId") or "sarif-result")
            message = str(obj(result.get("message"), "result.message").get("text") or rule_id)
            locations = result.get("locations")
            first = locations[0] if isinstance(locations, list) and locations else None
            physical = obj(obj(first, "location").get("physicalLocation"), "physicalLocation")
            findings.append({
                "id": f"sarif-hub-{len(findings)}-{rule_id}",
                "title": message[:200],
                "severity": severities.get(str(result.get("level") or "warning"), "medium"),
                "confidence": "medium",
                "category": "sarif-import",
                "description": message,
                "evidence": {
                    "module_id": "sarif-hub",
                    "tool": tool,
                    "rule_id": rule_id,
                    "uri": obj(physical.get("artifactLocation"), "artifactLocation").get("uri"),
                    "line": obj(physical.get("region"), "region").get("startLine"),
                },
                "remediation": "Review the finding in the originating tool.",
            })
    return findings


class ScannerModuleRunCreate(BaseModel):
    module_id: str = Field(..., min_length=1)
    target: str = Field(..., min_length=1)
    config: Dict[str, Any] = Field(default_factory=dict)


@router.get("")
async def list_modules(
    priority: Optional[str] = Query(None, pattern="^(P0|P1|P2|p0|p1|p2)$"),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_READ)),
) -> List[Dict[str, Any]]:
    return list_scanner_modules(priority=priority)


@router.get("/runs")
async def list_runs(
    module_id: Optional[str] = Query(None),
    status: Optional[str] = Query(None),
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
    service: ScannerModulesService = Depends(get_scanner_modules_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_READ)),
    access: RecordAccess = Depends(record_access),
) -> List[Dict[str, Any]]:
    return await service.list_runs(module_id=module_id, status=status, limit=limit, offset=offset, access=access)


@router.post("/runs", dependencies=[Depends(require_entitlement("scanner_module"))])
async def start_run(
    payload: ScannerModuleRunCreate,
    idempotency_key: Optional[str] = Header(None, alias="Idempotency-Key"),
    service: ScannerModulesService = Depends(get_scanner_modules_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_CREATE)),
    x_workspace_id: Optional[str] = Header(None, alias="X-Workspace-Id"),
    db: Any = Depends(get_database),
    workspace_id: Optional[str] = Query(None, max_length=128, description="Optional workspace; membership is enforced"),
) -> Dict[str, Any]:
    module = get_scanner_module(payload.module_id)
    if not module:
        raise HTTPException(status_code=404, detail="Scanner module not found")
    if module.get("maturity") != "live-safe":
        raise HTTPException(
            status_code=409,
            detail=(
                f"{module.get('name', payload.module_id)} is not runnable until its real "
            "scanner engine is configured. No scan was started."
            ),
        )
    # Verified before anything is read or persisted; the run's OOB canaries are attributed to it.
    tenant_workspace_id = await named_workspace(current_user, x_workspace_id, workspace_id, db)
    try:
        await check_run_access(
            db, current_user, payload.module_id, payload.target, payload.config,
            workspace_id=tenant_workspace_id,
        )
        targets = await campaign_targets(payload.module_id, payload.target, payload.config)
    except ScannerAccessDenied as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc
    if targets:
        more = {"extra_targets": targets[1:]} if len(targets) > 1 else {}
        await enforce_campaign_gate(
            db, current_user, x_workspace_id, payload.config.get("campaign_id"), targets[0], "scanner_module", **more
        )
    if idempotency_key:
        existing = await service.find_by_idempotency_key(idempotency_key)
        if existing:
            access = await resolve_record_access(current_user, tenant_workspace_id, None, db)
            if not access.allows(existing["tenant_workspace_id"], existing["created_by"]):
                raise HTTPException(status_code=409, detail="Idempotency-Key is already in use; send a new one")
            await release_current()
            return {
                "run_id": existing["run_id"],
                "status": existing["status"],
                "module": module,
                "idempotent_replay": True,
            }
    payload.config = _encrypt_sensitive_config(payload.config)
    run_id = str(uuid.uuid4())
    await service.save_run(
        run_id=run_id,
        module_id=payload.module_id,
        target=payload.target,
        config=payload.config,
        results={},
        status="running",
        progress={"stage": "queued", "progress": 0.0, "percentage": 0, "queue_state": "queued"},
        idempotency_key=idempotency_key,
        created_by=current_user.get("user_id"),
        tenant_workspace_id=tenant_workspace_id,
    )
    owner = current_user.get("user_id")
    with oob_owner(owner, tenant_workspace_id):
        await launch(
            "scanner_module", run_id, lambda: _run_background(run_id, payload, service),
            {"module_id": payload.module_id, "target": payload.target, "config": payload.config,
             "oob": [owner, tenant_workspace_id], "workspace_id": tenant_workspace_id,
             "who": actor(
                 current_user, Permission.SCANS_CREATE.value,
                 workspace_id=x_workspace_id if isinstance(x_workspace_id, str) and x_workspace_id.strip()
                 else tenant_workspace_id,
                 campaign_id=payload.config.get("campaign_id"))},
            replay_safe=scanner_module_replay_safe(payload.module_id), owner_id=owner,
            spawn=asyncio.create_task,
        )
    return {"run_id": run_id, "status": "running", "module": module, "idempotent_replay": False}


async def _run_background(
    run_id: str, payload: ScannerModuleRunCreate, service: ScannerModulesService
) -> None:
    engine = ScannerModuleEngine()

    async def progress_callback(stage: str, progress: float) -> None:
        await service.update_status(
            run_id,
            "running",
            {"stage": stage, "progress": progress, "percentage": int(progress * 100), "queue_state": "processing"},
        )

    try:
        # Callers that create the record without an owner (pipelines) name it through oob_owner.
        owner, tenant_workspace_id = current_oob_owner()
        if owner or tenant_workspace_id:
            await service.attribute_run(run_id, owner, tenant_workspace_id)
        worker_id = f"scanner-module-worker-{uuid.uuid4().hex[:8]}"
        await service.claim_run(run_id, worker_id)
        results = await engine.run(
            payload.module_id,
            payload.target,
            config=payload.config,
            progress_callback=progress_callback,
        )
        await service.save_run(
            run_id=run_id,
            module_id=payload.module_id,
            target=payload.target,
            config=payload.config,
            results=results,
            status="completed",
            progress={"stage": "complete", "progress": 1.0, "percentage": 100, "queue_state": "completed"},
            locked_by=None,
            locked_at=None,
        )
    except ValueError as exc:
        await service.update_status(run_id, "failed", {"stage": "failed", "error": str(exc), "queue_state": "failed"})
    except Exception as exc:  # noqa: BLE001
        logger.error("Scanner module run failed for %s: %s", run_id, exc, exc_info=True)
        await service.update_status(run_id, "failed", {"stage": "failed", "error": str(exc), "queue_state": "failed"})


@router.get("/runs/{run_id}")
async def get_run(
    run_id: str,
    service: ScannerModulesService = Depends(get_scanner_modules_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_READ)),
    access: RecordAccess = Depends(record_access),
) -> Dict[str, Any]:
    run = await service.get_run(run_id, access)
    if not run:
        raise HTTPException(status_code=404, detail="Scanner module run not found")
    return run


@router.delete("/runs/{run_id}")
async def delete_run(
    run_id: str,
    service: ScannerModulesService = Depends(get_scanner_modules_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_DELETE)),
    access: RecordAccess = Depends(record_access),
) -> Dict[str, Any]:
    existing = await service.get_run(run_id, access)
    if not existing:
        raise HTTPException(status_code=404, detail="Scanner module run not found")
    await service.delete_run(run_id)
    return {"status": "deleted", "run_id": run_id}


@router.get("/runs/{run_id}/export.sarif")
async def export_run_sarif(
    run_id: str,
    include_suppressed: bool = Query(False, description="Include lifecycle-suppressed findings in the SARIF output"),
    service: ScannerModulesService = Depends(get_scanner_modules_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_READ)),
    access: RecordAccess = Depends(record_access),
) -> Response:
    run = await service.get_run(run_id, access)
    if not run:
        raise HTTPException(status_code=404, detail="Scanner module run not found")
    results = run.get("results") or {}
    module = results.get("module")
    if not module:
        raise HTTPException(status_code=404, detail="Run results are not available for export yet")
    import json

    engine = ScannerModuleEngine()
    sarif = engine.to_sarif(
        module,
        results.get("target", run.get("target", "")),
        results.get("findings", []),
        include_suppressed=include_suppressed,
    )
    return Response(
        content=json.dumps(sarif, indent=2),
        media_type="application/sarif+json",
        headers={"Content-Disposition": f'attachment; filename="anaveshak-scanner-module-{run_id}.sarif"'},
    )


@router.get("/runs/{run_id}/export.junit.xml")
async def export_run_junit(
    run_id: str,
    include_suppressed: bool = Query(False, description="Include lifecycle-suppressed findings as skipped testcases"),
    service: ScannerModulesService = Depends(get_scanner_modules_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_READ)),
    access: RecordAccess = Depends(record_access),
) -> Response:
    run = await service.get_run(run_id, access)
    if not run:
        raise HTTPException(status_code=404, detail="Scanner module run not found")
    results = run.get("results") or {}
    module = results.get("module")
    if not module:
        raise HTTPException(status_code=404, detail="Run results are not available for export yet")

    engine = ScannerModuleEngine()
    junit_xml = engine.to_junit(
        module,
        results.get("target", run.get("target", "")),
        results.get("findings", []),
        include_suppressed=include_suppressed,
    )
    return Response(
        content=junit_xml,
        media_type="application/xml",
        headers={"Content-Disposition": f'attachment; filename="anaveshak-scanner-module-{run_id}.junit.xml"'},
    )


@router.get("/runs/{run_id}/export.gitlab-sast.json")
async def export_run_gitlab_sast(
    run_id: str,
    include_suppressed: bool = Query(False, description="Include lifecycle-suppressed findings in the GitLab SAST report"),
    service: ScannerModulesService = Depends(get_scanner_modules_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_READ)),
    access: RecordAccess = Depends(record_access),
) -> Response:
    run = await service.get_run(run_id, access)
    if not run:
        raise HTTPException(status_code=404, detail="Scanner module run not found")
    results = run.get("results") or {}
    module = results.get("module")
    if not module:
        raise HTTPException(status_code=404, detail="Run results are not available for export yet")

    import json

    engine = ScannerModuleEngine()
    report = engine.to_gitlab_sast(
        module,
        results.get("target", run.get("target", "")),
        results.get("findings", []),
        include_suppressed=include_suppressed,
    )
    return Response(
        content=json.dumps(report, indent=2),
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="gl-sast-report-{run_id}.json"'},
    )


@router.post("/sarif/import", dependencies=[Depends(require_entitlement("scanner_module"))])
async def import_sarif(
    payload: Dict[str, Any] = Body(...),
    service: ScannerModulesService = Depends(get_scanner_modules_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_CREATE)),
    x_workspace_id: Optional[str] = Header(None, alias="X-Workspace-Id"),
    workspace_id: Optional[str] = Query(None, max_length=128, description="Optional workspace; membership is enforced"),
) -> Dict[str, Any]:
    tenant_workspace_id = await named_workspace(current_user, x_workspace_id, workspace_id)
    runs = payload.get("runs")
    if not isinstance(runs, list):
        raise HTTPException(status_code=400, detail="Invalid SARIF payload: runs[] is required")
    findings = _findings_from_sarif(runs)
    run_id = str(uuid.uuid4())
    tool_name = findings[0]["evidence"]["tool"] if findings else "external-sarif"
    if runs and not findings:
        tool_name = str(((runs[0].get("tool") or {}).get("driver") or {}).get("name") or "external-sarif")
    results = {
        "module": get_scanner_module("sarif-hub"),
        "target": tool_name,
        "findings": findings,
        "statistics": ScannerModuleEngine()._statistics(findings),
        "sarif": payload,
        "generated_at": None,
        "execution_mode": "sarif-import",
    }
    await service.save_run(
        run_id=run_id,
        module_id="sarif-hub",
        target=tool_name,
        config={"source": "sarif-import"},
        results=results,
        status="completed",
        progress={"stage": "imported", "progress": 1.0, "percentage": 100},
        created_by=current_user.get("user_id"),
        tenant_workspace_id=tenant_workspace_id,
    )
    return {"run_id": run_id, "status": "completed", "imported_results": results["statistics"]["finding_count"]}
