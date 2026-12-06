"""
Security workbench — exploit generation, graphs, validation, fuzz, runtime hooks.
"""

from __future__ import annotations

import time
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Body
from pydantic import BaseModel, Field

from siorf.api.services.scan_service import ScanService
from siorf.api.auth.dependencies import require_permission
from siorf.api.auth.rbac import Permission
from siorf.exploit_engine import ExploitEngineService
from siorf.attack_graph import build_attack_graph
from siorf.finding_validation import validate_scan_findings, validate_finding
from siorf.api_fuzzer import APIFuzzEngine
from siorf.secret_probe import probe_authorization
from siorf.secret_probe.finding_bridge import (
    build_authorization_header_from_user_secret,
    extract_credential_hints,
)
from siorf.android_exploiter import start_exported_activity, send_deep_link
from siorf.reporting.workbench_export import build_workbench_bundle, bundle_to_json_str, bundle_to_markdown
from siorf.reporting.hackerone_reporter import HackerOneReporter
from siorf.storage.workbench_runs import get_workbench_run, list_workbench_runs, save_workbench_run
from siorf.workbench_pipeline import run_workbench_pipeline
from siorf.utils.logger import Logger
from siorf.billing.entitlements import require_entitlement

router = APIRouter(prefix="/api/v1/workbench", tags=["workbench"])
logger = Logger.get_logger(__name__)

scan_service: Optional[ScanService] = None


def set_scan_service(service: ScanService) -> None:
    global scan_service
    scan_service = service


async def _load_findings(scan_id: str, requesting_user: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
    if not scan_service:
        raise HTTPException(status_code=503, detail="Scan service not available")
    findings = await scan_service.get_findings(scan_id=scan_id, limit=10000, offset=0, requesting_user=requesting_user)
    if not findings:
        job = await scan_service.get_scan(scan_id, requesting_user=requesting_user)
        if not job:
            raise HTTPException(status_code=404, detail="Scan not found")
    return findings


@router.get("/scans/{scan_id}/exploits")
async def get_exploits_bundle(
    scan_id: str,
    current_user: Dict = Depends(require_permission(Permission.FINDINGS_READ)),
) -> Dict[str, Any]:
    findings = await _load_findings(scan_id, requesting_user=current_user)
    svc = ExploitEngineService()
    return svc.generate_for_scan(scan_id, findings)


@router.get("/scans/{scan_id}/findings/{finding_index}/exploit")
async def get_exploit_one(
    scan_id: str,
    finding_index: int,
    current_user: Dict = Depends(require_permission(Permission.FINDINGS_READ)),
) -> Dict[str, Any]:
    if not scan_service:
        raise HTTPException(status_code=503, detail="Scan service not available")
    finding = await scan_service.get_finding(scan_id, finding_index, requesting_user=current_user)
    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found")
    return ExploitEngineService().generate_one(scan_id, finding_index, finding)


@router.get("/scans/{scan_id}/attack-graph")
async def get_attack_graph(
    scan_id: str,
    current_user: Dict = Depends(require_permission(Permission.FINDINGS_READ)),
) -> Dict[str, Any]:
    findings = await _load_findings(scan_id, requesting_user=current_user)
    return build_attack_graph(scan_id, findings)


@router.get("/scans/{scan_id}/validation")
async def get_validation(
    scan_id: str,
    # Live validation REPLAYS requests at each finding's endpoint — an active
    # action, not a read. It therefore needs FINDINGS_UPDATE; governance/read
    # roles (CISO, viewer, auditor) hold only FINDINGS_READ and so can no longer
    # trigger live traffic here, preserving the CISO "no fire power" separation
    # of duties. The engine also gates every replay on the authorized_targets
    # allow-list (see _target_authorizer) as a scope/SSRF backstop.
    current_user: Dict = Depends(require_permission(Permission.FINDINGS_UPDATE)),
) -> Dict[str, Any]:
    findings = await _load_findings(scan_id, requesting_user=current_user)
    results = await validate_scan_findings(findings, authorizer=_target_authorizer)
    return {"scan_id": scan_id, "results": results}


@router.get("/scans/{scan_id}/findings/{finding_index}/validation")
async def get_validation_one(
    scan_id: str,
    finding_index: int,
    # Live single-finding validation replays at the finding's endpoint (active
    # action) → FINDINGS_UPDATE, not READ. Read-only/governance roles cannot
    # trigger it. Replay is also authorized_targets-gated in the engine.
    current_user: Dict = Depends(require_permission(Permission.FINDINGS_UPDATE)),
) -> Dict[str, Any]:
    if not scan_service:
        raise HTTPException(status_code=503, detail="Scan service not available")
    finding = await scan_service.get_finding(scan_id, finding_index, requesting_user=current_user)
    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found")
    row = await validate_finding(finding, authorizer=_target_authorizer)
    row["finding_index"] = finding_index
    return row


class FuzzRequest(BaseModel):
    url: Optional[str] = None
    method: str = "GET"
    kinds: Optional[List[str]] = None
    endpoints_json: Optional[str] = None
    max_requests: int = Field(default=30, ge=1, le=200)
    headers: Optional[Dict[str, str]] = None
    json_body: Optional[Dict[str, Any]] = None


async def _require_authorized_target(url: str) -> None:
    """Gate any live HTTP request the workbench issues on user input behind
    the same authorized_targets allow-list scan creation uses. Without this,
    /workbench/fuzz would let anyone with SCANS_CREATE make the server issue
    arbitrary requests (including to internal/metadata hosts) — an SSRF
    primitive with no engagement-scope check at all.
    """
    if not scan_service:
        raise HTTPException(status_code=503, detail="Scan service not available")
    from siorf.storage.authorized_targets_repository import AuthorizedTargetsRepository

    try:
        await scan_service.orchestrator._ensure_storage()
        authorized_repo = AuthorizedTargetsRepository(scan_service.orchestrator.storage)
        is_authorized, _row = await authorized_repo.is_authorized(url)
    except HTTPException:
        raise
    except Exception as exc:  # noqa: BLE001
        logger.error("Authorized target check failed for %s: %s", url, exc, exc_info=True)
        raise HTTPException(status_code=503, detail="Could not verify authorized target allow-list.") from exc
    if not is_authorized:
        raise HTTPException(
            status_code=403,
            detail=f"{url} is not in Authorized Targets. Add it to the engagement allow-list before fuzzing.",
        )


async def _target_authorizer(url: str) -> bool:
    """Boolean authorized-targets check injected into the finding-validation
    engine. Returns True only when `url`'s host is an active authorized target.
    Fails closed (False) on any error or missing service, so the engine skips —
    never fires — a replay whenever engagement scope cannot be positively
    confirmed. This is the engine-level SSRF/scope backstop that stops any
    validation route (not just the perm check) from replaying at an
    out-of-scope, internal or metadata host."""
    if not scan_service or not str(url).startswith("http"):
        return False
    from siorf.storage.authorized_targets_repository import AuthorizedTargetsRepository

    try:
        await scan_service.orchestrator._ensure_storage()
        authorized_repo = AuthorizedTargetsRepository(scan_service.orchestrator.storage)
        is_authorized, _row = await authorized_repo.is_authorized(url)
        return bool(is_authorized)
    except Exception as exc:  # noqa: BLE001 - fail closed on any error
        logger.warning("Finding-validation target authorizer failed for %s: %s", url, exc)
        return False


@router.post("/fuzz", dependencies=[Depends(require_entitlement("scanner_module"))])
async def run_fuzz(
    req: FuzzRequest,
    current_user: Dict = Depends(require_permission(Permission.SCANS_CREATE)),
) -> Dict[str, Any]:
    engine = APIFuzzEngine(max_requests=req.max_requests)
    if req.endpoints_json:
        from siorf.api_fuzzer.endpoint_parser import load_endpoints_json

        entries = load_endpoints_json(req.endpoints_json)
        for entry in entries[:10]:
            u = str(entry.get("url") or entry.get("path") or "")
            if u.startswith("http"):
                await _require_authorized_target(u)
        return await engine.fuzz_from_endpoints_file(req.endpoints_json)
    if not req.url:
        raise HTTPException(status_code=400, detail="url or endpoints_json required")
    await _require_authorized_target(req.url)
    return await engine.fuzz_endpoint(
        req.url,
        req.method,
        req.kinds,
        headers=req.headers,
        json_body=req.json_body,
    )


class SecretProbeRequest(BaseModel):
    probe_url: str
    authorization_header: str


@router.post("/secret-probe", dependencies=[Depends(require_entitlement("manual_tools", charge=False))])
async def secret_probe(
    body: SecretProbeRequest,
    current_user: Dict = Depends(require_permission(Permission.SCANS_CREATE)),
) -> Dict[str, Any]:
    # SSRF/scope gate: the secret probe issues a live authenticated request at a
    # caller-supplied URL. Require the host to be an authorized target first, the
    # same allow-list the fuzzer and scans use, instead of only the env host list.
    await _require_authorized_target(body.probe_url)
    return await probe_authorization(body.probe_url, body.authorization_header)


class AndroidIntentRequest(BaseModel):
    package: str
    activity: str
    extras: Optional[List[str]] = None


async def _audit_device_action(user: Dict, action: str, request: BaseModel, result: Dict[str, Any]) -> None:
    from siorf.api.dependencies import get_database

    try:
        db = await get_database()
        await db.add_audit(str(user.get("user_id")), action, {
            **request.model_dump(), "success": bool(result.get("ok")),
            "error": str(result.get("error", ""))[:500],
        })
    except Exception as exc:  # noqa: BLE001
        logger.error("Audit write failed for %s: %s", action, exc)


@router.post("/android/intent", dependencies=[Depends(require_entitlement("mobile_dynamic", charge=False))])
async def android_intent(
    body: AndroidIntentRequest,
    current_user: Dict = Depends(require_permission(Permission.MOBILE_DEVICE_TEST)),
) -> Dict[str, Any]:
    result = await start_exported_activity(body.package, body.activity, body.extras)
    await _audit_device_action(current_user, "mobile.android.intent", body, result)
    return result


class AndroidDeepLinkRequest(BaseModel):
    uri: str


@router.post("/android/deeplink", dependencies=[Depends(require_entitlement("mobile_dynamic", charge=False))])
async def android_deeplink(
    body: AndroidDeepLinkRequest,
    current_user: Dict = Depends(require_permission(Permission.MOBILE_DEVICE_TEST)),
) -> Dict[str, Any]:
    result = await send_deep_link(body.uri)
    await _audit_device_action(current_user, "mobile.android.deeplink", body, result)
    return result


@router.post("/scans/{scan_id}/export-bundle")
async def export_workbench_bundle(
    scan_id: str,
    # Bundle build runs live validation replay internally, so it is an active
    # action → FINDINGS_UPDATE (read/governance roles cannot trigger fire).
    current_user: Dict = Depends(require_permission(Permission.FINDINGS_UPDATE)),
) -> Dict[str, Any]:
    findings = await _load_findings(scan_id, requesting_user=current_user)
    exploits = ExploitEngineService().generate_for_scan(scan_id, findings)
    graph = build_attack_graph(scan_id, findings)
    validations = await validate_scan_findings(findings, authorizer=_target_authorizer)
    bundle = build_workbench_bundle(scan_id, exploits, graph, validations, None)
    return {
        "success": True,
        "data": bundle,
        "markdown": bundle_to_markdown(bundle),
        "json": bundle_to_json_str(bundle),
    }


@router.post("/reports/preview")
async def preview_report_body(
    bundle: Dict[str, Any] = Body(...),
    current_user: Dict = Depends(require_permission(Permission.FINDINGS_READ)),
) -> Dict[str, Any]:
    return {
        "markdown": bundle_to_markdown(bundle),
        "json": bundle_to_json_str(bundle),
    }


class PipelineRunRequest(BaseModel):
    include_report: bool = True
    report_format: str = Field(default="html", description="html | json | markdown | text | pdf")
    require_scan_evidence: bool = Field(
        default=True,
        description="Fail fast when the scan has not executed active tests/findings yet",
    )


@router.post("/scans/{scan_id}/pipeline/run", dependencies=[Depends(require_entitlement("scanner_module"))])
async def run_full_pipeline(
    scan_id: str,
    body: PipelineRunRequest,
    # The pipeline runs live validation replay as part of its work (active
    # action) → FINDINGS_UPDATE, so read/governance roles cannot trigger it.
    current_user: Dict = Depends(require_permission(Permission.FINDINGS_UPDATE)),
) -> Dict[str, Any]:
    findings = await _load_findings(scan_id, requesting_user=current_user)
    if not scan_service:
        raise HTTPException(status_code=503, detail="Scan service not available")
    job = await scan_service.get_scan(scan_id, requesting_user=current_user)
    if not job:
        raise HTTPException(status_code=404, detail="Scan not found")
    stats = getattr(job, "stats", None) or {}
    progress = getattr(job, "progress", None) or {}
    tests_executed = int(
        stats.get("tests_executed")
        or progress.get("attack", {}).get("tests_executed", 0)
        or 0
    )
    endpoints_discovered = int(stats.get("endpoints_discovered") or 0)
    if body.require_scan_evidence and tests_executed <= 0 and not findings:
        raise HTTPException(
            status_code=409,
            detail={
                "code": "scan_has_no_active_testing_evidence",
                "message": (
                    "Workbench analyzes completed scan evidence; it does not run Tenable/ZAP-style "
                    "active web tests by itself. Start an active OWASP Full scan first, then run the "
                    "Workbench pipeline on the completed scan."
                ),
                "scan_id": scan_id,
                "target": getattr(job, "target", "") or "",
                "state": getattr(getattr(job, "state", None), "value", str(getattr(job, "state", ""))),
                "tests_executed": tests_executed,
                "endpoints_discovered": endpoints_discovered,
                "findings_count": len(findings),
            },
        )
    orch_cfg = getattr(scan_service.orchestrator, "config", None) or {}
    scan_info_base = {
        "target": getattr(job, "target", "") or "",
        "job_id": scan_id,
        "scan_date": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(getattr(job, "updated_at", None) or time.time())),
    }
    result = await run_workbench_pipeline(
        scan_id,
        findings,
        scan_info_base,
        include_report=body.include_report,
        report_format=body.report_format,
        orchestrator_config=orch_cfg,
    )
    run_id: Optional[str] = None
    try:
        run_id = await save_workbench_run(
            scan_id,
            current_user.get("user_id"),
            result,
            body.report_format,
        )
    except Exception as exc:  # noqa: BLE001
        logger.warning("Workbench run not persisted: %s", exc)
    return {"success": True, "run_id": run_id, **result}


@router.get("/scans/{scan_id}/runs")
async def get_workbench_runs_for_scan(
    scan_id: str,
    limit: int = 20,
    current_user: Dict = Depends(require_permission(Permission.FINDINGS_READ)),
) -> Dict[str, Any]:
    if not scan_service:
        raise HTTPException(status_code=503, detail="Scan service not available")
    job = await scan_service.get_scan(scan_id, requesting_user=current_user)
    if not job:
        raise HTTPException(status_code=404, detail="Scan not found")
    rows = await list_workbench_runs(scan_id, limit=limit)
    return {"success": True, "scan_id": scan_id, "runs": rows}


@router.get("/runs/{run_id}")
async def get_workbench_run_detail(
    run_id: str,
    current_user: Dict = Depends(require_permission(Permission.FINDINGS_READ)),
) -> Dict[str, Any]:
    if not scan_service:
        raise HTTPException(status_code=503, detail="Scan service not available")
    row = await get_workbench_run(run_id)
    if not row:
        raise HTTPException(status_code=404, detail="Run not found")
    # Same ownership rule as the per-scan run list: no access to the scan, no access to its runs.
    job = await scan_service.get_scan(row["scan_id"], requesting_user=current_user)
    if not job:
        raise HTTPException(status_code=404, detail="Run not found")
    return {"success": True, "run": row}


@router.get("/scans/{scan_id}/export/hackerone")
async def export_hackerone_markdown(
    scan_id: str,
    finding_index: Optional[int] = None,
    current_user: Dict = Depends(require_permission(Permission.FINDINGS_READ)),
) -> Dict[str, Any]:
    """Markdown report draft. Nothing is stored and nothing is sent to HackerOne."""
    if finding_index is None:
        findings = await _load_findings(scan_id, requesting_user=current_user)
        return HackerOneReporter().export(scan_id, list(enumerate(findings)))
    if not scan_service:
        raise HTTPException(status_code=503, detail="Scan service not available")
    finding = await scan_service.get_finding(scan_id, finding_index, requesting_user=current_user)
    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found")
    return HackerOneReporter().export(scan_id, [(finding_index, finding)])


class SecretFromFindingRequest(BaseModel):
    probe_url: str = Field(..., min_length=8)
    secret_value: str = Field(..., min_length=4, description="Full secret; use only in authorized tests")
    credential_kind: Optional[str] = None


@router.post("/scans/{scan_id}/findings/{finding_index}/secret-probe", dependencies=[Depends(require_entitlement("manual_tools", charge=False))])
async def secret_probe_from_finding(
    scan_id: str,
    finding_index: int,
    body: SecretFromFindingRequest,
    current_user: Dict = Depends(require_permission(Permission.SCANS_CREATE)),
) -> Dict[str, Any]:
    if not scan_service:
        raise HTTPException(status_code=503, detail="Scan service not available")
    finding = await scan_service.get_finding(scan_id, finding_index, requesting_user=current_user)
    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found")
    hints = extract_credential_hints(finding)
    kind = body.credential_kind or hints.get("detected_kind")
    auth = build_authorization_header_from_user_secret(body.secret_value, kind)
    # SSRF/scope gate before sending the user's real secret to a caller-supplied
    # URL: the host must be an authorized target (not just on the env allow-list).
    await _require_authorized_target(body.probe_url)
    probe_result = await probe_authorization(body.probe_url, auth)
    return {
        "finding_hints": {k: v for k, v in hints.items() if k != "authorization_suggested" or v},
        "probe": probe_result,
    }
