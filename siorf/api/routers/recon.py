"""
Recon API Router - subdomain/IP/port/API-endpoint/directory discovery.

Every scan target is checked against authorized_targets before any network
I/O runs, mirroring the exact gate siorf/exploitation/poc_runner.py uses for
PoC execution. Requests against a non-authorized target fail immediately
with "target_not_authorized" - no DNS lookups, no connections, no probes.
"""

import asyncio
import time
import uuid
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse, urlunparse

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Response
from pydantic import BaseModel, Field

from siorf.api.auth.dependencies import require_permission
from siorf.api.auth.rbac import Permission
from siorf.api.dependencies import get_database, get_scan_service
from siorf.api.services.recon_service import ReconService, get_recon_service
from siorf.api.services.record_tenancy import RecordAccess, record_access
from siorf.api.services.scan_service import ScanService
from siorf.config import Config
from siorf.durable_queue.authz import actor
from siorf.durable_queue.runtime import launch
from siorf.recon import ReconEngine, ReconError
from siorf.reporting.report_generator import ReportGenerator
from siorf.storage.authorized_targets_repository import AuthorizedTargetsRepository
from siorf.utils.logger import Logger
from siorf.billing.entitlements import child_scan, current_billing, require_entitlement

router = APIRouter(prefix="/api/v1/recon", tags=["recon"])
logger = Logger.get_logger(__name__)

_authorized_targets_repo: Optional[AuthorizedTargetsRepository] = None


async def _get_authorized_targets_repo() -> AuthorizedTargetsRepository:
    global _authorized_targets_repo
    if _authorized_targets_repo is None:
        from siorf.api.dependencies import get_database

        db = await get_database()
        _authorized_targets_repo = AuthorizedTargetsRepository(db)
    return _authorized_targets_repo


def _recon_config() -> Dict[str, Any]:
    return Config().config.get("recon", {})


class ReconStartRequest(BaseModel):
    target: str = Field(..., description="Domain to run recon against - must be an active authorized_targets entry")
    deep_scan: bool = Field(False, description="After recon completes, launch scoped deep web scans for discovered web surfaces")
    max_web_scans: int = Field(25, ge=1, le=200, description="Maximum chained web scans launched from recon results")
    campaign_id: Optional[str] = Field(None, max_length=64, description="Authorise this run through a campaign (scope, ROE, active status); needs X-Workspace-Id")


@router.post("/start", dependencies=[Depends(require_entitlement("recon"))])
async def start_recon(
    body: ReconStartRequest,
    recon_service: ReconService = Depends(get_recon_service),
    scan_service: ScanService = Depends(get_scan_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.RECON_CREATE)),
    x_workspace_id: Optional[str] = Header(None, alias="X-Workspace-Id"),
    db=Depends(get_database),
    access: RecordAccess = Depends(record_access),
) -> Dict[str, Any]:
    """
    Start a recon scan against an authorized target.

    Returns immediately with a scan_id; the scan runs in the background.
    Poll GET /{scan_id}/progress or GET /{scan_id} for results.
    """
    target = (body.target or "").strip()
    if not target:
        raise HTTPException(status_code=400, detail="Target must not be empty")

    cfg = _recon_config()
    if not cfg.get("enabled", True):
        raise HTTPException(status_code=403, detail="Recon module is disabled on this instance")
    if body.deep_scan and scan_service is None:
        raise HTTPException(status_code=503, detail="Scan service is not ready for recon deep-scan fan-out")

    authorized_targets_repo = await _get_authorized_targets_repo()
    is_authorized, _ = await authorized_targets_repo.is_authorized(target)
    if not is_authorized:
        raise HTTPException(
            status_code=403,
            detail=f"{target} is not an authorized target. Add it to authorized_targets first.",
        )
    from siorf.campaigns.gate import enforce_campaign_gate
    await enforce_campaign_gate(db, current_user, x_workspace_id, body.campaign_id, target, "recon")

    scan_id = str(uuid.uuid4())

    await recon_service.save_scan(
        scan_id=scan_id,
        target=target,
        results={},
        status="running",
        progress={"stage": "queued", "progress": 0.0},
        created_by=current_user.get("user_id", "unknown"),
        tenant_workspace_id=access.workspace_id,
    )

    job = {
        "scan_id": scan_id, "target": target, "created_by": current_user.get("user_id", "unknown"),
        "deep_scan": body.deep_scan, "max_web_scans": body.max_web_scans, "billing": current_billing(),
    }
    await launch(
        "recon", scan_id,
        lambda: _run_recon_background(
            recon_service=recon_service, scan_service=scan_service,
            authorized_targets_repo=authorized_targets_repo, **job),
        {"args": job, "who": actor(
            current_user, Permission.RECON_CREATE.value,
            workspace_id=x_workspace_id, campaign_id=body.campaign_id)},
        owner_id=current_user.get("user_id"), spawn=asyncio.create_task,
    )

    return {
        "scan_id": scan_id,
        "status": "running",
        "message": "Recon deep scan started" if body.deep_scan else "Recon scan started",
        "deep_scan": body.deep_scan,
    }


async def _run_recon_background(
    scan_id: str,
    target: str,
    recon_service: ReconService,
    scan_service: ScanService,
    authorized_targets_repo: AuthorizedTargetsRepository,
    created_by: str,
    deep_scan: bool,
    max_web_scans: int,
    billing: Optional[Dict[str, str]] = None,
) -> None:
    cfg = _recon_config()
    timeout_seconds = float(cfg.get("timeout_seconds", 1800.0))
    engine = ReconEngine(config=cfg, authorized_targets_repo=authorized_targets_repo)

    updates: set = set()  # progress writes still in flight

    def progress_callback(stage: str, progress: float) -> None:
        async def _update() -> None:
            try:
                await recon_service.update_scan_status(
                    scan_id,
                    "running",
                    {"stage": stage, "progress": progress, "percentage": int(progress * 100)},
                )
            except Exception as exc:  # noqa: BLE001
                logger.debug("Progress callback error for %s: %s", scan_id, exc)

        try:
            task = asyncio.create_task(_update())
            updates.add(task)
            task.add_done_callback(updates.discard)
        except Exception as exc:  # noqa: BLE001
            logger.debug("Progress callback scheduling error for %s: %s", scan_id, exc)

    try:
        try:
            results = await asyncio.wait_for(
                engine.run_recon(target, progress_callback=progress_callback),
                timeout=timeout_seconds,
            )
        finally:
            await asyncio.gather(*updates, return_exceptions=True)
        if deep_scan:
            await recon_service.update_scan_status(
                scan_id,
                "running",
                {"stage": "webscan_fanout", "progress": 0.96, "percentage": 96},
            )
            results["deep_scan"] = await _launch_deep_web_scans(
                root_target=target,
                results=results,
                scan_service=scan_service,
                authorized_targets_repo=authorized_targets_repo,
                created_by=created_by,
                max_web_scans=max_web_scans,
                billing=billing,
            )
        await recon_service.save_scan(
            scan_id=scan_id,
            target=target,
            results=results,
            status="completed",
            progress={"stage": "complete", "progress": 1.0, "percentage": 100},
        )
    except ReconError as exc:
        logger.warning("Recon %s failed for %s: %s", exc.code, scan_id, exc)
        await recon_service.update_scan_status(
            scan_id,
            "failed",
            {"stage": exc.code, "error": str(exc)},
        )
    except asyncio.TimeoutError:
        logger.error("Recon timeout for %s after %ss", scan_id, timeout_seconds)
        await recon_service.update_scan_status(
            scan_id,
            "failed",
            {"stage": "timeout", "error": f"Recon timed out after {timeout_seconds}s"},
        )
    except Exception as exc:  # noqa: BLE001
        logger.error("Background recon failed for %s: %s", scan_id, exc, exc_info=True)
        await recon_service.update_scan_status(
            scan_id, "failed", {"stage": "failed", "error": str(exc)}
        )


def _deep_webscan_config(root_target: str, created_by: str) -> Dict[str, Any]:
    return {
        "profile": "deep",
        "deep_scan": True,
        "exploitdb_enrichment": True,
        "recon_chained": True,
        "recon_root_target": root_target,
        "created_by": created_by,
        "attack": {
            "profile": "deep",
            "max_endpoints": 500,
            "max_parameters": 50,
            "max_yaml_tests": 1300,
            "intelligent_prioritization": True,
            "deep_unauthenticated": True,
            "aggressive_yaml_matching": True,
            "run_unmatched_yaml_tests": True,
            "per_test_timeout_seconds": 8.0,
            "yaml_test_timeout_seconds": 10.0,
            "parameter_budget_timeout_seconds": 30.0,
        },
        "discovery": {
            "deep_unauthenticated": True,
            "hidden_api_discovery": True,
            "directory_bruteforce": True,
        },
        "detection": {
            "required_metrics": 1,
            "min_confidence": 0.55,
            "fp_filter": True,
        },
    }


def _domain_from_target(value: str) -> str:
    return AuthorizedTargetsRepository._extract_domain(value)


def _normalize_scan_url(value: str, default_scheme: str = "https") -> Optional[str]:
    raw = (value or "").strip()
    if not raw:
        return None
    if not raw.startswith(("http://", "https://")):
        raw = f"{default_scheme}://{raw}"
    parsed = urlparse(raw)
    if parsed.scheme not in {"http", "https"} or not AuthorizedTargetsRepository._extract_domain(raw):
        return None
    netloc = parsed.netloc.lower()
    path = parsed.path or ""
    return urlunparse((parsed.scheme.lower(), netloc, path, "", parsed.query, ""))


def _collect_deep_scan_targets(root_target: str, results: Dict[str, Any], max_web_scans: int) -> List[str]:
    candidates: List[str] = []
    seen = set()

    def add(value: str) -> None:
        normalized = _normalize_scan_url(value)
        if normalized and normalized not in seen:
            seen.add(normalized)
            candidates.append(normalized)

    for item in results.get("endpoints", []) or []:
        if isinstance(item, dict):
            add(str(item.get("url") or ""))

    for item in results.get("directories", []) or []:
        if isinstance(item, dict):
            add(str(item.get("url") or ""))

    for port in results.get("ports", []) or []:
        if not isinstance(port, dict):
            continue
        host = port.get("host")
        try:
            number = int(port.get("port") or 0)
        except (TypeError, ValueError):
            number = 0
        if not host or number not in {80, 443, 8000, 8080, 8443, 3000, 5000, 9000}:
            continue
        scheme = "https" if number in {443, 8443} else "http"
        suffix = "" if number in {80, 443} else f":{number}"
        add(f"{scheme}://{host}{suffix}")

    for subdomain in results.get("subdomains", []) or []:
        if isinstance(subdomain, dict) and subdomain.get("name"):
            add(str(subdomain["name"]))

    # Virtual hosts found via Host-header probing are real web surfaces too;
    # feed them into the auto-scan fan-out (still scope-checked downstream).
    for vhost in results.get("vhosts", []) or []:
        if isinstance(vhost, dict) and vhost.get("hostname"):
            add(str(vhost["hostname"]))

    add(root_target)

    return candidates[:max_web_scans]


def _scope_for_chained_scan(root_target: str, scan_url: str) -> Dict[str, Any]:
    root_domain = _domain_from_target(root_target)
    scan_domain = _domain_from_target(scan_url)
    domains = [domain for domain in [root_domain, scan_domain] if domain]
    return {
        "domains": sorted(set(domains)),
        "paths": ["/api/*", "/*"],
        "exclude": ["/logout", "/signout"],
    }


async def _launch_deep_web_scans(
    root_target: str,
    results: Dict[str, Any],
    scan_service: ScanService,
    authorized_targets_repo: AuthorizedTargetsRepository,
    created_by: str,
    max_web_scans: int,
    billing: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    targets = _collect_deep_scan_targets(root_target, results, max_web_scans)
    launched: List[Dict[str, Any]] = []
    skipped: List[Dict[str, str]] = []
    config = _deep_webscan_config(root_target, created_by)

    for scan_target in targets:
        is_authorized, _ = await authorized_targets_repo.is_authorized(scan_target)
        if not is_authorized:
            skipped.append({"target": scan_target, "reason": "not_authorized"})
            continue
        try:
            db = await get_database() if billing else None
            # Each chained scan is checked and counted on its own; a refused one is listed as skipped.
            async with child_scan(db, billing, "web_scan"):
                job, reused_existing = await scan_service.create_scan(
                    target=scan_target,
                    config=config,
                    scope=_scope_for_chained_scan(root_target, scan_target),
                    depth="10",
                    requesting_user={"user_id": created_by},
                )
            launched.append(
                {
                    "scan_id": job.job_id,
                    "target": job.target,
                    "reused_existing": reused_existing,
                }
            )
        except Exception as exc:  # noqa: BLE001
            logger.warning("Deep recon webscan fan-out skipped %s: %s", scan_target, exc)
            skipped.append({"target": scan_target, "reason": str(getattr(exc, "detail", exc))})

    return {
        "enabled": True,
        "candidate_targets": len(targets),
        "launched_count": len(launched),
        "skipped_count": len(skipped),
        "max_web_scans": max_web_scans,
        "scans": launched,
        "skipped": skipped[:50],
    }


def _recon_report(scan: Dict[str, Any]) -> Dict[str, Any]:
    results = scan.get("results") or {}
    counts = results.get("counts") or {}
    subdomains = results.get("subdomains") or []
    ports = results.get("ports") or []
    endpoints = results.get("endpoints") or []
    directories = results.get("directories") or []
    secrets = results.get("secrets") or []
    parameters = results.get("parameters") or []
    vhosts = results.get("vhosts") or []
    nuclei_findings = results.get("nuclei_findings") or []
    deep_scan = results.get("deep_scan") or {}

    web_ports = {80, 443, 8000, 8080, 8443, 3000, 5000, 9000}
    def port_number(port: Dict[str, Any]) -> int:
        try:
            return int(port.get("port") or 0)
        except (TypeError, ValueError):
            return 0

    web_services = [
        port for port in ports
        if isinstance(port, dict) and port_number(port) in web_ports
    ]
    sensitive_dirs = [
        item for item in directories
        if isinstance(item, dict)
        and any(token in str(item.get("url", "")).lower() for token in [
            "admin", "backup", "bak", "old", "db", "database", "config", "debug",
        ])
    ]
    api_endpoints = [
        item for item in endpoints
        if isinstance(item, dict) and "/api" in str(item.get("url", "")).lower()
    ]

    findings = []
    if subdomains:
        findings.append(f"{len(subdomains)} subdomain(s) discovered for scope expansion.")
    if ports:
        findings.append(f"{len(ports)} open service(s) observed across discovered hosts.")
    if api_endpoints:
        findings.append(f"{len(api_endpoints)} API endpoint(s) discovered for application testing.")
    if sensitive_dirs:
        findings.append(f"{len(sensitive_dirs)} sensitive-looking directorie(s) need manual review.")
    if vhosts:
        findings.append(f"{len(vhosts)} virtual host(s) served on scanned IP(s) but not exposed via DNS.")
    if nuclei_findings:
        sev_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
        worst = max((str(f.get("severity", "info")).lower() for f in nuclei_findings if isinstance(f, dict)), key=lambda s: sev_rank.get(s, 0), default="info")
        findings.append(f"{len(nuclei_findings)} nuclei template match(es) (highest severity: {worst}).")
    if parameters:
        findings.append(f"{len(parameters)} request parameter(s) mined from JS for hidden-parameter testing.")
    high_secrets = [s for s in secrets if isinstance(s, dict) and s.get("confidence") == "high"]
    if secrets:
        findings.append(
            f"{len(secrets)} secret(s) leaked in client-side JS bundles"
            + (f" ({len(high_secrets)} high-confidence) — rotate immediately." if high_secrets else " — review and rotate.")
        )
    if deep_scan.get("enabled"):
        findings.append(
            f"{deep_scan.get('launched_count', 0)} chained web scan(s) launched from recon discoveries."
        )

    recommendations = [
        "Review every discovered subdomain against the engagement scope and ownership records.",
        "Prioritize API endpoints, login/admin paths, upload handlers, and backup/config directories for web testing.",
        "Validate unexpected open services and close or restrict anything not required for production.",
        "Use the chained scan links to review OWASP findings generated from recon-discovered surfaces.",
    ]
    if deep_scan.get("skipped_count", 0):
        recommendations.append("Review skipped fan-out targets; most are blocked by scope, limits, or duplicate active scans.")
    if secrets:
        recommendations.append("Rotate every credential leaked in JS bundles and move secrets server-side; client bundles are world-readable.")
    if nuclei_findings:
        recommendations.append("Triage nuclei template matches; each carries a request/response PoC - confirm and patch the exposed CVEs/misconfigurations.")

    return {
        "report_id": f"recon-{scan.get('scan_id')}",
        "generated_at": time.time(),
        "scan_id": scan.get("scan_id"),
        "target": scan.get("target"),
        "status": scan.get("status"),
        "created_by": scan.get("created_by"),
        "created_at": scan.get("created_at"),
        "updated_at": scan.get("updated_at"),
        "executive_summary": results.get("summary") or "Recon report generated.",
        "totals": {
            "subdomains": counts.get("subdomains", len(subdomains)),
            "open_ports": counts.get("open_ports", len(ports)),
            "endpoints": counts.get("endpoints", len(endpoints)),
            "directories": counts.get("directories", len(directories)),
            "vhosts": counts.get("vhosts", len(vhosts)),
            "parameters": counts.get("parameters", len(parameters)),
            "secrets": counts.get("secrets", len(secrets)),
            "nuclei_findings": counts.get("nuclei_findings", len(nuclei_findings)),
            "chained_web_scans": deep_scan.get("launched_count", 0),
            "fanout_skipped": deep_scan.get("skipped_count", 0),
        },
        "key_findings": findings,
        "attack_surface": {
            "root_ips": results.get("root_ips") or [],
            "subdomains": subdomains,
            "open_services": ports,
            "web_services": web_services,
            "api_endpoints": api_endpoints,
            "all_endpoints": endpoints,
            "directories": directories,
            "sensitive_directories": sensitive_dirs,
            "virtual_hosts": vhosts,
            "parameters": parameters,
            "leaked_secrets": secrets,
            "nuclei_findings": nuclei_findings,
        },
        "deep_scan": deep_scan,
        "recommendations": recommendations,
    }


@router.get("/{scan_id}/report")
async def get_recon_report(
    scan_id: str,
    recon_service: ReconService = Depends(get_recon_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.RECON_READ)),
    access: RecordAccess = Depends(record_access),
) -> Dict[str, Any]:
    """Get a client-ready structured recon report."""
    result = await recon_service.get_scan(scan_id, access)
    if not result:
        raise HTTPException(status_code=404, detail="Recon scan not found")
    return _recon_report(result)


@router.get("/{scan_id}/export.pdf")
async def export_recon_report_pdf(
    scan_id: str,
    recon_service: ReconService = Depends(get_recon_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.RECON_READ)),
    access: RecordAccess = Depends(record_access),
) -> Response:
    """Download a professional PDF recon report."""
    result = await recon_service.get_scan(scan_id, access)
    if not result:
        raise HTTPException(status_code=404, detail="Recon scan not found")

    report = _recon_report(result)
    findings = [
        {
            "vulnerability": "Recon discovery",
            "endpoint": report.get("target") or scan_id,
            "parameter": "attack surface",
            "severity": "medium",
            "confidence": 0.85,
            "description": finding,
            "verification": "Review discovered asset, service, endpoint, or directory in scope.",
            "source": "Recon",
        }
        for finding in report.get("key_findings", [])
    ]
    summary = {
        "targets_scanned": 1,
        "total_findings": len(findings),
        "critical_severity": 0,
        "high_severity": 0,
        "medium_severity": len(findings),
        "low_severity": 0,
    }
    content = ReportGenerator().pdf_exporter.export_to_pdf_bytes(
        {
            "target": report.get("target"),
            "scan_info": {"target": report.get("target"), "module": "Recon", "scan_id": scan_id},
            "summary": summary,
            "findings": findings,
            "recommendations": report.get("recommendations", []),
        }
    )
    return Response(
        content=content,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="anaveshak-recon-{scan_id}.pdf"'},
    )


@router.get("")
async def list_recon_scans(
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    recon_service: ReconService = Depends(get_recon_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.RECON_READ)),
    access: RecordAccess = Depends(record_access),
) -> Dict[str, Any]:
    """List recent recon scans (summary rows) for the recon dashboard."""
    scans = await recon_service.list_scans(access, limit=limit, offset=offset)
    return {"scans": scans, "count": len(scans)}


@router.get("/{scan_id}")
async def get_recon_results(
    scan_id: str,
    recon_service: ReconService = Depends(get_recon_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.RECON_READ)),
    access: RecordAccess = Depends(record_access),
) -> Dict[str, Any]:
    """Get full recon scan results."""
    result = await recon_service.get_scan(scan_id, access)
    if not result:
        raise HTTPException(status_code=404, detail="Recon scan not found")
    return result


@router.get("/{scan_id}/progress")
async def get_recon_progress(
    scan_id: str,
    recon_service: ReconService = Depends(get_recon_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.RECON_READ)),
    access: RecordAccess = Depends(record_access),
) -> Dict[str, Any]:
    """Lightweight polling endpoint - status/progress/statistics only, no full results."""
    result = await recon_service.get_scan_progress_only(scan_id, access)
    if not result:
        raise HTTPException(status_code=404, detail="Recon scan not found")
    return result


@router.delete("/{scan_id}")
async def delete_recon_scan(
    scan_id: str,
    recon_service: ReconService = Depends(get_recon_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.RECON_DELETE)),
    access: RecordAccess = Depends(record_access),
) -> Dict[str, Any]:
    """Delete a recon scan record."""
    existing = await recon_service.get_scan(scan_id, access)
    if not existing:
        raise HTTPException(status_code=404, detail="Recon scan not found")
    await recon_service.delete_scan(scan_id)
    return {"status": "deleted", "scan_id": scan_id}
