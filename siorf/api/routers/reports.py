"""
Reports Router - Report generation endpoints
"""

from typing import Optional, List, Dict, Any
from fastapi import APIRouter, HTTPException, Response, Query, Depends, Body
from fastapi.responses import HTMLResponse, PlainTextResponse, StreamingResponse
from io import BytesIO
from urllib.parse import quote
import base64
import time
import uuid
import json
from pydantic import BaseModel, Field
from siorf.api.models import ReportRequest, ReportResponse, ErrorResponse
from siorf.api.services.scan_service import ScanService
from siorf.api.services import report_service
from siorf.api.auth.dependencies import require_permission
from siorf.api.auth.rbac import Permission
from siorf.utils.logger import Logger

router = APIRouter(prefix="/api/v1", tags=["reports"])
logger = Logger.get_logger(__name__)

# Global scan service (will be injected)
scan_service: Optional[ScanService] = None


def set_scan_service(service: ScanService):
    """Set scan service instance."""
    global scan_service
    scan_service = service


class GenerateReportRequest(BaseModel):
    format: Optional[str] = Field(None, description="Report format: html, pdf, json, markdown")
    template_id: Optional[str] = None


async def _template_for(template_id: Optional[str]) -> Optional[Dict[str, Any]]:
    """The named template, 404 if unknown, 400 if its stored configuration cannot be applied."""
    if not template_id:
        return None
    from siorf.storage.shared_db import shared_database
    try:
        template = await report_service.load_template(shared_database(), template_id)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=f"Template cannot be applied: {e}")
    if not template:
        raise HTTPException(status_code=404, detail="Template not found")
    return template


def _format_or_400(value: str) -> str:
    try:
        return report_service.normalize_format(value)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.post("/scans/{scan_id}/reports", response_model=ReportResponse, status_code=201)
async def generate_report(
    scan_id: str,
    format_type: Optional[str] = Query(None, description="Report format"),
    body: Optional[GenerateReportRequest] = Body(None),
    current_user: Dict = Depends(require_permission(Permission.REPORTS_GENERATE))
):
    """
    Generate report for a scan.

    Args:
        scan_id: Scan job ID
        format_type: Report format (html, json, markdown, pdf)
        body: Optional format and template_id. The template's format applies when none is given.

    Returns:
        Report response
    """
    if not scan_service:
        raise HTTPException(status_code=503, detail="Scan service not available")

    try:
        template_id = body.template_id if body else None
        template = await _template_for(template_id)
        selected_format = _format_or_400(
            (body.format if body else None) or format_type or (template["format"] if template else "html")
        )
        if not await scan_service.get_scan(scan_id, requesting_user=current_user):
            raise HTTPException(status_code=404, detail="Scan not found")
        options = {"template": template["config"]} if template else {}
        report_content = None if selected_format == "pdf" else await scan_service.generate_report(
            scan_id, selected_format, requesting_user=current_user, **options
        )
        report_id = f"{scan_id}_{int(time.time())}"
        download_url = f"/api/v1/reports/{report_id}/download?format={selected_format}"
        if template_id:
            download_url += f"&template_id={quote(template_id, safe='')}"

        return ReportResponse(
            report_id=report_id,
            scan_id=scan_id,
            format=selected_format,
            generated_at=time.time(),
            content=report_content,
            download_url=download_url
        )
    except HTTPException:
        raise
    except ValueError:
        raise HTTPException(status_code=404, detail="Scan not found")
    except Exception as e:
        logger.error(f"Failed to generate report for scan {scan_id}: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to generate report. Please check logs.")


@router.get("/reports/{report_id}/download")
async def download_report(
    report_id: str,
    format: str = Query("pdf", description="Download format: pdf, html, json, markdown"),
    template_id: Optional[str] = Query(None, description="Report template to apply"),
    current_user: Dict = Depends(require_permission(Permission.REPORTS_EXPORT)),
):
    """Download a generated scan report in a polished Anaveshak format."""
    if not scan_service:
        raise HTTPException(status_code=503, detail="Scan service not available")

    selected_format = _format_or_400(format)
    try:
        scan_id = report_id.rsplit("_", 1)[0]
        template = await _template_for(template_id)
        options = {"template": template["config"]} if template else {}
        content, media_type, ext = await scan_service.generate_report_download(
            scan_id, selected_format, requesting_user=current_user, **options
        )
        filename = f"anaveshak-report-{scan_id}.{ext}"
        return StreamingResponse(
            BytesIO(content),
            media_type=media_type,
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )
    except HTTPException:
        raise
    except ValueError:
        raise HTTPException(status_code=404, detail="Scan not found")
    except Exception as e:
        logger.error(f"Failed to download report {report_id}: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to download report. Please check logs.")



# ============================================================================
# Advanced Reporting Endpoints
# ============================================================================

def _compliance_packs_summary() -> List[Dict[str, Any]]:
    try:
        from siorf.reporting.compliance_packs import list_compliance_packs
        return list_compliance_packs()
    except Exception as exc:  # noqa: BLE001
        logger.debug("compliance packs unavailable: %s", exc)
        return []


@router.get("/reports/compliance-packs")
async def list_compliance_packs_endpoint(
    current_user: Dict = Depends(require_permission(Permission.REPORTS_READ))
) -> Dict[str, Any]:
    """List built-in OWASP ASVS / PCI DSS / SOC 2 compliance packs."""
    from siorf.reporting.compliance_packs import list_compliance_packs
    packs = list_compliance_packs()
    return {"packs": packs, "count": len(packs)}


@router.get("/reports/compliance-packs/{pack_id}")
async def get_compliance_pack_endpoint(
    pack_id: str,
    current_user: Dict = Depends(require_permission(Permission.REPORTS_READ)),
) -> Dict[str, Any]:
    """Return one compliance pack with full control language."""
    from siorf.reporting.compliance_packs import get_compliance_pack

    pack = get_compliance_pack(pack_id)
    if not pack:
        raise HTTPException(status_code=404, detail=f"Unknown compliance pack '{pack_id}'")
    return pack


@router.post("/reports/compliance-packs/map")
async def map_findings_compliance(
    body: Dict[str, Any] = Body(...),
    current_user: Dict = Depends(require_permission(Permission.REPORTS_READ)),
) -> Dict[str, Any]:
    """Map finding dicts to compliance controls (ASVS / PCI / SOC2)."""
    from siorf.reporting.compliance_packs import (
        ComplianceMapRequest,
        annotate_findings,
        map_finding_to_controls,
        map_findings_to_controls,
    )

    try:
        request = ComplianceMapRequest.model_validate(body)
    except ValueError as exc:  # pydantic ValidationError
        error = exc.errors()[0]
        where = ".".join(str(part) for part in error["loc"])
        raise HTTPException(status_code=400, detail=f"Invalid '{where}': {error['msg']}")

    findings = None if request.findings is None else [f.model_dump(exclude_unset=True) for f in request.findings]
    pack_ids = request.pack_ids
    mode = (request.mode or "map").lower()
    if findings is None and request.finding is not None:
        mapped = map_finding_to_controls(request.finding.model_dump(exclude_unset=True), pack_ids=pack_ids)
        return {"controls": mapped, "count": len(mapped)}
    if findings is None:
        raise HTTPException(status_code=400, detail="Provide 'findings' (list) or 'finding' (object)")
    if mode == "annotate":
        annotated = annotate_findings(findings, pack_ids=pack_ids)
        return {"findings": annotated, "count": len(annotated)}
    return map_findings_to_controls(findings, pack_ids=pack_ids)


class ReportTemplateCreate(BaseModel):
    """Report template creation model"""
    name: str = Field(..., description="Template name")
    description: Optional[str] = None
    format: str = Field(..., description="Report format (html, pdf, json, markdown)")
    template_config: Dict[str, Any] = Field(..., description="Template configuration")


class ReportScheduleCreate(BaseModel):
    """Report schedule creation model"""
    scan_id: Optional[str] = None
    template_id: Optional[str] = None
    schedule: str = Field(..., description="Cron schedule")
    format: str = Field("html", description="Report format")
    recipients: List[str] = Field(default_factory=list, description="Email recipients")


async def _report_db():
    from siorf.storage.shared_db import shared_database
    db = shared_database()
    await report_service.ensure_schema(db)
    return db


def _validate_template(template: ReportTemplateCreate) -> str:
    try:
        report_service.validate_template_config(template.template_config)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    return _format_or_400(template.format)


async def _manageable_template(db: Any, template_id: str, user: Dict) -> None:
    if not await db.fetchone("SELECT template_id FROM report_templates WHERE template_id = ?", (template_id,)):
        raise HTTPException(status_code=404, detail="Template not found")
    owner = await report_service.owner_of(db, "template", template_id)
    if not report_service.can_manage(owner, user):
        raise HTTPException(status_code=403, detail="Only the template owner or a system administrator may change it")


@router.get("/reports/templates")
async def list_report_templates(
    current_user: Dict = Depends(require_permission(Permission.REPORTS_READ))
) -> Dict[str, Any]:
    """List report templates."""
    try:
        db = await _report_db()

        rows = await db.fetchall(
            "SELECT * FROM report_templates ORDER BY created_at DESC"
        )
        owners = await report_service.owners_of(db, "template")

        templates = []
        for row in rows:
            templates.append({
                "template_id": row["template_id"],
                "name": row["name"],
                "description": row.get("description"),
                "format": row["format"],
                "created_at": row["created_at"],
                "can_manage": report_service.can_manage(owners.get(row["template_id"]), current_user)
            })

        return {
            "templates": templates,
            "count": len(templates),
            "compliance_packs": _compliance_packs_summary(),
        }
    except Exception as e:
        logger.error(f"Failed to list report templates: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to list report templates. Please check logs.")


@router.post("/reports/templates")
async def create_report_template(
    template: ReportTemplateCreate,
    current_user: Dict = Depends(require_permission(Permission.REPORTS_GENERATE))
) -> Dict[str, Any]:
    """Create report template."""
    template_format = _validate_template(template)
    try:
        db = await _report_db()

        template_id = str(uuid.uuid4())

        await report_service.set_owner(db, "template", template_id, current_user.get("user_id"))
        await db.execute(
            """
            INSERT INTO report_templates (
                template_id, name, description, format, template_config, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                template_id,
                template.name,
                template.description,
                template_format,
                json.dumps(template.template_config),
                time.time(),
                time.time()
            )
        )

        return {
            "status": "success",
            "template_id": template_id,
            "template": {
                "template_id": template_id,
                "name": template.name,
                "format": template_format
            }
        }
    except Exception as e:
        logger.error(f"Failed to create report template: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to create report template. Please check logs.")


@router.get("/reports/templates/{template_id}")
async def get_report_template(
    template_id: str,
    current_user: Dict = Depends(require_permission(Permission.REPORTS_READ))
) -> Dict[str, Any]:
    """Get report template."""
    try:
        db = await _report_db()

        row = await db.fetchone(
            "SELECT * FROM report_templates WHERE template_id = ?",
            (template_id,)
        )

        if not row:
            raise HTTPException(status_code=404, detail="Template not found")
        owner = await report_service.owner_of(db, "template", template_id)

        return {
            "template_id": row["template_id"],
            "name": row["name"],
            "description": row.get("description"),
            "format": row["format"],
            "template_config": json.loads(row["template_config"]) if row["template_config"] else {},
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
            "can_manage": report_service.can_manage(owner, current_user)
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to get report template: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to get report template. Please check logs.")


@router.put("/reports/templates/{template_id}")
async def update_report_template(
    template_id: str,
    template: ReportTemplateCreate,
    current_user: Dict = Depends(require_permission(Permission.REPORTS_GENERATE))
) -> Dict[str, Any]:
    """Update report template (owner or system:admin)."""
    template_format = _validate_template(template)
    try:
        db = await _report_db()
        await _manageable_template(db, template_id, current_user)

        await db.execute(
            """
            UPDATE report_templates
            SET name = ?, description = ?, format = ?, template_config = ?, updated_at = ?
            WHERE template_id = ?
            """,
            (
                template.name,
                template.description,
                template_format,
                json.dumps(template.template_config),
                time.time(),
                template_id
            )
        )

        return {
            "status": "success",
            "template_id": template_id,
            "message": "Template updated"
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to update report template: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to update report template. Please check logs.")


@router.delete("/reports/templates/{template_id}")
async def delete_report_template(
    template_id: str,
    current_user: Dict = Depends(require_permission(Permission.REPORTS_GENERATE))
) -> Dict[str, Any]:
    """Delete report template (owner or system:admin)."""
    try:
        db = await _report_db()
        await _manageable_template(db, template_id, current_user)

        await db.execute(
            "DELETE FROM report_templates WHERE template_id = ?",
            (template_id,)
        )
        await report_service.delete_object(db, "template", template_id)

        return {
            "status": "success",
            "message": f"Template {template_id} deleted"
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to delete report template: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to delete report template. Please check logs.")


def _executor_enabled() -> bool:
    """Report schedules are driven by the schedule execution loop."""
    from siorf.api.routers import schedules

    loop = schedules._schedule_loop
    return bool(loop and loop.status().get("enabled"))


@router.get("/reports/schedules")
async def list_report_schedules(
    current_user: Dict = Depends(require_permission(Permission.REPORTS_READ))
) -> Dict[str, Any]:
    """List the caller's scheduled reports (system:admin sees all)."""
    try:
        db = await _report_db()

        rows = await db.fetchall(
            "SELECT * FROM report_schedules ORDER BY created_at DESC"
        )
        owners = await report_service.owners_of(db, "schedule")
        states = {
            r["schedule_id"]: r for r in await db.fetchall("SELECT * FROM report_schedule_state")
        }

        schedules = []
        for row in rows:
            schedule_id = row["schedule_id"]
            if not report_service.can_manage(owners.get(schedule_id), current_user):
                continue
            state = states.get(schedule_id) or {}
            schedules.append({
                "schedule_id": schedule_id,
                "scan_id": row.get("scan_id"),
                "template_id": row.get("template_id"),
                "schedule": row["schedule"],
                "format": row["format"],
                "enabled": row["enabled"],
                "created_at": row["created_at"],
                # Schedules created before ownership was recorded never run.
                "runnable": schedule_id in owners and bool(state),
                "next_run": state.get("next_run"),
                "last_run": state.get("last_run"),
                "last_status": state.get("last_status"),
                "last_error": state.get("last_error")
            })

        return {
            "schedules": schedules,
            "count": len(schedules),
            "executor_enabled": _executor_enabled()
        }
    except Exception as e:
        logger.error(f"Failed to list report schedules: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to list report schedules. Please check logs.")


@router.post("/reports/schedules")
async def create_report_schedule(
    schedule: ReportScheduleCreate,
    current_user: Dict = Depends(require_permission(Permission.REPORTS_GENERATE))
) -> Dict[str, Any]:
    """Create report schedule."""
    if not scan_service:
        raise HTTPException(status_code=503, detail="Scan service not available")
    if not schedule.scan_id:
        raise HTTPException(status_code=400, detail="scan_id is required: a schedule reports on one scan")
    if schedule.recipients:
        raise HTTPException(
            status_code=400,
            detail="Email delivery is not supported. Remove recipients; completed reports are available for download.",
        )
    schedule_format = _format_or_400(schedule.format)
    now = time.time()
    try:
        next_run = report_service.next_run_after(schedule.schedule, now)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    await _template_for(schedule.template_id)
    try:
        if not await scan_service.get_scan(schedule.scan_id, requesting_user=current_user):
            raise HTTPException(status_code=404, detail="Scan not found")
        db = await _report_db()

        schedule_id = str(uuid.uuid4())

        await report_service.set_owner(db, "schedule", schedule_id, current_user.get("user_id"))
        await db.execute(
            "INSERT INTO report_schedule_state (schedule_id, next_run) VALUES (?, ?)",
            (schedule_id, next_run)
        )
        await db.execute(
            """
            INSERT INTO report_schedules (
                schedule_id, scan_id, template_id, schedule, format, recipients, enabled, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                schedule_id,
                schedule.scan_id,
                schedule.template_id,
                schedule.schedule,
                schedule_format,
                json.dumps([]),
                1,  # enabled
                now,
                now
            )
        )

        return {
            "status": "success",
            "schedule_id": schedule_id,
            "next_run": next_run,
            "executor_enabled": _executor_enabled(),
            "message": "Report schedule created"
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to create report schedule: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to create report schedule. Please check logs.")


async def _manageable_schedule(db: Any, schedule_id: str, user: Dict) -> None:
    """404 unless the schedule exists and the caller owns it (or is system:admin)."""
    row = await db.fetchone("SELECT schedule_id FROM report_schedules WHERE schedule_id = ?", (schedule_id,))
    if not row or not report_service.can_manage(await report_service.owner_of(db, "schedule", schedule_id), user):
        raise HTTPException(status_code=404, detail="Schedule not found")


@router.delete("/reports/schedules/{schedule_id}")
async def delete_report_schedule(
    schedule_id: str,
    current_user: Dict = Depends(require_permission(Permission.REPORTS_GENERATE))
) -> Dict[str, Any]:
    """Delete report schedule and its stored reports (owner or system:admin)."""
    try:
        db = await _report_db()
        await _manageable_schedule(db, schedule_id, current_user)

        await db.execute(
            "DELETE FROM report_schedules WHERE schedule_id = ?",
            (schedule_id,)
        )
        await report_service.delete_object(db, "schedule", schedule_id)

        return {
            "status": "success",
            "message": f"Schedule {schedule_id} deleted"
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to delete report schedule: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to delete report schedule. Please check logs.")


@router.get("/reports/schedules/{schedule_id}/runs")
async def list_report_schedule_runs(
    schedule_id: str,
    current_user: Dict = Depends(require_permission(Permission.REPORTS_READ))
) -> Dict[str, Any]:
    """Past runs of a schedule (owner or system:admin)."""
    try:
        db = await _report_db()
        await _manageable_schedule(db, schedule_id, current_user)
        rows = await db.fetchall(
            "SELECT run_id, scan_id, format, status, error, created_at FROM report_runs "
            "WHERE schedule_id = ? ORDER BY created_at DESC",
            (schedule_id,)
        )
        runs = [dict(r) for r in rows]
        return {"runs": runs, "count": len(runs)}
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to list report runs: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to list report runs. Please check logs.")


@router.get("/reports/runs/{run_id}/download")
async def download_report_run(
    run_id: str,
    current_user: Dict = Depends(require_permission(Permission.REPORTS_EXPORT)),
):
    """Download a scheduled report. Requires ownership and current visibility of the scan."""
    if not scan_service:
        raise HTTPException(status_code=503, detail="Scan service not available")
    try:
        db = await _report_db()
        run = await db.fetchone("SELECT * FROM report_runs WHERE run_id = ?", (run_id,))
        if (
            not run
            or not report_service.can_manage(run["owner_id"] or None, current_user)
            or not await scan_service.get_scan(run["scan_id"], requesting_user=current_user)
        ):
            raise HTTPException(status_code=404, detail="Report not found")
        if run["status"] != "completed" or not run["content"]:
            raise HTTPException(status_code=409, detail="This run produced no report")
        media_type, ext = {
            "pdf": ("application/pdf", "pdf"),
            "html": ("text/html", "html"),
            "json": ("application/json", "json"),
            "markdown": ("text/markdown", "md"),
        }[run["format"]]
        return StreamingResponse(
            BytesIO(base64.b64decode(run["content"])),
            media_type=media_type,
            headers={
                "Content-Disposition": f'attachment; filename="anaveshak-report-{run["scan_id"]}.{ext}"',
                "X-Content-Type-Options": "nosniff",
            },
        )
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to download report run {run_id}: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to download report. Please check logs.")


@router.get("/reports/{report_id}", response_class=HTMLResponse)
async def get_report(
    report_id: str,
    current_user: Dict = Depends(require_permission(Permission.REPORTS_READ))
):
    """
    Get report by ID.
    
    Args:
        report_id: Report ID (format: scan_id_timestamp)
        
    Returns:
        Report content
    """
    if not scan_service:
        raise HTTPException(status_code=503, detail="Scan service not available")
    
    try:
        # Extract scan_id from report_id
        scan_id = report_id.rsplit("_", 1)[0]
        
        # Determine format from report_id or default to HTML
        format_type = "html"
        if report_id.endswith("_json"):
            format_type = "json"
        elif report_id.endswith("_md"):
            format_type = "markdown"
        
        report_content = await scan_service.generate_report(scan_id, format_type, requesting_user=current_user)
        
        if format_type == "json":
            from fastapi.responses import JSONResponse
            import json
            return JSONResponse(content=json.loads(report_content))
        elif format_type == "markdown":
            return PlainTextResponse(content=report_content, media_type="text/markdown")
        else:
            return HTMLResponse(content=report_content)
    except ValueError:
        raise HTTPException(status_code=404, detail="Report not found")
    except Exception as e:
        logger.error(f"Failed to get report {report_id}: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to get report. Please check logs.")
