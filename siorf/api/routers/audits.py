"""
Audits Router - Audit log endpoints
"""

from typing import Any, Dict, List, Optional
from fastapi import APIRouter, Query, Depends, Response, Path, Header
from pydantic import BaseModel, Field

from fastapi import HTTPException

from siorf.api.models import AuditEntry, AuditListResponse
from siorf.api.auth.dependencies import require_permission
from siorf.api.auth.rbac import Permission, require_tenant_scope
from siorf.api.dependencies import get_database
from siorf.api.services.audit_service import AuditService, get_audit_service
from siorf.api.services.audit_anomaly_service import AuditAnomalyService, get_audit_anomaly_service
from siorf.api.services.scan_diff_service import ScanDiffService, get_scan_diff_service
from siorf.utils.logger import Logger

router = APIRouter(prefix="/api/v1", tags=["audits"])
logger = Logger.get_logger(__name__)


@router.get("/audits", response_model=AuditListResponse)
async def list_audits(
    current_user: Dict = Depends(require_permission(Permission.AUDITS_READ)),
    limit: int = Query(100, ge=1, le=1000),
    offset: int = Query(0, ge=0),
    actor: Optional[str] = Query(None),
    action: Optional[str] = Query(None),
    audit_service: AuditService = Depends(get_audit_service)
):
    """List audit events with filtering and pagination."""
    return await audit_service.list_audits(
        limit=limit,
        offset=offset,
        actor=actor,
        action=action
    )


@router.get("/audits/verify")
async def verify_audit_chain(
    current_user: Dict = Depends(require_permission(Permission.AUDITS_READ)),
    audit_service: AuditService = Depends(get_audit_service)
):
    """
    Verify the tamper-evident hash chain over every audit entry. Read-only
    integrity check - a broken chain means some row was altered outside
    the normal add_audit() write path.
    """
    result = await audit_service.verify_chain_integrity()
    return {
        "valid": result.valid,
        "entries_verified": result.entries_verified,
        "legacy_unverified_count": result.legacy_unverified_count,
        "first_broken_at": result.first_broken_at,
        "broken_entry_id": result.broken_entry_id,
        "total_entries": result.total_entries,
    }


class EvidencePackScanRef(BaseModel):
    scan_type: str
    baseline_scan_id: str
    current_scan_id: str


class EvidencePackRequest(BaseModel):
    target: str = Field(..., max_length=500, description="Label for this evidence pack (does not filter the audit trail)")
    actor: Optional[str] = Field(None, description="Filter audit entries to this actor")
    limit: int = Field(500, ge=1, le=5000)
    scan_diffs: List[EvidencePackScanRef] = Field(
        default_factory=list,
        description="Optional pre-computed scan-diff comparisons to include as "
                     "the 'what was found and fixed' section",
    )


@router.post("/audits/evidence-pack")
async def generate_evidence_pack(
    body: EvidencePackRequest,
    current_user: Dict = Depends(require_permission(Permission.AUDITS_READ)),
    audit_service: AuditService = Depends(get_audit_service),
    scan_diff_service: ScanDiffService = Depends(get_scan_diff_service),
    x_workspace_id: Optional[str] = Header(None, alias="X-Workspace-Id"),
    workspace_id: Optional[str] = Query(None, max_length=128, description="Required with scan_diffs"),
    db: Any = Depends(get_database),
) -> Response:
    """
    Generate a compliance evidence pack PDF: the platform audit trail (not
    filtered by target), what was found and fixed (scan diffs, if supplied;
    a comparison that cannot be made is listed as unavailable), and a
    chain-of-custody appendix with shortened per-entry hashes.

    Scan diffs read stored scans, which belong to a workspace: naming one the
    caller is a member of is required whenever ``scan_diffs`` is set.
    """
    from siorf.reporting.module_report import build_compliance_evidence_pack_pdf

    scope = (
        await require_tenant_scope(current_user, x_workspace_id, workspace_id, db)
        if body.scan_diffs else None
    )

    audit_list = await audit_service.list_audits(limit=body.limit, actor=body.actor)
    audit_entries: List[Dict[str, Any]] = [entry.model_dump() for entry in audit_list.items]

    chain_result = await audit_service.verify_chain_integrity()
    chain_verification = {
        "valid": chain_result.valid,
        "entries_verified": chain_result.entries_verified,
        "legacy_unverified_count": chain_result.legacy_unverified_count,
    }

    scan_summaries: List[Dict[str, Any]] = []
    for ref in body.scan_diffs:
        try:
            diff = await scan_diff_service.diff_scans(
                ref.scan_type, ref.baseline_scan_id, ref.current_scan_id, scope
            )
            scan_summaries.append(diff)
        except ValueError as exc:
            logger.warning("Scan diff unavailable in evidence pack (%s): %s", ref.scan_type, exc)
            scan_summaries.append({
                "scan_type": ref.scan_type,
                "baseline_scan_id": ref.baseline_scan_id,
                "current_scan_id": ref.current_scan_id,
                "unavailable_reason": str(exc),
            })

    content_bytes, media_type, extension = build_compliance_evidence_pack_pdf(
        target=body.target,
        audit_entries=audit_entries,
        chain_verification=chain_verification,
        scan_summaries=scan_summaries,
        audit_total=audit_list.total,
        actor=body.actor,
    )

    # ASCII only: header values are latin-1 encoded, so e.g. a Devanagari target would raise.
    safe_target = "".join(c if (c.isascii() and c.isalnum()) or c in "-_." else "_" for c in body.target)[:80]
    return Response(
        content=content_bytes,
        media_type=media_type,
        headers={
            "Content-Disposition": f'attachment; filename="evidence-pack-{safe_target}.{extension}"'
        },
    )


@router.get("/audits/anomalies")
async def list_audit_anomalies(
    acknowledged: Optional[bool] = Query(None, description="Filter by acknowledgement status"),
    limit: int = Query(100, ge=1, le=1000),
    offset: int = Query(0, ge=0),
    current_user: Dict = Depends(require_permission(Permission.AUDITS_READ)),
    anomaly_service: AuditAnomalyService = Depends(get_audit_anomaly_service),
):
    """
    List anomalies found by the periodic audit-log anomaly detector
    (off-hours activity bursts, rapid scope escalation, hash-chain
    integrity violations - see siorf/detection/audit_anomaly_detector.py).
    """
    items = await anomaly_service.list_anomalies(acknowledged=acknowledged, limit=limit, offset=offset)
    return {"items": items, "count": len(items)}


@router.post("/audits/anomalies/{anomaly_id}/acknowledge")
async def acknowledge_audit_anomaly(
    anomaly_id: str,
    current_user: Dict = Depends(require_permission(Permission.AUDITS_READ)),
    anomaly_service: AuditAnomalyService = Depends(get_audit_anomaly_service),
):
    """Mark an audit anomaly as acknowledged/reviewed."""
    success = await anomaly_service.acknowledge_anomaly(anomaly_id)
    if not success:
        raise HTTPException(status_code=404, detail=f"Audit anomaly {anomaly_id} not found")
    return {"status": "acknowledged", "anomaly_id": anomaly_id}


# Registered last on purpose: static paths (/audits/verify, /audits/anomalies) must match first.
@router.get("/audits/{audit_id}", response_model=AuditEntry)
async def get_audit(
    audit_id: int = Path(..., ge=1, le=2_147_483_647),
    current_user: Dict = Depends(require_permission(Permission.AUDITS_READ)),
    audit_service: AuditService = Depends(get_audit_service),
):
    """Get one audit entry (same permission and scope as the list route)."""
    entry = await audit_service.get_audit(audit_id)
    if not entry:
        raise HTTPException(status_code=404, detail=f"Audit entry {audit_id} not found")
    return entry
