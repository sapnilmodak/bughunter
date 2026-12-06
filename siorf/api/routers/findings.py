"""
Findings Router - Findings endpoints
"""

from typing import Annotated, Optional, List, Dict, Any
from fastapi import APIRouter, HTTPException, Query, Depends, Body, Path, Header
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field
from io import StringIO
import csv
import hashlib
import json
import time
import uuid
from datetime import datetime
from siorf.api.models import FindingResponse, FindingDetail, ErrorResponse
from siorf.api.services.scan_service import ScanService
from siorf.api.services.scan_launch import authorize_scan_launch, stamp_workspace
from siorf.api.auth.dependencies import require_permission, get_current_user_dependency
from siorf.api.auth.rbac import Permission, enforce_workspace
from siorf.api.dependencies import get_database
from siorf.finding_validation.proof import (
    build_proof,
    build_replay_bundle,
    automated_validation_signal_for,
    waf_signal_for,
)
from siorf.finding_validation.reclassify import reclassify_with_retry
from siorf.finding_validation.transport_evidence import assess_transport
from siorf.controller.scan_profiles import SCAN_PROFILES
from siorf.utils.logger import Logger
from siorf.billing.entitlements import require_entitlement

router = APIRouter(prefix="/api/v1", tags=["findings"])
logger = Logger.get_logger(__name__)

# Global scan service (will be injected)
scan_service: Optional[ScanService] = None


def set_scan_service(service: ScanService):
    """Set scan service instance."""
    global scan_service
    scan_service = service


VALID_FINDING_STATUSES = {
    "open",
    "in-progress",
    "triaged",
    "accepted-risk",
    "false-positive",
    "fixed",
    "retest-needed",
    "verified",
    "revoke_recommended",
}

STATUS_ALIASES = {
    "in_progress": "in-progress",
    "accepted_risk": "accepted-risk",
    "false_positive": "false-positive",
    "retest_needed": "retest-needed",
}


def _normalize_finding_status(status: str) -> str:
    normalized = STATUS_ALIASES.get(str(status).strip().lower(), str(status).strip().lower())
    if normalized not in VALID_FINDING_STATUSES:
        raise HTTPException(
            status_code=400,
            detail=f"Invalid status. Valid statuses: {sorted(VALID_FINDING_STATUSES)}",
        )
    return normalized


def _finding_fingerprint(finding: Dict[str, Any]) -> str:
    """Stable lifecycle fingerprint for correlating a finding across scans."""
    evidence = finding.get("evidence") if isinstance(finding.get("evidence"), dict) else {}
    payload = {
        "vulnerability": finding.get("vulnerability", finding.get("type", "")),
        "endpoint": finding.get("endpoint", ""),
        "method": str(finding.get("method", "GET")).upper(),
        "parameter": finding.get("parameter", ""),
        "rule_id": finding.get("rule_id") or evidence.get("rule_id") or evidence.get("raw_finding_id"),
        "module_id": evidence.get("module_id") or evidence.get("source"),
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:32]


def _has_automated_evidence(finding: Dict[str, Any]) -> bool:
    """Whether the scanner's own automated pipeline actually backs this
    finding up, independent of whatever a human is about to click. Used to
    gate verify_finding: a human can still attest to something the scanner
    couldn't replay, but that path must be explicit (notes required), not
    silently indistinguishable from a scanner-confirmed exploit."""
    if assessment := assess_transport(finding):
        return assessment["status"] == "evidence_confirmed"
    exploit_validation = finding.get("exploit_validation")
    if isinstance(exploit_validation, dict) and exploit_validation.get("confirmed"):
        return True
    if finding.get("poc_verified") is True:
        return True
    if finding.get("verification_error"):
        return False
    proof = finding.get("proof") if isinstance(finding.get("proof"), dict) else {}
    response = proof.get("redacted_response") if isinstance(proof.get("redacted_response"), dict) else {}
    if response.get("status_code") is not None:
        return True
    poc = finding.get("poc") if isinstance(finding.get("poc"), dict) else {}
    return bool(poc.get("verification"))


def _lifecycle_payload(finding: Dict[str, Any]) -> Dict[str, Any]:
    lifecycle = finding.get("lifecycle") if isinstance(finding.get("lifecycle"), dict) else {}
    return {
        "fingerprint": finding.get("fingerprint") or lifecycle.get("fingerprint") or _finding_fingerprint(finding),
        "status": finding.get("status") or lifecycle.get("status") or "open",
        "owner": lifecycle.get("owner"),
        "due_date": lifecycle.get("due_date"),
        "sla_policy": lifecycle.get("sla_policy"),
        "risk_acceptance_reason": lifecycle.get("risk_acceptance_reason"),
        "resolution_summary": lifecycle.get("resolution_summary"),
        "tags": lifecycle.get("tags") if isinstance(lifecycle.get("tags"), list) else [],
        "retest_requested_at": lifecycle.get("retest_requested_at"),
        "last_changed_at": lifecycle.get("last_changed_at"),
        "last_changed_by": lifecycle.get("last_changed_by"),
    }


async def _collect_all_findings(
    *,
    scan_id: Optional[str],
    current_user: Dict[str, Any],
    workspace_id: Optional[str] = None,
) -> List[Dict[str, Any]]:
    if not scan_service:
        raise HTTPException(status_code=503, detail="Scan service not available")

    if scan_id:
        all_scans = [await scan_service.get_scan(scan_id, requesting_user=current_user)]
        all_scans = [scan for scan in all_scans if scan]
        if workspace_id and all_scans:
            cfg = getattr(all_scans[0], "config", None) or {}
            jws = None
            if isinstance(cfg, dict) and cfg.get("_workspace_id"):
                jws = str(cfg["_workspace_id"])
            elif getattr(all_scans[0], "workspace_id", None):
                jws = str(all_scans[0].workspace_id)
            if jws != str(workspace_id):
                all_scans = []
    else:
        all_scans, _ = await scan_service.list_scans(
            limit=1000,
            offset=0,
            requesting_user=current_user,
            workspace_id=workspace_id,
        )

    all_findings: List[Dict[str, Any]] = []
    for scan in all_scans:
        findings = await scan_service.get_findings(
            scan_id=scan.job_id,
            severity=None,
            vuln_type=None,
            limit=10000,
            offset=0,
            requesting_user=current_user,
        )
        for index, finding in enumerate(findings):
            all_findings.append({
                **finding,
                "finding_id": f"{scan.job_id}_{index}",
                "scan_id": scan.job_id,
            })
    return all_findings


async def _load_findings_for_update(
    scan_id: str,
    finding_index: int,
    current_user: Dict[str, Any],
) -> tuple[List[Dict[str, Any]], Dict[str, Any]]:
    if not scan_service:
        raise HTTPException(status_code=503, detail="Scan service not available")
    findings = await scan_service.get_findings(
        scan_id=scan_id,
        severity=None,
        vuln_type=None,
        limit=10000,
        offset=0,
        requesting_user=current_user,
    )
    if not (0 <= finding_index < len(findings)):
        raise HTTPException(status_code=404, detail="Finding not found")
    return findings, findings[finding_index]


async def _record_finding_status(
    scan_id: str,
    finding_index: int,
    status: str,
    user_id: Optional[str],
    comment: Optional[str],
    now: float,
) -> None:
    """Write the status table GET /findings/{..}/status prefers, plus its history row.

    Every route that changes a finding's status must call this, or that GET keeps
    answering with the previous status.
    """
    from siorf.storage.shared_db import shared_database

    db = shared_database()
    finding_id = f"{scan_id}_{finding_index}"
    existing = await db.fetchone("SELECT * FROM finding_statuses WHERE finding_id = ?", (finding_id,))
    if existing:
        await db.execute(
            """
            UPDATE finding_statuses SET
                status = ?,
                updated_at = ?,
                updated_by = ?
            WHERE finding_id = ?
            """,
            (status, now, user_id, finding_id),
        )
    else:
        await db.execute(
            """
            INSERT INTO finding_statuses (
                finding_id, scan_id, status, created_at, updated_at, created_by, updated_by
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (finding_id, scan_id, status, now, now, user_id, user_id),
        )
    await db.execute(
        """
        INSERT INTO finding_status_history (
            finding_id, status, comment, changed_by, changed_at
        ) VALUES (?, ?, ?, ?, ?)
        """,
        (finding_id, status, comment, user_id, now),
    )


async def _persist_finding_update(
    scan_id: str,
    finding_index: int,
    current_user: Dict[str, Any],
    updates: Dict[str, Any],
) -> Dict[str, Any]:
    findings, finding = await _load_findings_for_update(scan_id, finding_index, current_user)
    now = time.time()
    finding.update(updates)
    finding["updated_at"] = now
    finding["proof"] = build_proof(finding, scan_id=scan_id, index=finding_index)
    findings[finding_index] = finding
    if not await scan_service.replace_findings(scan_id, findings, requesting_user=current_user):
        raise HTTPException(status_code=500, detail="Failed to persist finding update")
    return finding


async def _notify_findings_changed(action: str) -> None:
    """Tell /ws/findings subscribers to re-fetch.

    The channel is shared by every user with findings:read, so the message
    carries no finding id or content; clients re-read through the REST API,
    which applies ownership checks.
    """
    try:
        from siorf.api.websocket.connection_manager import get_connection_manager

        await get_connection_manager().send_to_channel(
            "findings",
            {"type": "finding_updated", "action": action, "timestamp": time.time()},
        )
    except Exception as exc:  # noqa: BLE001 - live updates are best effort
        logger.debug(f"Finding change notification failed: {exc}")


async def _require_finding(scan_id: str, finding_index: int, current_user: Dict[str, Any]) -> Dict[str, Any]:
    """404 unless the finding exists and the caller may see its scan."""
    if not scan_service:
        raise HTTPException(status_code=503, detail="Scan service not available")
    finding = await scan_service.get_finding(scan_id, finding_index, requesting_user=current_user)
    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found")
    return finding


def _apply_lifecycle_filters(
    findings: List[Dict[str, Any]],
    *,
    status: Optional[str] = None,
    owner: Optional[str] = None,
    sla_policy: Optional[str] = None,
    fingerprint: Optional[str] = None,
    due_before: Optional[float] = None,
    due_after: Optional[float] = None,
    overdue_only: bool = False,
    now: Optional[float] = None,
) -> List[Dict[str, Any]]:
    filtered = findings

    if status:
        statuses = {_normalize_finding_status(item) for item in status.split(",") if item.strip()}
        filtered = [finding for finding in filtered if _normalize_finding_status(_lifecycle_payload(finding)["status"]) in statuses]

    if owner:
        owners = {item.strip().lower() for item in owner.split(",") if item.strip()}
        filtered = [
            finding for finding in filtered
            if str(_lifecycle_payload(finding).get("owner") or "").lower() in owners
        ]

    if sla_policy:
        policies = {item.strip().lower() for item in sla_policy.split(",") if item.strip()}
        filtered = [
            finding for finding in filtered
            if str(_lifecycle_payload(finding).get("sla_policy") or "").lower() in policies
        ]

    if fingerprint:
        fingerprints = {item.strip() for item in fingerprint.split(",") if item.strip()}
        filtered = [
            finding for finding in filtered
            if _lifecycle_payload(finding).get("fingerprint") in fingerprints
        ]

    if due_before is not None or due_after is not None:
        filtered = [
            finding for finding in filtered
            if _lifecycle_payload(finding).get("due_date") is not None
            and (due_before is None or float(_lifecycle_payload(finding)["due_date"]) <= due_before)
            and (due_after is None or float(_lifecycle_payload(finding)["due_date"]) >= due_after)
        ]

    if overdue_only:
        compare_at = now or time.time()
        filtered = [
            finding for finding in filtered
            if _lifecycle_payload(finding).get("due_date") is not None
            and float(_lifecycle_payload(finding)["due_date"]) < compare_at
            and _normalize_finding_status(_lifecycle_payload(finding)["status"]) not in {"accepted-risk", "false-positive", "fixed", "verified"}
        ]

    return filtered


def _collect_cves(value: Any) -> List[str]:
    """Collect CVE IDs from arbitrary finding/enrichment data."""
    import re

    found: set[str] = set()
    if isinstance(value, str):
        found.update(match.upper() for match in re.findall(r"CVE-\d{4}-\d{4,7}", value, flags=re.I))
    elif isinstance(value, dict):
        for nested in value.values():
            found.update(_collect_cves(nested))
    elif isinstance(value, list):
        for nested in value:
            found.update(_collect_cves(nested))
    return sorted(found)


def _recorded_time(finding: Dict[str, Any]) -> Optional[float]:
    """When the scanner recorded the finding, for records that carry no timestamp of their own."""
    evidence = finding.get("evidence") if isinstance(finding.get("evidence"), dict) else {}
    proof = evidence.get("attack_proof") if isinstance(evidence.get("attack_proof"), dict) else {}
    recorded = proof.get("generated_at")
    return float(recorded) if isinstance(recorded, (int, float)) else None


def _finding_response_kwargs(scan_id: str, index: int, finding: Dict[str, Any]) -> Dict[str, Any]:
    lifecycle = _lifecycle_payload(finding)
    exploitdb_matches = finding.get("exploitdb_matches") or []
    if not isinstance(exploitdb_matches, list):
        exploitdb_matches = []

    cve_ids = set(_collect_cves(finding))
    for match in exploitdb_matches:
        if isinstance(match, dict):
            for cve in match.get("cve_ids") or []:
                if cve:
                    cve_ids.add(str(cve).upper())

    poc = finding.get("poc")
    poc_verified = finding.get("poc_verified")
    verification_error = finding.get("verification_error")
    if isinstance(poc, dict):
        verification = poc.get("verification")
        if isinstance(verification, bool):
            poc_verified = verification

    description = (
        finding.get("description")
        or (poc.get("description") if isinstance(poc, dict) else None)
        or finding.get("verification")
        or finding.get("summary")
    )
    proof = build_proof(finding, scan_id=scan_id, index=index)

    return {
        "finding_id": f"{scan_id}_{index}",
        "scan_id": scan_id,
        "finding_index": index,
        "vulnerability": finding.get("vulnerability", finding.get("type", "unknown")),
        "endpoint": finding.get("endpoint", ""),
        "parameter": finding.get("parameter"),
        "payload": finding.get("payload"),
        "confidence": finding.get("confidence", 0.0),
        "severity": finding.get("severity", "medium"),
        "method": finding.get("method", "GET"),
        "metrics": finding.get("metrics"),
        "evidence": finding.get("evidence"),
        "proof": proof,
        "timestamp": finding.get("timestamp"),
        "status": lifecycle.get("status", finding.get("status", "open")),
        "fingerprint": lifecycle["fingerprint"],
        "lifecycle": lifecycle,
        "due_date": lifecycle.get("due_date"),
        "sla_policy": lifecycle.get("sla_policy"),
        "owner": lifecycle.get("owner"),
        "created_at": finding.get("created_at") or finding.get("timestamp") or _recorded_time(finding) or time.time(),
        "updated_at": finding.get("updated_at") or finding.get("timestamp") or _recorded_time(finding) or time.time(),
        "description": description,
        "cve_ids": sorted(cve_ids),
        "cvss": finding.get("cvss") or finding.get("cvss_v3") or finding.get("cvss_v2"),
        "exploitdb_matches": exploitdb_matches,
        "exploit_intelligence": finding.get("exploit_intelligence"),
        "poc": poc if isinstance(poc, dict) else None,
        "poc_verified": poc_verified,
        "verification_error": verification_error,
        "verification": finding.get("verification") if isinstance(finding.get("verification"), dict) else None,
        "exploit_validation": finding.get("exploit_validation") if isinstance(finding.get("exploit_validation"), dict) else None,
        "deep_exploitation": finding.get("deep_exploitation") if isinstance(finding.get("deep_exploitation"), dict) else None,
    }


@router.get("/scans/{scan_id}/findings", response_model=List[FindingResponse])
async def get_scan_findings(
    scan_id: str,
    severity: Optional[str] = Query(None, description="Filter by severity"),
    type: Optional[str] = Query(None, description="Filter by vulnerability type", alias="vuln_type"),
    limit: int = Query(50, ge=1, le=1000),
    offset: int = Query(0, ge=0),
    current_user: Dict = Depends(require_permission(Permission.FINDINGS_READ))
):
    """
    Get all findings for a scan.
    
    Args:
        scan_id: Scan job ID
        severity: Optional severity filter (high, medium, low)
        type: Optional vulnerability type filter
        limit: Maximum number of results
        offset: Offset for pagination
        
    Returns:
        List of findings
    """
    if not scan_service:
        raise HTTPException(status_code=503, detail="Scan service not available")
    
    try:
        findings = await scan_service.get_findings(
            scan_id=scan_id,
            severity=severity,
            vuln_type=type,
            limit=limit,
            offset=offset,
            requesting_user=current_user,
        )

        if not findings:
            return []
        
        return [
            FindingResponse(
                **_finding_response_kwargs(scan_id, i + offset, f)
            )
            for i, f in enumerate(findings) if f
        ]
    except Exception as e:
        logger.error(f"Failed to get findings for scan {scan_id}: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to get findings. Please check logs.")


@router.get("/findings/lifecycle/summary")
async def get_lifecycle_summary(
    scan_id: Optional[str] = Query(None, description="Filter by scan ID"),
    current_user: Dict = Depends(require_permission(Permission.FINDINGS_READ))
):
    """Enterprise lifecycle rollup for dashboards and CI governance."""
    try:
        findings = await _collect_all_findings(scan_id=scan_id, current_user=current_user)
        now = time.time()
        by_status: Dict[str, int] = {}
        by_owner: Dict[str, int] = {}
        by_sla_policy: Dict[str, int] = {}
        overdue = 0
        due_next_7_days = 0
        accepted_risk = 0
        retest_needed = 0

        for finding in findings:
            lifecycle = _lifecycle_payload(finding)
            status = _normalize_finding_status(lifecycle["status"])
            by_status[status] = by_status.get(status, 0) + 1
            owner = lifecycle.get("owner") or "unassigned"
            by_owner[owner] = by_owner.get(owner, 0) + 1
            policy = lifecycle.get("sla_policy") or "none"
            by_sla_policy[policy] = by_sla_policy.get(policy, 0) + 1

            if status == "accepted-risk":
                accepted_risk += 1
            if status == "retest-needed":
                retest_needed += 1

            due_date = lifecycle.get("due_date")
            if due_date is not None and status not in {"accepted-risk", "false-positive", "fixed", "verified"}:
                due = float(due_date)
                if due < now:
                    overdue += 1
                elif due <= now + 7 * 24 * 60 * 60:
                    due_next_7_days += 1

        return {
            "total": len(findings),
            "by_status": by_status,
            "by_owner": by_owner,
            "by_sla_policy": by_sla_policy,
            "overdue": overdue,
            "due_next_7_days": due_next_7_days,
            "accepted_risk": accepted_risk,
            "retest_needed": retest_needed,
            "generated_at": now,
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to get finding lifecycle summary: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to get lifecycle summary. Please check logs.")


@router.get("/findings/status/{status}")
async def get_findings_by_status(
    status: str = Path(..., description="Status filter"),
    limit: int = Query(50, ge=1, le=1000),
    offset: int = Query(0, ge=0),
    current_user: Dict = Depends(require_permission(Permission.FINDINGS_READ))
):
    """
    Get findings filtered by status.
    
    Args:
        status: Status to filter by
        limit: Maximum number of results
        offset: Offset for pagination
        
    Returns:
        List of findings with specified status
    """
    if not scan_service:
        raise HTTPException(status_code=503, detail="Scan service not available")
    
    status = _normalize_finding_status(status)

    try:
        from siorf.storage.shared_db import shared_database
        
        db = shared_database()
        
        # Get finding IDs with this status
        status_records = await db.fetchall(
            "SELECT finding_id, scan_id FROM finding_statuses WHERE status = ? LIMIT ? OFFSET ?",
            (status, limit, offset)
        )
        
        # Get findings
        results = []
        for record in status_records:
            finding_id = record.get("finding_id")
            scan_id = record.get("scan_id")
            
            # Parse finding index from finding_id
            if "_" in finding_id:
                parts = finding_id.rsplit("_", 1)
                if len(parts) == 2 and parts[1].isdigit():
                    finding_index = int(parts[1])
                    finding = await scan_service.get_finding(scan_id, finding_index, requesting_user=current_user)

                    if finding:
                        lifecycle = _lifecycle_payload(finding)
                        results.append({
                            "finding_id": finding_id,
                            "fingerprint": lifecycle["fingerprint"],
                            "vulnerability": finding.get("vulnerability", finding.get("type", "unknown")),
                            "endpoint": finding.get("endpoint", ""),
                            "parameter": finding.get("parameter"),
                            "payload": finding.get("payload"),
                            "confidence": finding.get("confidence", 0.0),
                            "severity": finding.get("severity", "medium"),
                            "method": finding.get("method", "GET"),
                            "status": status,
                            "lifecycle": lifecycle,
                            "due_date": lifecycle.get("due_date"),
                            "sla_policy": lifecycle.get("sla_policy"),
                            "owner": lifecycle.get("owner"),
                            "timestamp": finding.get("timestamp"),
                            "evidence": finding.get("evidence"),
                            "poc_verified": finding.get("poc_verified"),
                            "exploit_validation": finding.get("exploit_validation") if isinstance(finding.get("exploit_validation"), dict) else None,
                        })
        
        return results
        
    except Exception as e:
        logger.error(f"Failed to get findings by status: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to get findings by status. Please check logs.")


@router.get("/findings/{scan_id}/{finding_index}", response_model=FindingDetail)
async def get_finding(
    scan_id: str,
    finding_index: int,
    current_user: Dict = Depends(require_permission(Permission.FINDINGS_READ))
):
    """
    Get finding details by scan ID and index.
    
    Args:
        scan_id: Scan job ID
        finding_index: Finding index in findings list
        
    Returns:
        Finding details with PoC
    """
    if not scan_service:
        raise HTTPException(status_code=503, detail="Scan service not available")
    
    try:
        finding = await scan_service.get_finding(scan_id, finding_index, requesting_user=current_user)
        if not finding:
            raise HTTPException(status_code=404, detail=f"Finding not found")

        return FindingDetail(
            **_finding_response_kwargs(scan_id, finding_index, finding),
            request={
                "method": finding.get("method", "GET"),
                "url": finding.get("endpoint", ""),
                "parameter": finding.get("parameter"),
                "payload": finding.get("payload"),
            },
            response={
                "status_code": (
                    (finding.get("test_results", {}) or {}).get("status_code")
                    or (finding.get("evidence", {}) or {}).get("response_status")
                ),
                "body": (
                    (finding.get("test_results", {}) or {}).get("response_text")
                    or (finding.get("test_results", {}) or {}).get("body")
                    or finding.get("response_text")
                ),
            },
            test_results={
                "status_code": (finding.get("test_results", {}) or {}).get("status_code"),
                "response_text": (
                    (finding.get("test_results", {}) or {}).get("response_text")
                    or (finding.get("test_results", {}) or {}).get("body")
                ),
            }
        )
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to get finding {finding_index} for scan {scan_id}: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to get finding. Please check logs.")


@router.get("/findings/{scan_id}/{finding_index}/proof")
async def get_finding_proof(
    scan_id: str,
    finding_index: int,
    current_user: Dict = Depends(require_permission(Permission.FINDINGS_READ))
) -> Dict[str, Any]:
    """Return the normalized proof object for a finding."""
    if not scan_service:
        raise HTTPException(status_code=503, detail="Scan service not available")
    finding = await scan_service.get_finding(scan_id, finding_index, requesting_user=current_user)
    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found")
    return build_proof(finding, scan_id=scan_id, index=finding_index)


@router.get("/findings/{scan_id}/{finding_index}/replay-bundle")
async def get_finding_replay_bundle(
    scan_id: str,
    finding_index: int,
    current_user: Dict = Depends(require_permission(Permission.FINDINGS_READ))
) -> Dict[str, Any]:
    """Export a redacted replay bundle suitable for analyst handoff."""
    if not scan_service:
        raise HTTPException(status_code=503, detail="Scan service not available")
    finding = await scan_service.get_finding(scan_id, finding_index, requesting_user=current_user)
    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found")
    return build_replay_bundle(finding, scan_id=scan_id, index=finding_index)


def _enrich_single_finding(finding: Dict[str, Any]) -> Dict[str, Any]:
    """Normalize + attach the full per-finding guide/PoC (same as the single
    finding view) so the narrative/repro endpoints work on complete data."""
    from siorf.exploitation.finding_normalizer import normalize_finding

    enriched = normalize_finding(dict(finding))
    return ScanService._ensure_manual_verification(enriched, full=True)


@router.post("/findings/{scan_id}/{finding_index}/narrative")
async def generate_finding_narrative(
    scan_id: str,
    finding_index: int,
    current_user: Dict = Depends(require_permission(Permission.FINDINGS_READ)),
) -> Dict[str, Any]:
    """Plain-English exploit/verification briefing for one finding, written by
    the LOCAL model from the finding's own captured data (nothing leaves the
    host). Falls back to a deterministic template when the model is offline."""
    if not scan_service:
        raise HTTPException(status_code=503, detail="Scan service not available")
    finding = await scan_service.get_finding(scan_id, finding_index, requesting_user=current_user)
    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found")
    from siorf.api.services.local_llm_service import LocalLLMService
    from siorf.exploitation.llm_narrative import build_narrative

    enriched = _enrich_single_finding(finding)
    narrative = await build_narrative(enriched, LocalLLMService())
    return {"scan_id": scan_id, "finding_index": finding_index, **narrative}


@router.get("/findings/{scan_id}/{finding_index}/repro-bundle.zip")
async def download_finding_repro_bundle(
    scan_id: str,
    finding_index: int,
    current_user: Dict = Depends(require_permission(Permission.FINDINGS_READ)),
) -> StreamingResponse:
    """Download a ready-to-run reproduction bundle (.http/.sh/.py + README) for
    this finding, built from its PoC/exploit recipes."""
    if not scan_service:
        raise HTTPException(status_code=503, detail="Scan service not available")
    finding = await scan_service.get_finding(scan_id, finding_index, requesting_user=current_user)
    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found")
    from siorf.exploitation.repro_bundle import build_repro_zip

    data = build_repro_zip(_enrich_single_finding(finding))
    filename = f"repro-{scan_id}-{finding_index}.zip"
    return StreamingResponse(
        iter([data]), media_type="application/zip",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.post("/findings/{scan_id}/{finding_index}/active-verify",
             dependencies=[Depends(require_entitlement("web_scan"))])
async def active_verify_finding(
    scan_id: str,
    finding_index: int,
    current_user: Dict = Depends(require_permission(Permission.POC_EXECUTE)),
    db: Any = Depends(get_database),
) -> Dict[str, Any]:
    """Safely re-run the finding's own read-only check against the (authorized)
    target and record the live result. Confirms the signal or flags it for
    manual review; never runs against a target that is not authorized."""
    if not scan_service:
        raise HTTPException(status_code=503, detail="Scan service not available")
    findings, finding = await _load_findings_for_update(scan_id, finding_index, current_user)
    enriched = _enrich_single_finding(finding)
    endpoint = str(enriched.get("endpoint") or "").strip()
    if not endpoint:
        raise HTTPException(status_code=400, detail="Finding has no HTTP endpoint to verify.")

    # Authorization gate - must be an active authorized target. Never probe otherwise.
    from siorf.storage.authorized_targets_repository import AuthorizedTargetsRepository

    repo = AuthorizedTargetsRepository(db)
    allowed, _row = await repo.is_authorized(endpoint)
    if not allowed:
        raise HTTPException(
            status_code=403,
            detail="Active verification is only allowed against an active authorized target. Add the host to Authorized Targets first.",
        )

    from siorf.exploitation.active_verify import run_active_verification
    from siorf.utils.http_client import HTTPClient

    http = HTTPClient(config={"timeout": 12.0, "max_retries": 1})
    result = await run_active_verification(enriched, http)

    # Persist the active-verification record; only mark poc_verified on a
    # live, class-specific confirmation (not a bare replay).
    now = time.time()
    av = {**result, "verified_by": current_user.get("user_id")}
    finding["active_verification"] = av
    if result.get("confirmed") is True:
        finding["poc_verified"] = True
        finding.setdefault("verification_method", "automated_confirmed")
    finding["proof"] = build_proof(finding, scan_id=scan_id, index=finding_index)
    findings[finding_index] = finding
    if not await scan_service.replace_findings(scan_id, findings, requesting_user=current_user):
        raise HTTPException(status_code=500, detail="Failed to persist active verification")
    return {"scan_id": scan_id, "finding_index": finding_index, "active_verification": av}


@router.post("/findings/{scan_id}/{finding_index}/exploit-intel")
async def finding_exploit_intel(
    scan_id: str,
    finding_index: int,
    current_user: Dict = Depends(require_permission(Permission.FINDINGS_READ)),
    db: Any = Depends(get_database),
) -> Dict[str, Any]:
    """Map this finding to known exploits/CVEs and a safe exploitation plan via
    the local Exploit-Intel brain (ExploitDB RAG + payload families + attack
    path). Read-only analysis; runs nothing against the target."""
    if not scan_service:
        raise HTTPException(status_code=503, detail="Scan service not available")
    finding = await scan_service.get_finding(scan_id, finding_index, requesting_user=current_user)
    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found")
    from siorf.api.services.exploit_intel_service import ExploitIntelService

    enriched = _enrich_single_finding(finding)
    try:
        intel = await ExploitIntelService(db).analyze(finding=enriched, limit=10)
    except Exception as exc:  # noqa: BLE001
        logger.warning(f"exploit-intel analyze failed: {exc}")
        raise HTTPException(status_code=500, detail="Exploit intel analysis failed")
    return {"scan_id": scan_id, "finding_index": finding_index, "exploit_intel": intel}


@router.get("/findings/{scan_id}/attack-chain")
async def finding_attack_chain(
    scan_id: str,
    current_user: Dict = Depends(require_permission(Permission.FINDINGS_READ)),
) -> Dict[str, Any]:
    """Compose the scan's findings into a single kill-chain narrative
    (recon -> access -> exploitation) with the strongest link per stage."""
    if not scan_service:
        raise HTTPException(status_code=503, detail="Scan service not available")
    findings = await scan_service.get_findings(scan_id, limit=10000, offset=0, requesting_user=current_user)
    from siorf.exploitation.attack_chain import build_attack_chain

    return {"scan_id": scan_id, **build_attack_chain(findings or [])}


@router.post("/findings/{scan_id}/ai-triage")
async def finding_ai_triage(
    scan_id: str,
    current_user: Dict = Depends(require_permission(Permission.FINDINGS_READ)),
) -> Dict[str, Any]:
    """Local-LLM triage of the scan's findings: exploitability ranking + an
    executive summary (deterministic fallback when the model is offline)."""
    if not scan_service:
        raise HTTPException(status_code=503, detail="Scan service not available")
    findings = await scan_service.get_findings(scan_id, limit=10000, offset=0, requesting_user=current_user)
    from siorf.api.services.local_llm_service import LocalLLMService
    from siorf.exploitation.ai_triage import triage_findings

    result = await triage_findings(findings or [], LocalLLMService())
    return {"scan_id": scan_id, **result}


@router.post("/findings/{scan_id}/auto-verify",
             dependencies=[Depends(require_entitlement("web_scan"))])
async def finding_auto_verify(
    scan_id: str,
    current_user: Dict = Depends(require_permission(Permission.POC_EXECUTE)),
    db: Any = Depends(get_database),
    max_checks: int = 25,
) -> Dict[str, Any]:
    """Batch: re-run each confirmable finding's own read-only check against the
    authorized target, mark live-confirmed ones, then return the attack chain.
    Bounded to the worst `max_checks` findings; each authorization-gated."""
    if not scan_service:
        raise HTTPException(status_code=503, detail="Scan service not available")
    findings = await scan_service.get_findings(scan_id, limit=10000, offset=0, requesting_user=current_user)
    if not findings:
        raise HTTPException(status_code=404, detail="No findings for this scan")

    from siorf.exploitation.active_verify import run_active_verification
    from siorf.exploitation.ai_triage import _SEV_RANK
    from siorf.exploitation.attack_chain import build_attack_chain
    from siorf.storage.authorized_targets_repository import AuthorizedTargetsRepository
    from siorf.utils.http_client import HTTPClient

    repo = AuthorizedTargetsRepository(db)
    # Worst-first; only confirmable (enriched, non-passive, has endpoint).
    order = sorted(range(len(findings)),
                   key=lambda i: _SEV_RANK.get(str(findings[i].get("severity", "info")).lower(), 0),
                   reverse=True)
    verified = confirmed = skipped = 0
    for idx in order:
        if verified >= int(max_checks):
            break
        enriched = _enrich_single_finding(findings[idx])
        endpoint = str(enriched.get("endpoint") or "").strip()
        if enriched.get("evidence_only") or not endpoint.lower().startswith("http"):
            skipped += 1
            continue
        allowed, _row = await repo.is_authorized(endpoint)
        if not allowed:
            skipped += 1
            continue
        http = HTTPClient(config={"timeout": 12.0, "max_retries": 1})
        res = await run_active_verification(enriched, http)
        if not res.get("ran"):
            skipped += 1
            continue
        verified += 1
        av = {**res, "verified_by": current_user.get("user_id")}
        findings[idx]["active_verification"] = av
        if res.get("confirmed") is True:
            confirmed += 1
            findings[idx]["poc_verified"] = True
            findings[idx].setdefault("verification_method", "automated_confirmed")
        findings[idx]["proof"] = build_proof(findings[idx], scan_id=scan_id, index=idx)

    if verified and not await scan_service.replace_findings(scan_id, findings, requesting_user=current_user):
        raise HTTPException(status_code=500, detail="Failed to persist auto-verification")
    logger.warning("AUDIT auto_verify scan=%s operator=%s verified=%s confirmed=%s",
                   scan_id, current_user.get("user_id"), verified, confirmed)
    return {
        "scan_id": scan_id, "verified": verified, "confirmed": confirmed, "skipped": skipped,
        "attack_chain": build_attack_chain(findings),
    }


_OOB_PARAMS = [
    "url", "uri", "u", "link", "dest", "destination", "redirect", "redirect_uri",
    "next", "return", "returnUrl", "callback", "host", "domain", "server", "target",
    "file", "path", "page", "data", "feed", "out", "image", "imageurl", "proxy",
    "fetch", "load", "site", "to", "continue",
]


@router.post("/findings/{scan_id}/oob-scan",
             dependencies=[Depends(require_entitlement("web_scan"))])
async def finding_oob_scan(
    scan_id: str,
    current_user: Dict = Depends(require_permission(Permission.POC_EXECUTE)),
    db: Any = Depends(get_database),
) -> Dict[str, Any]:
    """Out-of-band blind-vuln scan (SSRF/RCE/XXE/JNDI/SQLi) via Interactsh
    against the scan's authorized target. Payloads only cause a benign callback;
    a callback confirms a real blind finding. Needs a configured Interactsh server."""
    if not scan_service:
        raise HTTPException(status_code=503, detail="Scan service not available")
    scan = await scan_service.get_scan(scan_id, requesting_user=current_user)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    target = str(getattr(scan, "target", "") or "").strip()
    if not target.lower().startswith("http"):
        target = "http://" + target if target else ""
    if not target:
        raise HTTPException(status_code=400, detail="Scan has no usable target URL for OOB testing.")

    from siorf.storage.authorized_targets_repository import AuthorizedTargetsRepository

    allowed, _row = await AuthorizedTargetsRepository(db).is_authorized(target)
    if not allowed:
        raise HTTPException(status_code=403, detail="OOB testing is only allowed against an active authorized target.")

    # Parameters: OOB-prone names + any query params seen on the scan's endpoints.
    params = list(_OOB_PARAMS)
    try:
        findings = await scan_service.get_findings(scan_id, limit=10000, offset=0, requesting_user=current_user)
        from urllib.parse import urlparse, parse_qs
        for f in findings or []:
            ep = str(f.get("endpoint") or "")
            for k in parse_qs(urlparse(ep).query):
                if k not in params:
                    params.append(k)
            p = f.get("parameter")
            if p and p not in params:
                params.append(p)
    except Exception:  # noqa: BLE001
        pass

    from siorf.attack_engine.oob_scanner import run_oob_scan

    result = await run_oob_scan(target, params)
    logger.warning("AUDIT oob_scan scan=%s operator=%s target=%s sent=%s confirmed=%s",
                   scan_id, current_user.get("user_id"), target, result.get("sent"), len(result.get("confirmed") or []))
    return {"scan_id": scan_id, "target": target, **result}


@router.post("/findings/{scan_id}/{finding_index}/screenshot")
async def finding_screenshot(
    scan_id: str,
    finding_index: int,
    current_user: Dict = Depends(require_permission(Permission.POC_EXECUTE)),
    db: Any = Depends(get_database),
) -> StreamingResponse:
    """Capture a headless-browser screenshot of the finding's endpoint as
    self-proving evidence. Authorized targets only; needs Playwright."""
    if not scan_service:
        raise HTTPException(status_code=503, detail="Scan service not available")
    finding = await scan_service.get_finding(scan_id, finding_index, requesting_user=current_user)
    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found")
    enriched = _enrich_single_finding(finding)
    endpoint = str(enriched.get("endpoint") or "").strip()
    if not endpoint.lower().startswith("http"):
        raise HTTPException(status_code=400, detail="Finding has no HTTP endpoint to screenshot.")

    from siorf.storage.authorized_targets_repository import AuthorizedTargetsRepository

    allowed, _row = await AuthorizedTargetsRepository(db).is_authorized(endpoint)
    if not allowed:
        raise HTTPException(status_code=403, detail="Screenshots are only allowed against an active authorized target.")

    from siorf.reporting.screenshot_capture import ScreenshotCapture

    shim = type("F", (), {"id": f"{scan_id}-{finding_index}"})()
    capture = ScreenshotCapture(config={"screenshot_dir": "/app/storage/screenshots"})
    path = await capture.capture_screenshot(endpoint, shim)
    if not path:
        raise HTTPException(status_code=503, detail="Screenshot unavailable (headless browser not available or page failed to load).")
    try:
        with open(path, "rb") as fh:
            data = fh.read()
    except OSError:
        raise HTTPException(status_code=500, detail="Screenshot could not be read.")
    return StreamingResponse(
        iter([data]), media_type="image/png",
        headers={"Content-Disposition": f'inline; filename="screenshot-{scan_id}-{finding_index}.png"'},
    )


@router.get("/findings", response_model=List[FindingResponse])
async def get_all_findings(
    severity: Optional[str] = Query(None, description="Filter by severity (or comma-separated list)"),
    type: Optional[str] = Query(None, description="Filter by vulnerability type (or comma-separated list)", alias="vuln_type"),
    scan_id: Optional[str] = Query(None, description="Filter by scan ID"),
    status: Optional[str] = Query(None, description="Filter by lifecycle status (or comma-separated list)"),
    owner: Optional[str] = Query(None, description="Filter by lifecycle owner (or comma-separated list)"),
    sla_policy: Optional[str] = Query(None, description="Filter by SLA policy (or comma-separated list)"),
    fingerprint: Optional[str] = Query(None, description="Filter by finding fingerprint (or comma-separated list)"),
    due_before: Optional[float] = Query(None, description="Filter findings due before/equal timestamp"),
    due_after: Optional[float] = Query(None, description="Filter findings due after/equal timestamp"),
    overdue_only: bool = Query(False, description="Only active findings with due_date before now"),
    date_from: Optional[float] = Query(None, description="Filter by date from (timestamp)"),
    date_to: Optional[float] = Query(None, description="Filter by date to (timestamp)"),
    confidence_min: Optional[float] = Query(None, ge=0.0, le=1.0, description="Minimum confidence score"),
    confidence_max: Optional[float] = Query(None, ge=0.0, le=1.0, description="Maximum confidence score"),
    endpoint_pattern: Optional[str] = Query(None, description="Regex pattern for endpoint matching"),
    parameter_pattern: Optional[str] = Query(None, description="Regex pattern for parameter matching"),
    limit: int = Query(50, ge=1, le=1000),
    offset: int = Query(0, ge=0),
    x_workspace_id: Optional[str] = Header(None, alias="X-Workspace-Id"),
    workspace_id: Optional[str] = Query(None, description="Workspace scope for tenant isolation"),
    current_user: Dict = Depends(require_permission(Permission.FINDINGS_READ)),
    db=Depends(get_database),
):
    """
    Get all findings across all scans.
    
    Args:
        severity: Optional severity filter
        type: Optional vulnerability type filter
        limit: Maximum number of results
        offset: Offset for pagination
        
    Returns:
        List of findings
    """
    if not scan_service:
        raise HTTPException(status_code=503, detail="Scan service not available")
    
    try:
        import re

        def _optional_scope(value: Any) -> Optional[str]:
            # Direct unit-test calls leave Header()/Query() defaults in place.
            if value is None or not isinstance(value, str):
                return None
            stripped = value.strip()
            return stripped or None

        scoped_ws = await enforce_workspace(
            current_user,
            _optional_scope(x_workspace_id) or _optional_scope(workspace_id),
            db=db if hasattr(db, "fetchone") else None,
        )
        
        all_findings = await _collect_all_findings(
            scan_id=scan_id,
            current_user=current_user,
            workspace_id=scoped_ws,
        )
        
        # Apply advanced filters
        filtered_findings = all_findings
        
        # Severity filter (supports multiple values)
        if severity:
            severity_list = [s.strip().lower() for s in severity.split(",")]
            filtered_findings = [
                f for f in filtered_findings
                if f.get("severity", "medium").lower() in severity_list
            ]
        
        # Type filter (supports multiple values)
        if type:
            type_list = [t.strip().lower() for t in type.split(",")]
            filtered_findings = [
                f for f in filtered_findings
                if f.get("vulnerability", f.get("type", "")).lower() in type_list
            ]

        filtered_findings = _apply_lifecycle_filters(
            filtered_findings,
            status=status,
            owner=owner,
            sla_policy=sla_policy,
            fingerprint=fingerprint,
            due_before=due_before,
            due_after=due_after,
            overdue_only=overdue_only,
        )
        
        # Date range filter
        if date_from or date_to:
            filtered_findings = [
                f for f in filtered_findings
                if f.get("timestamp")
                and (not date_from or f.get("timestamp") >= date_from)
                and (not date_to or f.get("timestamp") <= date_to)
            ]
        
        # Confidence range filter
        if confidence_min is not None or confidence_max is not None:
            filtered_findings = [
                f for f in filtered_findings
                if f.get("confidence") is not None
                and (confidence_min is None or f.get("confidence") >= confidence_min)
                and (confidence_max is None or f.get("confidence") <= confidence_max)
            ]
        
        # Regex pattern filters
        if endpoint_pattern:
            try:
                endpoint_re = re.compile(endpoint_pattern, re.IGNORECASE)
                filtered_findings = [
                    f for f in filtered_findings
                    if endpoint_re.search(f.get("endpoint", ""))
                ]
            except re.error as e:
                raise HTTPException(status_code=400, detail=f"Invalid endpoint regex pattern: {e}")
        
        if parameter_pattern:
            try:
                param_re = re.compile(parameter_pattern, re.IGNORECASE)
                filtered_findings = [
                    f for f in filtered_findings
                    if f.get("parameter") and param_re.search(f.get("parameter"))
                ]
            except re.error as e:
                raise HTTPException(status_code=400, detail=f"Invalid parameter regex pattern: {e}")
        
        # Apply pagination
        paginated = filtered_findings[offset:offset + limit]
        
        return [
            FindingResponse(
                **_finding_response_kwargs(
                    str(f.get("scan_id") or scan_id or ""),
                    int(str(f.get("finding_id", "0_0")).rsplit("_", 1)[-1])
                    if str(f.get("finding_id", "")).rsplit("_", 1)[-1].isdigit()
                    else i + offset,
                    f,
                )
            )
            for i, f in enumerate(paginated) if f
        ]
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to get all findings: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to get all findings. Please check logs.")


@router.get("/findings/search")
async def search_findings(
    q: str = Query(..., description="Search query"),
    severity: Optional[str] = Query(None, description="Filter by severity"),
    type: Optional[str] = Query(None, description="Filter by vulnerability type", alias="vuln_type"),
    limit: int = Query(50, ge=1, le=1000),
    offset: int = Query(0, ge=0),
    current_user: Dict = Depends(require_permission(Permission.FINDINGS_READ))
):
    """
    Full-text search across findings.
    
    Searches in endpoint, parameter, payload, and vulnerability type fields.
    Supports fuzzy matching and highlights matches.
    
    Args:
        q: Search query
        severity: Optional severity filter
        type: Optional vulnerability type filter
        limit: Maximum number of results
        offset: Offset for pagination
        
    Returns:
        List of matching findings with relevance scores
    """
    if not scan_service:
        raise HTTPException(status_code=503, detail="Scan service not available")
    
    try:
        # Get all findings (or filtered)
        all_scans, _ = await scan_service.list_scans(limit=1000, offset=0, requesting_user=current_user)

        all_findings = []
        for scan in all_scans:
            findings = await scan_service.get_findings(
                scan_id=scan.job_id,
                severity=severity,
                vuln_type=type,
                limit=10000,
                offset=0,
                requesting_user=current_user,
            )
            for i, f in enumerate(findings):
                all_findings.append({
                    **f,
                    "finding_id": f"{scan.job_id}_{i}",
                    "scan_id": scan.job_id
                })
        
        # Perform search
        query_lower = q.lower()
        scored_findings = []
        
        for f in all_findings:
            score = 0.0
            matches = []
            
            # Search in endpoint
            endpoint = f.get("endpoint", "").lower()
            if query_lower in endpoint:
                score += 2.0
                matches.append("endpoint")
            
            # Search in vulnerability type
            vuln = f.get("vulnerability", f.get("type", "")).lower()
            if query_lower in vuln:
                score += 3.0
                matches.append("vulnerability")
            
            # Search in parameter
            param = (f.get("parameter") or "").lower()
            if query_lower in param:
                score += 1.5
                matches.append("parameter")
            
            # Search in payload
            payload = (f.get("payload") or "").lower()
            if query_lower in payload:
                score += 1.0
                matches.append("payload")
            
            # Fuzzy matching (simple substring check)
            if any(query_lower in str(v).lower() for v in [endpoint, vuln, param, payload]):
                score += 0.5
            
            if score > 0:
                scored_findings.append({
                    "finding": f,
                    "score": score,
                    "matches": matches
                })
        
        # Sort by relevance score
        scored_findings.sort(key=lambda x: x["score"], reverse=True)
        
        # Apply pagination
        paginated = scored_findings[offset:offset + limit]
        
        # Format results
        results = []
        for item in paginated:
            f = item["finding"]
            results.append({
                "finding_id": f.get("finding_id", ""),
                "vulnerability": f.get("vulnerability", f.get("type", "unknown")),
                "endpoint": f.get("endpoint", ""),
                "parameter": f.get("parameter"),
                "payload": f.get("payload"),
                "confidence": f.get("confidence", 0.0),
                "severity": f.get("severity", "medium"),
                "method": f.get("method", "GET"),
                "metrics": f.get("metrics"),
                "evidence": f.get("evidence"),
                "timestamp": f.get("timestamp"),
                "poc_verified": f.get("poc_verified"),
                "exploit_validation": f.get("exploit_validation") if isinstance(f.get("exploit_validation"), dict) else None,
                "relevance_score": item["score"],
                "matched_fields": item["matches"]
            })
        
        return {
            "query": q,
            "total_results": len(scored_findings),
            "results": results
        }
        
    except Exception as e:
        logger.error(f"Failed to search findings: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to search findings. Please check logs.")


@router.get("/findings/export")
async def export_findings(
    format: str = Query("csv", description="Export format: csv, json, xlsx"),
    severity: Optional[str] = Query(None, description="Filter by severity"),
    type: Optional[str] = Query(None, description="Filter by vulnerability type", alias="vuln_type"),
    scan_id: Optional[str] = Query(None, description="Filter by scan ID"),
    date_from: Optional[float] = Query(None, description="Filter by date from (timestamp)"),
    date_to: Optional[float] = Query(None, description="Filter by date to (timestamp)"),
    current_user: Dict = Depends(require_permission(Permission.FINDINGS_EXPORT))
):
    """
    Export findings to CSV, JSON, or Excel format.
    
    Args:
        format: Export format (csv, json, xlsx)
        severity: Optional severity filter
        type: Optional vulnerability type filter
        scan_id: Optional scan ID filter
        date_from: Optional start date filter (timestamp)
        date_to: Optional end date filter (timestamp)
        
    Returns:
        Exported findings in requested format
    """
    if not scan_service:
        raise HTTPException(status_code=503, detail="Scan service not available")
    
    try:
        # Collect all findings based on filters
        all_findings = []
        
        if scan_id:
            # Get findings from specific scan
            findings = await scan_service.get_findings(
                scan_id=scan_id,
                severity=severity,
                vuln_type=type,
                limit=10000,  # Large limit for export
                offset=0,
                requesting_user=current_user,
            )
            for i, f in enumerate(findings):
                all_findings.append({
                    **f,
                    "finding_id": f"{scan_id}_{i}",
                    "scan_id": scan_id
                })
        else:
            # Get findings from all scans
            all_scans, _ = await scan_service.list_scans(limit=1000, offset=0, requesting_user=current_user)
            for scan in all_scans:
                findings = await scan_service.get_findings(
                    scan_id=scan.job_id,
                    severity=severity,
                    vuln_type=type,
                    limit=10000,
                    offset=0,
                    requesting_user=current_user,
                )
                for i, f in enumerate(findings):
                    all_findings.append({
                        **f,
                        "finding_id": f"{scan.job_id}_{i}",
                        "scan_id": scan.job_id
                    })
        
        # Apply date filters
        if date_from or date_to:
            filtered_findings = []
            for f in all_findings:
                timestamp = f.get("timestamp")
                if timestamp:
                    if date_from and timestamp < date_from:
                        continue
                    if date_to and timestamp > date_to:
                        continue
                filtered_findings.append(f)
            all_findings = filtered_findings
        
        # Export based on format
        if format == "csv":
            return _export_csv(all_findings)
        elif format == "json":
            return _export_json(all_findings)
        elif format == "xlsx":
            return await _export_excel(all_findings)
        else:
            raise HTTPException(status_code=400, detail=f"Unsupported export format: {format}")
    except Exception as e:
        logger.error(f"Failed to export findings: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to export findings. Please check logs.")


class SavedFilterCreate(BaseModel):
    """Saved filter creation model"""
    name: str = Field(..., description="Filter name")
    description: Optional[str] = Field(None, description="Filter description")
    filters: Dict[str, Any] = Field(..., description="Filter criteria")


class SavedFilterResponse(BaseModel):
    """Saved filter response model"""
    filter_id: str
    name: str
    description: Optional[str]
    filters: Dict[str, Any]
    created_at: float
    updated_at: float


@router.get("/findings/filters", response_model=List[SavedFilterResponse])
async def list_saved_filters(
    current_user: Dict = Depends(require_permission(Permission.FINDINGS_READ))
):
    """
    List saved filters for current user.
    
    Returns:
        List of saved filters
    """
    try:
        from siorf.storage.shared_db import shared_database
        import json
        
        db = shared_database()
        user_id = current_user.get("user_id")
        
        filters = await db.fetchall(
            "SELECT * FROM saved_filters WHERE user_id = ? ORDER BY created_at DESC",
            (user_id,)
        )
        
        result = []
        for f in filters:
            result.append(SavedFilterResponse(
                filter_id=f.get("filter_id"),
                name=f.get("name"),
                description=f.get("description"),
                filters=json.loads(f.get("filters", "{}")),
                created_at=f.get("created_at", 0),
                updated_at=f.get("updated_at", 0)
            ))
        
        return result
        
    except Exception as e:
        logger.error(f"Failed to list saved filters: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to list saved filters. Please check logs.")


@router.post("/findings/filters", response_model=SavedFilterResponse, status_code=201)
async def create_saved_filter(
    filter_data: SavedFilterCreate = Body(...),
    current_user: Dict = Depends(require_permission(Permission.FINDINGS_READ))
):
    """
    Create a saved filter.
    
    Args:
        filter_data: Filter creation data
        
    Returns:
        Created filter
    """
    try:
        from siorf.storage.shared_db import shared_database
        import json
        
        db = shared_database()
        user_id = current_user.get("user_id")
        filter_id = f"filter_{uuid.uuid4().hex}"
        
        await db.execute(
            """
            INSERT INTO saved_filters (filter_id, user_id, name, description, filters, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                filter_id,
                user_id,
                filter_data.name,
                filter_data.description,
                json.dumps(filter_data.filters),
                time.time(),
                time.time()
            )
        )
        
        return SavedFilterResponse(
            filter_id=filter_id,
            name=filter_data.name,
            description=filter_data.description,
            filters=filter_data.filters,
            created_at=time.time(),
            updated_at=time.time()
        )
        
    except Exception as e:
        logger.error(f"Failed to create saved filter: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to create saved filter. Please check logs.")


@router.delete("/findings/filters/{filter_id}", status_code=200)
async def delete_saved_filter(
    filter_id: str,
    current_user: Dict = Depends(require_permission(Permission.FINDINGS_READ))
):
    """
    Delete a saved filter.
    
    Args:
        filter_id: Filter ID
        
    Returns:
        Success message
    """
    try:
        from siorf.storage.shared_db import shared_database
        
        db = shared_database()
        user_id = current_user.get("user_id")
        
        result = await db.execute(
            "DELETE FROM saved_filters WHERE filter_id = ? AND user_id = ?",
            (filter_id, user_id)
        )
        
        if result.rowcount == 0:
            raise HTTPException(status_code=404, detail="Filter not found")
        
        return {"message": f"Filter {filter_id} deleted"}
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to delete saved filter: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to delete saved filter. Please check logs.")


@router.get("/findings/filters/{filter_id}/apply")
async def apply_saved_filter(
    filter_id: str,
    limit: int = Query(50, ge=1, le=1000),
    offset: int = Query(0, ge=0),
    x_workspace_id: Optional[str] = Header(None, alias="X-Workspace-Id"),
    current_user: Dict = Depends(require_permission(Permission.FINDINGS_READ)),
    db_dependency=Depends(get_database),
):
    """
    Apply a saved filter to get findings.
    
    Args:
        filter_id: Filter ID
        limit: Maximum number of results
        offset: Offset for pagination
        
    Returns:
        Filtered findings
    """
    try:
        from siorf.storage.shared_db import shared_database
        import json
        
        db = shared_database()
        user_id = current_user.get("user_id")
        
        saved_filter = await db.fetchone(
            "SELECT * FROM saved_filters WHERE filter_id = ? AND user_id = ?",
            (filter_id, user_id)
        )
        
        if not saved_filter:
            raise HTTPException(status_code=404, detail="Filter not found")
        
        filters = json.loads(saved_filter.get("filters", "{}"))
        
        def _joined(key: str) -> Optional[str]:
            value = filters.get(key)
            if isinstance(value, list):
                value = ",".join(str(item) for item in value)
            return str(value) if value else None

        # Every parameter is passed explicitly: omitted ones would arrive as
        # FastAPI Query() objects, not None.
        return await get_all_findings(
            severity=_joined("severity"),
            type=_joined("type"),
            scan_id=filters.get("scan_id") or None,
            status=_joined("status"),
            owner=_joined("owner"),
            sla_policy=_joined("sla_policy"),
            fingerprint=_joined("fingerprint"),
            due_before=filters.get("due_before"),
            due_after=filters.get("due_after"),
            overdue_only=bool(filters.get("overdue_only", False)),
            date_from=filters.get("date_from"),
            date_to=filters.get("date_to"),
            confidence_min=filters.get("confidence_min"),
            confidence_max=filters.get("confidence_max"),
            endpoint_pattern=filters.get("endpoint_pattern"),
            parameter_pattern=filters.get("parameter_pattern"),
            limit=limit,
            offset=offset,
            x_workspace_id=x_workspace_id,
            workspace_id=None,
            current_user=current_user,
            db=db_dependency,
        )

    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to apply saved filter: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to apply saved filter. Please check logs.")


class FindingStatusUpdate(BaseModel):
    """Finding status update model"""
    status: str = Field(
        ...,
        description=(
            "Status: open, in-progress, triaged, accepted-risk, false-positive, fixed, "
            "retest-needed, verified, revoke_recommended"
        ),
    )
    comment: Optional[str] = Field(None, description="Optional comment for status change")
    owner: Optional[str] = Field(None, description="Optional lifecycle owner/user ID")
    due_date: Optional[float] = Field(None, description="Optional due date as epoch seconds")
    sla_policy: Optional[str] = Field(None, description="Optional SLA policy label")
    risk_acceptance_reason: Optional[str] = Field(None, description="Required context when accepting risk")
    false_positive_reason: Optional[str] = Field(None, description="Required context when marking false-positive")
    resolution_summary: Optional[str] = Field(None, description="Resolution or retest summary")
    tags: Optional[List[str]] = Field(None, description="Lifecycle tags")
    revocation_checklist: Optional[List[str]] = Field(
        None,
        description="Required steps when status is revoke_recommended (rotate key, invalidate sessions, etc.)",
    )

class FindingRetestRequest(BaseModel):
    """Request a focused retest for one finding."""
    reason: Optional[str] = Field(None, description="Why this finding is being retested")
    profile: str = Field("quick", description="Retest scan profile")
    start_scan: bool = Field(True, description="Start a new scan when allowed by target policy")
    campaign_id: Optional[str] = Field(
        None, max_length=64,
        description="Campaign authorising the retest scan; defaults to the source scan's campaign",
    )


@router.put("/findings/{scan_id}/{finding_index}/status")
async def update_finding_status(
    scan_id: str,
    finding_index: int,
    status_data: FindingStatusUpdate = Body(...),
    current_user: Dict = Depends(require_permission(Permission.FINDINGS_UPDATE))
):
    """
    Update finding status.
    
    Args:
        scan_id: Scan job ID
        finding_index: Finding index
        status_data: Status update data
        
    Returns:
        Updated finding with status
    """
    if not scan_service:
        raise HTTPException(status_code=503, detail="Scan service not available")
    
    try:
        normalized_status = _normalize_finding_status(status_data.status)
        if normalized_status == "accepted-risk" and not (
            status_data.risk_acceptance_reason or status_data.comment
        ):
            raise HTTPException(status_code=400, detail="accepted-risk requires risk_acceptance_reason or comment")
        if normalized_status == "false-positive" and not (
            status_data.false_positive_reason or status_data.comment
        ):
            raise HTTPException(status_code=400, detail="false-positive requires false_positive_reason or comment")
        if normalized_status == "revoke_recommended" and not (
            status_data.revocation_checklist or status_data.comment or status_data.resolution_summary
        ):
            raise HTTPException(
                status_code=400,
                detail="revoke_recommended requires revocation_checklist, comment, or resolution_summary",
            )        
        # Get finding
        finding = await scan_service.get_finding(scan_id, finding_index, requesting_user=current_user)
        if not finding:
            raise HTTPException(status_code=404, detail="Finding not found")

        finding_id = f"{scan_id}_{finding_index}"
        user_id = current_user.get("user_id")
        now = time.time()
        fingerprint = finding.get("fingerprint") or _finding_fingerprint(finding)

        # Store status in database
        await _record_finding_status(scan_id, finding_index, normalized_status, user_id, status_data.comment, now)

        findings = await scan_service.get_findings(scan_id, limit=10000, offset=0, requesting_user=current_user)
        if 0 <= finding_index < len(findings):
            lifecycle = dict(findings[finding_index].get("lifecycle") or {})
            lifecycle.update({
                "fingerprint": fingerprint,
                "status": normalized_status,
                "last_changed_at": now,
                "last_changed_by": user_id,
            })
            if status_data.owner is not None:
                lifecycle["owner"] = status_data.owner
            if status_data.due_date is not None:
                lifecycle["due_date"] = status_data.due_date
            if status_data.sla_policy is not None:
                lifecycle["sla_policy"] = status_data.sla_policy
            if status_data.risk_acceptance_reason is not None:
                lifecycle["risk_acceptance_reason"] = status_data.risk_acceptance_reason
            elif normalized_status == "accepted-risk" and status_data.comment:
                lifecycle["risk_acceptance_reason"] = status_data.comment
            if status_data.false_positive_reason is not None:
                lifecycle["false_positive_reason"] = status_data.false_positive_reason
            elif normalized_status == "false-positive" and status_data.comment:
                lifecycle["false_positive_reason"] = status_data.comment
            if status_data.resolution_summary is not None:
                lifecycle["resolution_summary"] = status_data.resolution_summary
            if status_data.tags is not None:
                lifecycle["tags"] = sorted({str(tag).strip() for tag in status_data.tags if str(tag).strip()})
            if status_data.revocation_checklist is not None:
                lifecycle["revocation_checklist"] = [
                    str(step).strip() for step in status_data.revocation_checklist if str(step).strip()
                ]
            elif normalized_status == "revoke_recommended" and status_data.comment:
                lifecycle["revocation_checklist"] = [
                    "Rotate or revoke the exposed credential at the provider",
                    "Invalidate active sessions/tokens that used the secret",
                    "Remove the secret from source history where feasible",
                    status_data.comment,
                ]
            if normalized_status == "retest-needed":
                lifecycle["retest_requested_at"] = now
                history = lifecycle.get("retest_history") if isinstance(lifecycle.get("retest_history"), list) else []
                lifecycle["retest_history"] = [
                    *history,
                    {
                        "requested_at": now,
                        "requested_by": user_id,
                        "reason": status_data.resolution_summary or status_data.comment,
                        "profile": "status-update",
                        "scan_id": None,
                        "result": "queued",
                    },
                ]
            findings[finding_index]["status"] = normalized_status
            findings[finding_index]["fingerprint"] = fingerprint
            findings[finding_index]["updated_at"] = now
            findings[finding_index]["lifecycle"] = lifecycle
            findings[finding_index]["proof"] = build_proof(
                findings[finding_index],
                scan_id=scan_id,
                index=finding_index,
                waf_signal=waf_signal_for(findings[finding_index]),
                automated_validation=automated_validation_signal_for(findings[finding_index]),
            )
            await scan_service.replace_findings(scan_id, findings, requesting_user=current_user)
            await _notify_findings_changed("status")

        return {
            "finding_id": finding_id,
            "status": normalized_status,
            "fingerprint": fingerprint,
            "lifecycle": _lifecycle_payload(findings[finding_index]) if 0 <= finding_index < len(findings) else {},
            "updated_at": now,
            "updated_by": user_id,
            "comment": status_data.comment
        }
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to update finding status: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to update finding status. Please check logs.")


@router.post("/findings/{scan_id}/{finding_index}/retest", dependencies=[Depends(require_entitlement("web_scan"))])
async def request_finding_retest(
    scan_id: str,
    finding_index: int,
    request: Optional[FindingRetestRequest] = Body(None),
    current_user: Dict = Depends(require_permission(Permission.SCANS_CREATE)),
    x_workspace_id: Annotated[Optional[str], Header(alias="X-Workspace-Id")] = None,
    db: Any = Depends(get_database),
) -> Dict[str, Any]:
    """Mark a finding for retest and optionally start a focused follow-up scan.

    The follow-up scan passes the same workspace, quota and campaign checks as a new
    scan; a refusal there leaves the finding unchanged.
    """
    if not scan_service:
        raise HTTPException(status_code=503, detail="Scan service not available")
    request = request or FindingRetestRequest()
    if request.start_scan and request.profile not in SCAN_PROFILES:
        raise HTTPException(status_code=422, detail=f"Unknown scan profile '{request.profile}'")

    findings, finding = await _load_findings_for_update(scan_id, finding_index, current_user)
    now = time.time()
    user_id = current_user.get("user_id")

    # Authorize the follow-up scan before anything is written.
    target, config, scoped_ws = "", {}, None
    if request.start_scan:
        original_scan = await scan_service.get_scan(scan_id, requesting_user=current_user)
        target = str(finding.get("endpoint") or (original_scan.target if original_scan else "")).strip()
        config = dict(original_scan.config or {}) if original_scan and isinstance(original_scan.config, dict) else {}
        if request.campaign_id:
            config["campaign_id"] = request.campaign_id
        source_ws = config.get("_workspace_id") or getattr(original_scan, "workspace_id", None)
        config, scoped_ws = await authorize_scan_launch(
            db, current_user, target, config, source_ws or x_workspace_id
        )

    lifecycle = dict(finding.get("lifecycle") or {})
    retest_history = lifecycle.get("retest_history") if isinstance(lifecycle.get("retest_history"), list) else []
    retest_event = {
        "requested_at": now,
        "requested_by": user_id,
        "reason": request.reason,
        "profile": request.profile,
        "scan_id": None,
        "result": "queued",
    }
    lifecycle.update({
        "fingerprint": finding.get("fingerprint") or _finding_fingerprint(finding),
        "status": "retest-needed",
        "retest_requested_at": now,
        "retest_history": [*retest_history, retest_event],
        "last_changed_at": now,
        "last_changed_by": user_id,
        "resolution_summary": request.reason or lifecycle.get("resolution_summary"),
    })
    finding["status"] = "retest-needed"
    finding["lifecycle"] = lifecycle
    finding["proof"] = build_proof(finding, scan_id=scan_id, index=finding_index)
    findings[finding_index] = finding

    if not await scan_service.replace_findings(scan_id, findings, requesting_user=current_user):
        raise HTTPException(status_code=500, detail="Failed to persist retest request")
    await _record_finding_status(scan_id, finding_index, "retest-needed", user_id, request.reason, now)

    retest_scan_id = None
    reused_existing = False
    scan_error = None
    if request.start_scan:
        config.update({
            "profile": request.profile,
            "retest": {
                "source_scan_id": scan_id,
                "source_finding_index": finding_index,
                "fingerprint": lifecycle["fingerprint"],
                "reason": request.reason,
            },
        })
        try:
            new_scan, reused_existing = await scan_service.create_scan(
                target=target,
                config=config,
                requesting_user=current_user,
            )
            retest_scan_id = new_scan.job_id
            if not reused_existing:
                await stamp_workspace(db, scoped_ws, retest_scan_id)
            lifecycle["last_retest_scan_id"] = retest_scan_id
            lifecycle["retest_history"][-1] = {
                **lifecycle["retest_history"][-1],
                "scan_id": retest_scan_id,
                "result": "started",
                "reused_existing": reused_existing,
            }
            finding["lifecycle"] = lifecycle
            finding["updated_at"] = time.time()
            finding["proof"] = build_proof(finding, scan_id=scan_id, index=finding_index)
            findings[finding_index] = finding
            await scan_service.replace_findings(scan_id, findings, requesting_user=current_user)
        except Exception as exc:  # noqa: BLE001
            scan_error = str(exc)
            lifecycle["retest_history"][-1] = {
                **lifecycle["retest_history"][-1],
                "result": "scan-launch-failed",
                "error": scan_error,
            }
            finding["lifecycle"] = lifecycle
            finding["proof"] = build_proof(finding, scan_id=scan_id, index=finding_index)
            findings[finding_index] = finding
            await scan_service.replace_findings(scan_id, findings, requesting_user=current_user)
            logger.info("Finding retest was recorded but scan launch failed: %s", exc)

    await _notify_findings_changed("retest")

    return {
        "status": "retest-needed",
        "finding_id": f"{scan_id}_{finding_index}",
        "fingerprint": lifecycle["fingerprint"],
        "retest_scan_id": retest_scan_id,
        "reused_existing": reused_existing,
        "scan_error": scan_error,
        "requested_at": now,
    }


async def _target_authorizer(url: str) -> bool:
    """Fail-closed authorized-targets check for any live replay fired from the
    findings routes (reclassify). Returns True only when url's host is an active
    authorized target; any error / missing service denies. SSRF + scope backstop
    so a replay never hits an out-of-scope / internal / metadata host."""
    if not scan_service or not str(url).startswith("http"):
        return False
    from siorf.storage.authorized_targets_repository import AuthorizedTargetsRepository

    try:
        await scan_service.orchestrator._ensure_storage()
        repo = AuthorizedTargetsRepository(scan_service.orchestrator.storage)
        ok, _row = await repo.is_authorized(url)
        return bool(ok)
    except Exception as exc:  # noqa: BLE001 - fail closed
        logger.warning("findings target authorizer errored for %s: %s", url, exc)
        return False


@router.post("/findings/{scan_id}/{finding_index}/reclassify")
async def reclassify_finding(
    scan_id: str,
    finding_index: int,
    current_user: Dict = Depends(require_permission(Permission.FINDINGS_UPDATE))
) -> Dict[str, Any]:
    """
    Re-run WAF/rate-limit detection and automated validation for a finding,
    retrying the probe with backoff if evidence shows WAF/rate-limit
    interference, then rebuild `proof` from the refreshed signals. The live
    retry + validation replay are gated by the authorized-targets allow-list
    (fail-closed) so reclassify can never fire at an out-of-scope host.
    """
    if not scan_service:
        raise HTTPException(status_code=503, detail="Scan service not available")

    findings, finding = await _load_findings_for_update(scan_id, finding_index, current_user)
    reclassified = await reclassify_with_retry(
        finding, scan_id=scan_id, index=finding_index, authorizer=_target_authorizer,
    )
    findings[finding_index] = reclassified

    if not await scan_service.replace_findings(scan_id, findings, requesting_user=current_user):
        raise HTTPException(status_code=500, detail="Failed to persist reclassification")
    await _notify_findings_changed("reclassified")

    return {
        "finding_id": f"{scan_id}_{finding_index}",
        "proof": reclassified.get("proof"),
        "reclassified_at": time.time(),
    }


@router.get("/findings/{scan_id}/{finding_index}/status")
async def get_finding_status(
    scan_id: str,
    finding_index: int,
    current_user: Dict = Depends(require_permission(Permission.FINDINGS_READ))
):
    """
    Get finding status and history.
    
    Args:
        scan_id: Scan job ID
        finding_index: Finding index
        
    Returns:
        Finding status and history
    """
    if not scan_service:
        raise HTTPException(status_code=503, detail="Scan service not available")
    
    try:
        from siorf.storage.shared_db import shared_database
        import json
        
        finding_id = f"{scan_id}_{finding_index}"

        # Get finding
        finding = await scan_service.get_finding(scan_id, finding_index, requesting_user=current_user)
        if not finding:
            raise HTTPException(status_code=404, detail="Finding not found")

        db = shared_database()

        # Get current status
        status_record = await db.fetchone(
            "SELECT * FROM finding_statuses WHERE finding_id = ?",
            (finding_id,)
        )
        
        # Get status history
        history = await db.fetchall(
            """
            SELECT * FROM finding_status_history
            WHERE finding_id = ?
            ORDER BY changed_at DESC
            """,
            (finding_id,)
        )
        
        history_list = []
        for h in history:
            history_list.append({
                "status": h.get("status"),
                "comment": h.get("comment"),
                "changed_by": h.get("changed_by"),
                "changed_at": h.get("changed_at")
            })
        
        lifecycle = _lifecycle_payload(finding)
        current_status = status_record.get("status") if status_record else lifecycle["status"]
        lifecycle["status"] = current_status

        return {
            "finding_id": finding_id,
            "fingerprint": lifecycle["fingerprint"],
            "current_status": current_status,
            "status_updated_at": status_record.get("updated_at") if status_record else None,
            "status_updated_by": status_record.get("updated_by") if status_record else None,
            "lifecycle": lifecycle,
            "history": history_list
        }
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to get finding status: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to get finding status. Please check logs.")


class BulkDeleteRequest(BaseModel):
    """Bulk delete request model"""
    finding_ids: List[str] = Field(..., description="List of finding IDs to delete")


class BulkUpdateRequest(BaseModel):
    """Bulk update request model"""
    finding_ids: List[str] = Field(..., description="List of finding IDs to update")
    updates: Dict = Field(..., description="Fields to update: status and/or severity")


# Statuses without a justification or proof gate. The others go through the
# single-finding status / verify routes, which enforce one.
BULK_UPDATE_STATUSES = {"open", "in-progress", "triaged", "fixed"}
BULK_UPDATE_SEVERITIES = {"critical", "high", "medium", "low", "info"}


def _validate_bulk_updates(raw: Dict[str, Any]) -> Dict[str, str]:
    """Allow-list a bulk update; 400 for anything else so nothing is silently written or dropped."""
    unknown = sorted(str(key) for key in set(raw) - {"status", "severity"})
    if unknown or not raw:
        detail = f"Bulk update cannot set: {', '.join(unknown)}." if unknown else "No updates given."
        raise HTTPException(status_code=400, detail=f"{detail} Allowed fields: severity, status.")
    updates: Dict[str, str] = {}
    if "status" in raw:
        status = _normalize_finding_status(raw["status"])
        if status not in BULK_UPDATE_STATUSES:
            raise HTTPException(
                status_code=400,
                detail=(
                    f"Status '{status}' cannot be set in bulk; use the single-finding action, which requires "
                    f"a justification or proof. Bulk statuses: {sorted(BULK_UPDATE_STATUSES)}"
                ),
            )
        updates["status"] = status
    if "severity" in raw:
        severity = str(raw["severity"]).strip().lower()
        if severity not in BULK_UPDATE_SEVERITIES:
            raise HTTPException(status_code=400, detail=f"Invalid severity. Valid: {sorted(BULK_UPDATE_SEVERITIES)}")
        updates["severity"] = severity
    return updates



@router.post("/findings/bulk/delete", status_code=200)
async def bulk_delete_findings(
    request: BulkDeleteRequest = Body(...),
    current_user: Dict = Depends(require_permission(Permission.FINDINGS_DELETE))
):
    """
    Bulk delete findings.
    
    Args:
        request: Bulk delete request
        
    Returns:
        Deletion results
    """
    try:
        from siorf.storage.shared_db import shared_database
        
        db = shared_database()
        deleted_count = 0
        errors = []
        
        def _position(value: str) -> int:
            tail = value.rsplit("_", 1)[-1]
            return int(tail) if tail.isdigit() else -1

        # Highest index first: removing a row shifts every later index.
        for finding_id in sorted(set(request.finding_ids), key=_position, reverse=True):
            try:
                # Parse finding_id (format: scan_id_index)
                parts = finding_id.rsplit("_", 1)
                if len(parts) == 2 and parts[1].isdigit():
                    scan_id = parts[0]
                    finding_index = int(parts[1])
                    
                    findings = await scan_service.get_findings(scan_id, limit=10000, offset=0, requesting_user=current_user)
                    if finding_index < len(findings):
                        findings.pop(finding_index)
                        if await scan_service.replace_findings(scan_id, findings, requesting_user=current_user):
                            deleted_count += 1
                        else:
                            errors.append(f"Finding {finding_id} could not be persisted")
                    else:
                        errors.append(f"Finding {finding_id} not found")
                else:
                    errors.append(f"Invalid finding ID format: {finding_id}")
            except Exception as e:
                errors.append(f"Error deleting {finding_id}: {str(e)}")
        
        if deleted_count:
            await _notify_findings_changed("deleted")

        return {
            "deleted_count": deleted_count,
            "total_requested": len(request.finding_ids),
            "errors": errors
        }
        
    except Exception as e:
        logger.error(f"Failed to bulk delete findings: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to bulk delete findings. Please check logs.")


@router.post("/findings/bulk/update", status_code=200)
async def bulk_update_findings(
    request: BulkUpdateRequest = Body(...),
    current_user: Dict = Depends(require_permission(Permission.FINDINGS_UPDATE))
):
    """
    Bulk update findings.
    
    Args:
        request: Bulk update request
        
    Returns:
        Update results
    """
    updates = _validate_bulk_updates(request.updates)
    try:
        updated_count = 0
        errors = []

        for finding_id in request.finding_ids:
            try:
                # Parse finding_id
                parts = finding_id.rsplit("_", 1)
                if len(parts) == 2 and parts[1].isdigit():
                    scan_id = parts[0]
                    finding_index = int(parts[1])
                    
                    findings = await scan_service.get_findings(scan_id, limit=10000, offset=0, requesting_user=current_user)
                    if finding_index < len(findings):
                        finding = findings[finding_index]
                        now = time.time()
                        finding.update(updates)
                        finding["updated_at"] = now
                        if "status" in updates:
                            finding["lifecycle"] = {
                                **(finding.get("lifecycle") or {}),
                                "status": updates["status"],
                                "last_changed_at": now,
                                "last_changed_by": current_user.get("user_id"),
                            }
                        finding["proof"] = build_proof(
                            finding,
                            scan_id=scan_id,
                            index=finding_index,
                            waf_signal=waf_signal_for(finding),
                            automated_validation=automated_validation_signal_for(finding),
                        )
                        if await scan_service.replace_findings(scan_id, findings, requesting_user=current_user):
                            if "status" in updates:
                                await _record_finding_status(
                                    scan_id, finding_index, updates["status"],
                                    current_user.get("user_id"), None, now,
                                )
                            updated_count += 1
                        else:
                            errors.append(f"Finding {finding_id} could not be persisted")
                    else:
                        errors.append(f"Finding {finding_id} not found")
                else:
                    errors.append(f"Invalid finding ID format: {finding_id}")
            except Exception as e:
                errors.append(f"Error updating {finding_id}: {str(e)}")
        
        if updated_count:
            await _notify_findings_changed("updated")

        return {
            "updated_count": updated_count,
            "total_requested": len(request.finding_ids),
            "errors": errors
        }
        
    except Exception as e:
        logger.error(f"Failed to bulk update findings: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to bulk update findings. Please check logs.")


class FindingAssignment(BaseModel):
    """Finding assignment model"""
    assigned_to: str = Field(..., description="User ID to assign finding to")
    comment: Optional[str] = Field(None, description="Optional assignment comment")


@router.post("/findings/{scan_id}/{finding_index}/assign")
async def assign_finding(
    scan_id: str,
    finding_index: int,
    assignment: FindingAssignment = Body(...),
    current_user: Dict = Depends(require_permission(Permission.FINDINGS_UPDATE))
):
    """
    Assign finding to a user.
    
    Args:
        scan_id: Scan job ID
        finding_index: Finding index
        assignment: Assignment data
        
    Returns:
        Assignment details
    """
    if not scan_service:
        raise HTTPException(status_code=503, detail="Scan service not available")
    
    try:
        from siorf.storage.shared_db import shared_database
        
        # Get finding
        finding = await scan_service.get_finding(scan_id, finding_index, requesting_user=current_user)
        if not finding:
            raise HTTPException(status_code=404, detail="Finding not found")

        finding_id = f"{scan_id}_{finding_index}"
        assigned_by = current_user.get("user_id")
        
        # Verify assigned_to user exists
        db = shared_database()
        assigned_user = await db.get_user(assignment.assigned_to)
        if not assigned_user:
            raise HTTPException(status_code=404, detail=f"User {assignment.assigned_to} not found")
        
        # Check if assignment exists
        existing = await db.fetchone(
            "SELECT * FROM finding_assignments WHERE finding_id = ?",
            (finding_id,)
        )
        
        if existing:
            # Update existing assignment
            await db.execute(
                """
                UPDATE finding_assignments SET
                    assigned_to = ?,
                    assigned_by = ?
                WHERE finding_id = ?
                """,
                (assignment.assigned_to, assigned_by, finding_id)
            )
        else:
            # Create new assignment. Two schemas exist: the Alembic one (003)
            # keys on finding_id and requires scan_id; the bootstrap SQLite
            # one requires assignment_id and has no scan_id column.
            now = time.time()
            try:
                await db.execute(
                    """
                    INSERT INTO finding_assignments (
                        finding_id, scan_id, assigned_to, assigned_by, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (finding_id, scan_id, assignment.assigned_to, assigned_by, now, now)
                )
            except Exception as schema_exc:
                if "scan_id" not in str(schema_exc) and "updated_at" not in str(schema_exc):
                    raise
                await db.execute(
                    """
                    INSERT INTO finding_assignments (
                        assignment_id, finding_id, assigned_to, assigned_by, created_at
                    ) VALUES (?, ?, ?, ?, ?)
                    """,
                    (str(uuid.uuid4()), finding_id, assignment.assigned_to, assigned_by, now)
                )

        # Log assignment history (optional - table may not exist)
        try:
            await db.execute(
                """
                INSERT INTO finding_assignment_history (
                    finding_id, assigned_to, assigned_by, comment, changed_at
                ) VALUES (?, ?, ?, ?, ?)
                """,
                (finding_id, assignment.assigned_to, assigned_by, assignment.comment or "", time.time())
            )
        except Exception as e:
            # History table may not exist - non-critical
            logger.debug(f"Assignment history logging failed (non-critical): {e}")

        await _notify_findings_changed("assigned")

        return {
            "finding_id": finding_id,
            "assigned_to": assignment.assigned_to,
            "assigned_by": assigned_by,
            "assigned_at": time.time(),
            "comment": assignment.comment
        }
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to assign finding: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to assign finding. Please check logs.")


@router.get("/findings/assigned")
async def get_assigned_findings(
    assigned_to: Optional[str] = Query(None, description="Filter by assigned user (defaults to current user)"),
    limit: int = Query(50, ge=1, le=1000),
    offset: int = Query(0, ge=0),
    current_user: Dict = Depends(require_permission(Permission.FINDINGS_READ))
):
    """
    Get findings assigned to a user.
    
    Args:
        assigned_to: User ID (defaults to current user)
        limit: Maximum number of results
        offset: Offset for pagination
        
    Returns:
        List of assigned findings
    """
    if not scan_service:
        raise HTTPException(status_code=503, detail="Scan service not available")
    
    try:
        from siorf.storage.shared_db import shared_database
        
        user_id = assigned_to or current_user.get("user_id")
        
        db = shared_database()
        
        # Get assignments
        assignments = await db.fetchall(
            "SELECT * FROM finding_assignments WHERE assigned_to = ? LIMIT ? OFFSET ?",
            (user_id, limit, offset)
        )
        
        # Get findings
        results = []
        for assignment in assignments:
            finding_id = assignment.get("finding_id")
            scan_id = assignment.get("scan_id") or str(finding_id).rsplit("_", 1)[0]
            
            # Parse finding index
            if "_" in finding_id:
                parts = finding_id.rsplit("_", 1)
                if len(parts) == 2 and parts[1].isdigit():
                    finding_index = int(parts[1])
                    finding = await scan_service.get_finding(scan_id, finding_index, requesting_user=current_user)

                    if finding:
                        lifecycle = _lifecycle_payload(finding)
                        results.append({
                            "finding_id": finding_id,
                            "fingerprint": lifecycle["fingerprint"],
                            "vulnerability": finding.get("vulnerability", finding.get("type", "unknown")),
                            "endpoint": finding.get("endpoint", ""),
                            "parameter": finding.get("parameter"),
                            "payload": finding.get("payload"),
                            "confidence": finding.get("confidence", 0.0),
                            "severity": finding.get("severity", "medium"),
                            "method": finding.get("method", "GET"),
                            "assigned_to": user_id,
                            "assigned_at": assignment.get("created_at"),
                            "status": lifecycle.get("status", finding.get("status", "open")),
                            "lifecycle": lifecycle,
                            "due_date": lifecycle.get("due_date"),
                            "sla_policy": lifecycle.get("sla_policy"),
                            "timestamp": finding.get("timestamp"),
                            "evidence": finding.get("evidence"),
                            "poc_verified": finding.get("poc_verified"),
                            "exploit_validation": finding.get("exploit_validation") if isinstance(finding.get("exploit_validation"), dict) else None,
                        })
        
        return results
        
    except Exception as e:
        logger.error(f"Failed to get assigned findings: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to get assigned findings. Please check logs.")


@router.delete("/findings/{scan_id}/{finding_index}/assign")
async def unassign_finding(
    scan_id: str,
    finding_index: int,
    current_user: Dict = Depends(require_permission(Permission.FINDINGS_UPDATE))
):
    """
    Unassign finding.
    
    Args:
        scan_id: Scan job ID
        finding_index: Finding index
        
    Returns:
        Success message
    """
    if not scan_service:
        raise HTTPException(status_code=503, detail="Scan service not available")
    
    try:
        from siorf.storage.shared_db import shared_database
        
        finding_id = f"{scan_id}_{finding_index}"
        await _require_finding(scan_id, finding_index, current_user)

        db = shared_database()

        result = await db.execute(
            "DELETE FROM finding_assignments WHERE finding_id = ?",
            (finding_id,)
        )
        
        if result.rowcount == 0:
            raise HTTPException(status_code=404, detail="Assignment not found")
        
        await _notify_findings_changed("unassigned")
        return {"message": f"Finding {finding_id} unassigned"}
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to unassign finding: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to unassign finding. Please check logs.")


def _export_csv(findings: List[Dict]) -> StreamingResponse:
    """Export findings to CSV format."""
    def generate():
        output = StringIO()
        writer = csv.writer(output)
        
        # Write header
        headers = [
            "Finding ID", "Scan ID", "Vulnerability", "Endpoint", "Parameter",
            "Payload", "Method", "Severity", "Confidence", "Timestamp",
            "Evidence", "Metrics"
        ]
        writer.writerow(headers)
        yield output.getvalue()
        output.seek(0)
        output.truncate(0)
        
        # Write data rows
        for f in findings:
            row = [
                f.get("finding_id", ""),
                f.get("scan_id", ""),
                f.get("vulnerability", f.get("type", "unknown")),
                f.get("endpoint", ""),
                f.get("parameter", ""),
                f.get("payload", ""),
                f.get("method", "GET"),
                f.get("severity", "medium"),
                f.get("confidence", 0.0),
                datetime.fromtimestamp(f.get("timestamp", 0)).isoformat() if f.get("timestamp") else "",
                json.dumps(f.get("evidence", {})) if f.get("evidence") else "",
                json.dumps(f.get("metrics", {})) if f.get("metrics") else ""
            ]
            writer.writerow(row)
            yield output.getvalue()
            output.seek(0)
            output.truncate(0)
    
    return StreamingResponse(
        generate(),
        media_type="text/csv",
        headers={
            "Content-Disposition": f"attachment; filename=findings_export_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
        }
    )


def _export_json(findings: List[Dict]) -> StreamingResponse:
    """Export findings to JSON format."""
    def generate():
        yield json.dumps(findings, indent=2, default=str)
    
    return StreamingResponse(
        generate(),
        media_type="application/json",
        headers={
            "Content-Disposition": f"attachment; filename=findings_export_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        }
    )


async def _export_excel(findings: List[Dict]) -> StreamingResponse:
    """Export findings to Excel format."""
    try:
        import openpyxl
        from openpyxl.styles import Font, PatternFill, Alignment
        from io import BytesIO
    except ImportError:
        raise HTTPException(
            status_code=500,
            detail="openpyxl is required for Excel export. Install it with: pip install openpyxl"
        )
    
    # Create workbook
    wb = openpyxl.Workbook()
    
    # Remove default sheet
    wb.remove(wb.active)
    
    # Create Findings sheet
    ws_findings = wb.create_sheet("Findings")
    
    # Headers with styling
    headers = [
        "Finding ID", "Scan ID", "Vulnerability", "Endpoint", "Parameter",
        "Payload", "Method", "Severity", "Confidence", "Timestamp"
    ]
    
    header_fill = PatternFill(start_color="366092", end_color="366092", fill_type="solid")
    header_font = Font(bold=True, color="FFFFFF")
    
    for col, header in enumerate(headers, 1):
        cell = ws_findings.cell(row=1, column=col, value=header)
        cell.fill = header_fill
        cell.font = header_font
        cell.alignment = Alignment(horizontal="center")
    
    # Write data
    for row_idx, f in enumerate(findings, 2):
        ws_findings.cell(row=row_idx, column=1, value=f.get("finding_id", ""))
        ws_findings.cell(row=row_idx, column=2, value=f.get("scan_id", ""))
        ws_findings.cell(row=row_idx, column=3, value=f.get("vulnerability", f.get("type", "unknown")))
        ws_findings.cell(row=row_idx, column=4, value=f.get("endpoint", ""))
        ws_findings.cell(row=row_idx, column=5, value=f.get("parameter", ""))
        ws_findings.cell(row=row_idx, column=6, value=f.get("payload", ""))
        ws_findings.cell(row=row_idx, column=7, value=f.get("method", "GET"))
        ws_findings.cell(row=row_idx, column=8, value=f.get("severity", "medium"))
        ws_findings.cell(row=row_idx, column=9, value=f.get("confidence", 0.0))
        
        # Format timestamp
        if f.get("timestamp"):
            timestamp = datetime.fromtimestamp(f.get("timestamp"))
            ws_findings.cell(row=row_idx, column=10, value=timestamp.strftime("%Y-%m-%d %H:%M:%S"))
        
        # Color code severity
        severity = f.get("severity", "medium").lower()
        if severity == "high":
            fill = PatternFill(start_color="FF0000", end_color="FF0000", fill_type="solid")
        elif severity == "medium":
            fill = PatternFill(start_color="FFA500", end_color="FFA500", fill_type="solid")
        else:
            fill = PatternFill(start_color="FFFF00", end_color="FFFF00", fill_type="solid")
        ws_findings.cell(row=row_idx, column=8).fill = fill
    
    # Auto-adjust column widths
    for column in ws_findings.columns:
        max_length = 0
        column_letter = column[0].column_letter
        for cell in column:
            try:
                if len(str(cell.value)) > max_length:
                    max_length = len(str(cell.value))
            except:
                pass
        adjusted_width = min(max_length + 2, 50)
        ws_findings.column_dimensions[column_letter].width = adjusted_width
    
    # Create Summary sheet
    ws_summary = wb.create_sheet("Summary")
    ws_summary.cell(row=1, column=1, value="Total Findings").font = Font(bold=True)
    ws_summary.cell(row=1, column=2, value=len(findings))
    
    # Severity breakdown
    severity_counts = {}
    for f in findings:
        sev = f.get("severity", "medium")
        severity_counts[sev] = severity_counts.get(sev, 0) + 1
    
    ws_summary.cell(row=3, column=1, value="Severity Breakdown").font = Font(bold=True)
    row = 4
    for severity, count in severity_counts.items():
        ws_summary.cell(row=row, column=1, value=severity.capitalize())
        ws_summary.cell(row=row, column=2, value=count)
        row += 1
    
    # Vulnerability type breakdown
    vuln_counts = {}
    for f in findings:
        vuln = f.get("vulnerability", f.get("type", "unknown"))
        vuln_counts[vuln] = vuln_counts.get(vuln, 0) + 1
    
    ws_summary.cell(row=row+1, column=1, value="Vulnerability Types").font = Font(bold=True)
    row += 2
    for vuln, count in sorted(vuln_counts.items(), key=lambda x: x[1], reverse=True)[:10]:
        ws_summary.cell(row=row, column=1, value=vuln)
        ws_summary.cell(row=row, column=2, value=count)
        row += 1
    
    # Save to BytesIO
    output = BytesIO()
    wb.save(output)
    output.seek(0)
    
    return StreamingResponse(
        output,
        media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={
            "Content-Disposition": f"attachment; filename=findings_export_{datetime.now().strftime('%Y%m%d_%H%M%S')}.xlsx"
        }
    )


# ============================================================================
# Advanced Findings Management
# ============================================================================

async def _visible_links(finding_id: str, current_user: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Explicit links touching this finding, limited to targets the caller can see."""
    from siorf.storage.shared_db import shared_database

    rows = await shared_database().fetchall(
        "SELECT link_id, finding_id, related_finding_id, created_at FROM finding_links "
        "WHERE finding_id = ? OR related_finding_id = ? ORDER BY created_at DESC",
        (finding_id, finding_id),
    )
    links: List[Dict[str, Any]] = []
    for row in rows:
        other = row["related_finding_id"] if row["finding_id"] == finding_id else row["finding_id"]
        other_scan, _, other_index = str(other).rpartition("_")
        if not other_scan or not other_index.isdigit():
            continue
        target = await scan_service.get_finding(other_scan, int(other_index), requesting_user=current_user)
        if not target:
            continue
        links.append({
            "link_id": row["link_id"],
            "finding_id": other,
            "scan_id": other_scan,
            "finding_index": int(other_index),
            "vulnerability": target.get("vulnerability", target.get("type", "unknown")),
            "severity": target.get("severity", "medium"),
            "endpoint": target.get("endpoint", ""),
            "created_at": row["created_at"],
        })
    return links


@router.get("/findings/{scan_id}/{finding_index}/related")
async def get_related_findings(
    scan_id: str,
    finding_index: int,
    current_user: Dict = Depends(require_permission(Permission.FINDINGS_READ))
) -> Dict[str, Any]:
    """
    Get related findings.
    
    Args:
        scan_id: Scan job ID
        finding_index: Finding index
        
    Returns:
        List of related findings
    """
    if not scan_service:
        raise HTTPException(status_code=503, detail="Scan service not available")
    
    try:
        finding = await scan_service.get_finding(scan_id, finding_index, requesting_user=current_user)
        if not finding:
            raise HTTPException(status_code=404, detail="Finding not found")

        # Find related findings (same endpoint, similar vulnerability type, etc.)
        all_findings = await scan_service.get_findings(scan_id, limit=10000, offset=0, requesting_user=current_user)

        related = []
        finding_endpoint = finding.get("endpoint", "")
        finding_vuln = finding.get("vulnerability", finding.get("type", ""))

        for index, f in enumerate(all_findings):
            if index == finding_index:
                continue

            # Same endpoint or similar vulnerability
            if (f.get("endpoint") == finding_endpoint or
                f.get("vulnerability", f.get("type", "")) == finding_vuln):
                related.append({
                    **f,
                    "scan_id": scan_id,
                    "finding_index": index,
                    "finding_id": f"{scan_id}_{index}",
                })

        finding_id = f"{scan_id}_{finding_index}"
        return {
            "finding_id": finding_id,
            "related_findings": related,
            "count": len(related),
            "links": await _visible_links(finding_id, current_user),
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to get related findings: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/findings/{scan_id}/{finding_index}/link")
async def link_findings(
    scan_id: str,
    finding_index: int,
    related_scan_id: str = Body(..., embed=True),
    related_finding_index: int = Body(..., embed=True),
    current_user: Dict = Depends(require_permission(Permission.FINDINGS_UPDATE))
) -> Dict[str, Any]:
    """
    Link two findings.
    
    Args:
        scan_id: Scan job ID
        finding_index: Finding index
        related_scan_id: Related scan ID
        related_finding_index: Related finding index
        
    Returns:
        Success message
    """
    if not scan_service:
        raise HTTPException(status_code=503, detail="Scan service not available")
    
    try:
        from siorf.storage.shared_db import shared_database
        
        finding_id = f"{scan_id}_{finding_index}"
        related_id = f"{related_scan_id}_{related_finding_index}"
        link_id = str(uuid.uuid4())
        if related_id == finding_id:
            raise HTTPException(status_code=400, detail="A finding cannot be linked to itself")
        await _require_finding(scan_id, finding_index, current_user)
        await _require_finding(related_scan_id, related_finding_index, current_user)

        db = shared_database()
        
        # Create link
        await db.execute(
            """
            INSERT INTO finding_links (link_id, finding_id, related_finding_id, created_at)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(finding_id, related_finding_id) DO NOTHING
            """,
            (link_id, finding_id, related_id, time.time())
        )
        
        row = await db.fetchone(
            "SELECT link_id FROM finding_links WHERE finding_id = ? AND related_finding_id = ?",
            (finding_id, related_id),
        )
        await _notify_findings_changed("linked")
        return {
            "status": "success",
            "link_id": row["link_id"] if row else link_id,
            "finding_id": finding_id,
            "related_finding_id": related_id,
            "message": "Findings linked"
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to link findings: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


@router.delete("/findings/{scan_id}/{finding_index}/link/{link_id}")
async def unlink_findings(
    scan_id: str,
    finding_index: int,
    link_id: str,
    current_user: Dict = Depends(require_permission(Permission.FINDINGS_UPDATE))
) -> Dict[str, Any]:
    """
    Unlink findings.
    
    Args:
        scan_id: Scan job ID
        finding_index: Finding index
        link_id: Link ID
        
    Returns:
        Success message
    """
    if not scan_service:
        raise HTTPException(status_code=503, detail="Scan service not available")
    
    try:
        from siorf.storage.shared_db import shared_database
        
        finding_id = f"{scan_id}_{finding_index}"
        await _require_finding(scan_id, finding_index, current_user)
        db = shared_database()

        result = await db.execute(
            "DELETE FROM finding_links WHERE link_id = ? AND (finding_id = ? OR related_finding_id = ?)",
            (link_id, finding_id, finding_id)
        )
        if result is not None and result.rowcount == 0:
            raise HTTPException(status_code=404, detail="Link not found")
        await _notify_findings_changed("unlinked")
        
        return {"status": "success", "message": "Findings unlinked"}
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to unlink findings: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/findings/{scan_id}/{finding_index}/verify", dependencies=[Depends(require_entitlement("finding_verify", charge=False))])
async def verify_finding(
    scan_id: str,
    finding_index: int,
    verified: bool = Body(..., embed=True),
    notes: Optional[str] = Body(None, embed=True),
    current_user: Dict = Depends(require_permission(Permission.FINDINGS_UPDATE))
) -> Dict[str, Any]:
    """
    Verify a finding.
    
    Args:
        scan_id: Scan job ID
        finding_index: Finding index
        verified: Whether finding is verified
        notes: Verification notes
        
    Returns:
        Verification status
    """
    if not scan_service:
        raise HTTPException(status_code=503, detail="Scan service not available")

    try:
        now = time.time()
        user_id = current_user.get("user_id", "unknown")
        status = "verified" if verified else "false-positive"
        findings, finding = await _load_findings_for_update(scan_id, finding_index, current_user)

        verification_method = "manual_attestation"
        if verified:
            has_automated_proof = _has_automated_evidence(finding)
            if not has_automated_proof and not (notes and notes.strip()):
                if assess_transport(finding):
                    raise HTTPException(
                        status_code=400,
                        detail="The captured transport evidence is insufficient. Add notes explaining what you personally observed.",
                    )
                raise HTTPException(
                    status_code=400,
                    detail=(
                        "This finding has no automated proof (no captured response, "
                        f"verification_error={finding.get('verification_error')!r}, "
                        "exploit_validation not confirmed). Verifying it requires a non-empty "
                        "'notes' justification explaining how you personally confirmed it."
                    ),
                )
            verification_method = "automated_confirmed" if has_automated_proof else "manual_attestation_no_automated_proof"

        lifecycle = dict(finding.get("lifecycle") or {})
        lifecycle.update({
            "fingerprint": finding.get("fingerprint") or _finding_fingerprint(finding),
            "status": status,
            "last_changed_at": now,
            "last_changed_by": user_id,
        })
        if not verified and notes:
            lifecycle["false_positive_reason"] = notes
            lifecycle["resolution_summary"] = notes
        finding.update({
            "verified": verified,
            "verification_notes": notes,
            "verified_by": user_id,
            "verified_at": now,
            "status": status,
            "verification_method": verification_method if verified else None,
            "lifecycle": lifecycle,
        })
        finding["proof"] = build_proof(finding, scan_id=scan_id, index=finding_index)
        findings[finding_index] = finding
        if not await scan_service.replace_findings(scan_id, findings, requesting_user=current_user):
            raise HTTPException(status_code=500, detail="Failed to persist verification")
        await _record_finding_status(scan_id, finding_index, status, user_id, notes, now)
        await _notify_findings_changed("verified")

        return {
            "status": "success",
            "finding_id": f"{scan_id}_{finding_index}",
            "verified": verified,
            "finding_status": status,
            "verified_at": now,
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to verify finding: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/findings/{scan_id}/{finding_index}/verification")
async def get_verification_status(
    scan_id: str,
    finding_index: int,
    current_user: Dict = Depends(require_permission(Permission.FINDINGS_READ))
) -> Dict[str, Any]:
    """
    Get verification status.
    
    Args:
        scan_id: Scan job ID
        finding_index: Finding index
        
    Returns:
        Verification status
    """
    if not scan_service:
        raise HTTPException(status_code=503, detail="Scan service not available")
    
    try:
        finding = await scan_service.get_finding(scan_id, finding_index, requesting_user=current_user)
        if not finding:
            raise HTTPException(status_code=404, detail="Finding not found")

        return {
            "finding_id": f"{scan_id}_{finding_index}",
            "verified": finding.get("verified", False),
            "verification_notes": finding.get("verification_notes"),
            "verified_by": finding.get("verified_by"),
            "verified_at": finding.get("verified_at")
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to get verification status: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/findings/{scan_id}/{finding_index}/remediation")
async def add_remediation(
    scan_id: str,
    finding_index: int,
    remediation: Dict[str, Any] = Body(...),
    current_user: Dict = Depends(require_permission(Permission.FINDINGS_UPDATE))
) -> Dict[str, Any]:
    """
    Add remediation for a finding.
    
    Args:
        scan_id: Scan job ID
        finding_index: Finding index
        remediation: Remediation data (description, steps, etc.)
        
    Returns:
        Remediation ID
    """
    if not scan_service:
        raise HTTPException(status_code=503, detail="Scan service not available")
    
    try:
        from siorf.storage.shared_db import shared_database
        
        finding_id = f"{scan_id}_{finding_index}"
        remediation_id = str(uuid.uuid4())
        await _require_finding(scan_id, finding_index, current_user)

        db = shared_database()
        now = time.time()

        await db.execute(
            """
            INSERT INTO finding_remediations (
                remediation_id, finding_id, description, steps, created_by, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                remediation_id,
                finding_id,
                remediation.get("description", ""),
                json.dumps(remediation.get("steps", [])),
                current_user.get("user_id", "unknown"),
                now,
                now
            )
        )
        await _notify_findings_changed("remediation")

        return {
            "status": "success",
            "remediation_id": remediation_id,
            "finding_id": finding_id
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to add remediation: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/findings/{scan_id}/{finding_index}/remediation")
async def get_remediation(
    scan_id: str,
    finding_index: int,
    current_user: Dict = Depends(require_permission(Permission.FINDINGS_READ))
) -> Dict[str, Any]:
    """
    Get remediation for a finding.
    
    Args:
        scan_id: Scan job ID
        finding_index: Finding index
        
    Returns:
        Remediation data
    """
    if not scan_service:
        raise HTTPException(status_code=503, detail="Scan service not available")
    
    try:
        from siorf.storage.shared_db import shared_database
        
        finding_id = f"{scan_id}_{finding_index}"
        await _require_finding(scan_id, finding_index, current_user)
        db = shared_database()

        rows = await db.fetchall(
            """
            SELECT * FROM finding_remediations
            WHERE finding_id = ?
            ORDER BY created_at DESC
            """,
            (finding_id,)
        )
        
        remediations = []
        for row in rows:
            remediations.append({
                "remediation_id": row["remediation_id"],
                "description": row["description"],
                "steps": json.loads(row["steps"]) if row["steps"] else [],
                "created_by": row["created_by"],
                "created_at": row["created_at"],
                "updated_at": row["updated_at"]
            })

        return {
            "finding_id": finding_id,
            "remediations": remediations,
            "count": len(remediations)
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to get remediation: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


@router.put("/findings/{scan_id}/{finding_index}/remediation/{remediation_id}")
async def update_remediation(
    scan_id: str,
    finding_index: int,
    remediation_id: str,
    remediation: Dict[str, Any] = Body(...),
    current_user: Dict = Depends(require_permission(Permission.FINDINGS_UPDATE))
) -> Dict[str, Any]:
    """
    Update remediation.
    
    Args:
        scan_id: Scan job ID
        finding_index: Finding index
        remediation_id: Remediation ID
        remediation: Updated remediation data
        
    Returns:
        Success message
    """
    if not scan_service:
        raise HTTPException(status_code=503, detail="Scan service not available")
    
    try:
        from siorf.storage.shared_db import shared_database
        
        finding_id = f"{scan_id}_{finding_index}"
        await _require_finding(scan_id, finding_index, current_user)
        db = shared_database()

        result = await db.execute(
            """
            UPDATE finding_remediations
            SET description = ?, steps = ?, updated_at = ?
            WHERE remediation_id = ? AND finding_id = ?
            """,
            (
                remediation.get("description", ""),
                json.dumps(remediation.get("steps", [])),
                time.time(),
                remediation_id,
                finding_id
            )
        )
        
        if result is not None and result.rowcount == 0:
            raise HTTPException(status_code=404, detail="Remediation not found")
        await _notify_findings_changed("remediation")
        return {
            "status": "success",
            "remediation_id": remediation_id,
            "message": "Remediation updated"
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to update remediation: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))
