"""
Analytics Router - Dashboard statistics and analytics endpoints
"""

from typing import Optional, List, Dict, Any
from fastapi import APIRouter, HTTPException, Query, Depends, Response
import time
from siorf.api.models import ErrorResponse
from siorf.api.services.scan_service import ScanService
from siorf.api.services.risk_scorer import coerce_number, get_risk_scorer
from siorf.api.auth.dependencies import require_permission
from siorf.api.auth.rbac import Permission
from siorf.utils.logger import Logger

router = APIRouter(prefix="/api/v1/analytics", tags=["analytics"])
logger = Logger.get_logger(__name__)

# Global scan service (will be injected)
scan_service: Optional[ScanService] = None


def set_scan_service(service: ScanService):
    """Set scan service instance."""
    global scan_service
    scan_service = service


def _scan_attr(scan: Any, key: str, default: Any = None) -> Any:
    if isinstance(scan, dict):
        return scan.get(key, default)
    return getattr(scan, key, default)


def _scan_state_value(scan: Any) -> str:
    state = _scan_attr(scan, "state")
    if hasattr(state, "value"):
        return str(state.value)
    if state is not None:
        return str(state)
    status = _scan_attr(scan, "status")
    return str(status or "unknown")


def _severity(finding: Dict[str, Any]) -> str:
    return str(finding.get("severity") or "medium").lower()


def _is_resolved(finding: Dict[str, Any]) -> bool:
    lifecycle = finding.get("lifecycle") if isinstance(finding.get("lifecycle"), dict) else {}
    status = str(finding.get("status") or lifecycle.get("status") or "open").lower().replace("_", "-")
    return status in {"fixed", "false-positive"}


@router.get("/dashboard")
async def get_dashboard_stats(
    current_user: Dict = Depends(require_permission(Permission.FINDINGS_READ))
):
    """
    Get dashboard statistics.
    
    Returns:
        Dashboard statistics including:
        - Total scans count
        - Active scans count
        - Total findings by severity
        - Vulnerability type distribution
        - Recent activity
        - Top vulnerable endpoints
    """
    if not scan_service:
        raise HTTPException(status_code=503, detail="Scan service not available")
    
    try:
        # Get all scans
        all_scans, _ = await scan_service.list_scans(limit=10000, offset=0, requesting_user=current_user)
        
        # Calculate statistics
        total_scans = len(all_scans)
        active_scans = len([s for s in all_scans if _scan_state_value(s) == "running"])
        
        # Collect all findings
        all_findings = []
        endpoint_counts = {}
        vuln_type_counts = {}
        severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        
        for scan in all_scans:
            findings = await scan_service.get_findings(
                scan_id=_scan_attr(scan, "job_id", ""),
                limit=10000,
                offset=0,
                requesting_user=current_user,
            )
            for f in findings:
                all_findings.append(f)

                # Count by severity
                sev = _severity(f)
                if sev in severity_counts:
                    severity_counts[sev] += 1
                
                # Count by vulnerability type
                vuln = f.get("vulnerability", f.get("type", "unknown"))
                vuln_type_counts[vuln] = vuln_type_counts.get(vuln, 0) + 1
                
                # Count by endpoint
                endpoint = f.get("endpoint", "")
                if endpoint:
                    endpoint_counts[endpoint] = endpoint_counts.get(endpoint, 0) + 1
        
        total_findings = len(all_findings)
        
        # Get top vulnerable endpoints
        top_endpoints = sorted(
            endpoint_counts.items(),
            key=lambda x: x[1],
            reverse=True
        )[:10]
        
        # Get top vulnerability types
        top_vuln_types = sorted(
            vuln_type_counts.items(),
            key=lambda x: x[1],
            reverse=True
        )[:10]
        
        # Recent scans (last 10)
        recent_scans = sorted(
            all_scans,
            key=lambda s: _scan_attr(s, "created_at", 0),
            reverse=True
        )[:10]
        
        recent_activity = []
        for scan in recent_scans[:5]:
            recent_activity.append({
                "type": "scan",
                "action": _scan_state_value(scan),
                "target": _scan_attr(scan, "target", ""),
                "scan_id": _scan_attr(scan, "job_id", ""),
                "timestamp": _scan_attr(scan, "created_at", time.time()),
            })
        
        return {
            "total_scans": total_scans,
            "active_scans": active_scans,
            "total_findings": total_findings,
            "findings_by_severity": severity_counts,
            "vulnerability_types": dict(top_vuln_types),
            "top_vulnerable_endpoints": [
                {"endpoint": ep, "count": count}
                for ep, count in top_endpoints
            ],
            "recent_activity": recent_activity
        }
        
    except Exception as e:
        logger.error(f"Failed to get dashboard stats: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to get dashboard stats. Please check logs.")


@router.get("/trends")
async def get_trends(
    period: str = Query("30d", description="Time period: 7d, 30d, 90d, 1y"),
    current_user: Dict = Depends(require_permission(Permission.FINDINGS_READ))
):
    """
    Get trend analysis data.
    
    Args:
        period: Time period for trends (7d, 30d, 90d, 1y)
        
    Returns:
        Time-series trend data
    """
    if not scan_service:
        raise HTTPException(status_code=503, detail="Scan service not available")
    
    try:
        import time
        from datetime import datetime, timedelta
        
        # Parse period
        period_days = {
            "7d": 7,
            "30d": 30,
            "90d": 90,
            "1y": 365
        }.get(period.lower(), 30)
        
        cutoff_time = time.time() - (period_days * 24 * 60 * 60)
        
        # Get all scans
        all_scans, _ = await scan_service.list_scans(limit=10000, offset=0, requesting_user=current_user)
        
        # Filter scans by date
        recent_scans = [s for s in all_scans if float(_scan_attr(s, "created_at", 0) or 0) >= cutoff_time]
        
        # Group by day
        daily_data = {}
        for scan in recent_scans:
            scan_date = datetime.fromtimestamp(float(_scan_attr(scan, "created_at", 0) or 0)).date()
            day_key = scan_date.isoformat()
            
            if day_key not in daily_data:
                daily_data[day_key] = {
                    "date": day_key,
                    "scans": 0,
                    "findings": 0,
                    "critical_severity": 0,
                    "high_severity": 0,
                    "medium_severity": 0,
                    "low_severity": 0,
                    "info_severity": 0
                }
            
            daily_data[day_key]["scans"] += 1
            
            # Get findings for this scan
            findings = await scan_service.get_findings(
                scan_id=_scan_attr(scan, "job_id", ""),
                limit=10000,
                offset=0,
                requesting_user=current_user,
            )

            daily_data[day_key]["findings"] += len(findings)
            
            for f in findings:
                sev = _severity(f)
                if sev in ("critical", "high", "medium", "low", "info"):
                    daily_data[day_key][f"{sev}_severity"] += 1
        
        # Convert to sorted list
        trends = sorted(daily_data.values(), key=lambda x: x["date"])
        
        return {
            "period": period,
            "trends": trends,
            "summary": {
                "total_days": len(trends),
                "total_scans": sum(d["scans"] for d in trends),
                "total_findings": sum(d["findings"] for d in trends),
                "avg_findings_per_day": sum(d["findings"] for d in trends) / len(trends) if trends else 0
            }
        }
        
    except Exception as e:
        logger.error(f"Failed to get trends: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to get trends. Please check logs.")


@router.post("/compare")
async def compare_scans(
    scan1_id: str = Query(..., description="First scan ID"),
    scan2_id: str = Query(..., description="Second scan ID"),
    current_user: Dict = Depends(require_permission(Permission.FINDINGS_READ))
):
    """
    Compare two scans and show differences.
    
    Args:
        scan1_id: First scan ID
        scan2_id: Second scan ID
        
    Returns:
        Comparison results showing:
        - New findings (in scan2 but not in scan1)
        - Fixed findings (in scan1 but not in scan2)
        - Changed findings (same finding with different severity/confidence)
    """
    if not scan_service:
        raise HTTPException(status_code=503, detail="Scan service not available")
    
    try:
        # Get both scans
        scan1 = await scan_service.get_scan(scan1_id, requesting_user=current_user)
        scan2 = await scan_service.get_scan(scan2_id, requesting_user=current_user)
        
        if not scan1:
            raise HTTPException(status_code=404, detail=f"Scan {scan1_id} not found")
        if not scan2:
            raise HTTPException(status_code=404, detail=f"Scan {scan2_id} not found")
        
        # Get findings
        findings1 = await scan_service.get_findings(scan1_id, limit=10000, offset=0, requesting_user=current_user)
        findings2 = await scan_service.get_findings(scan2_id, limit=10000, offset=0, requesting_user=current_user)
        
        # Create finding signatures for comparison
        def get_finding_signature(f):
            return f"{f.get('endpoint', '')}:{f.get('parameter', '')}:{f.get('vulnerability', f.get('type', ''))}"
        
        # Build finding maps
        findings1_map = {get_finding_signature(f): f for f in findings1}
        findings2_map = {get_finding_signature(f): f for f in findings2}
        
        # Find new findings (in scan2 but not in scan1)
        new_findings = [
            f for sig, f in findings2_map.items()
            if sig not in findings1_map
        ]
        
        # Find fixed findings (in scan1 but not in scan2)
        fixed_findings = [
            f for sig, f in findings1_map.items()
            if sig not in findings2_map
        ]
        
        # Find changed findings (same finding but different severity/confidence)
        changed_findings = []
        for sig, f2 in findings2_map.items():
            if sig in findings1_map:
                f1 = findings1_map[sig]
                before = coerce_number(f1.get("confidence"))
                after = coerce_number(f2.get("confidence"))
                confidence_moved = before is not None and after is not None and abs(before - after) > 0.1
                if f1.get("severity") != f2.get("severity") or confidence_moved:
                    changed_findings.append({
                        "finding": f2,
                        "previous": {
                            "severity": f1.get("severity"),
                            "confidence": f1.get("confidence")
                        },
                        "current": {
                            "severity": f2.get("severity"),
                            "confidence": f2.get("confidence")
                        }
                    })
        
        return {
            "scan1": {
                "scan_id": scan1_id,
                "target": scan1.target,
                "created_at": scan1.created_at,
                "findings_count": len(findings1)
            },
            "scan2": {
                "scan_id": scan2_id,
                "target": scan2.target,
                "created_at": scan2.created_at,
                "findings_count": len(findings2)
            },
            "comparison": {
                "new_findings": new_findings,
                "fixed_findings": fixed_findings,
                "changed_findings": changed_findings,
                "new_count": len(new_findings),
                "fixed_count": len(fixed_findings),
                "changed_count": len(changed_findings)
            }
        }
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to compare scans: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to compare scans. Please check logs.")


@router.get("/risk-score")
async def get_risk_score(
    scan_id: Optional[str] = Query(None, description="Optional scan ID (if not provided, calculates for all scans)"),
    current_user: Dict = Depends(require_permission(Permission.FINDINGS_READ))
):
    """
    Get risk score for a scan or organization.
    
    Args:
        scan_id: Optional scan ID
        
    Returns:
        Risk score details
    """
    if not scan_service:
        raise HTTPException(status_code=503, detail="Scan service not available")
    
    try:
        risk_scorer = get_risk_scorer()
        
        if scan_id:
            # Calculate for specific scan
            findings = await scan_service.get_findings(scan_id, limit=10000, offset=0, requesting_user=current_user)
            score_data = risk_scorer.calculate_scan_risk_score(findings)
            
            scan = await scan_service.get_scan(scan_id, requesting_user=current_user)
            return {
                "scan_id": scan_id,
                "target": scan.target if scan else None,
                **score_data
            }
        else:
            # Calculate for organization
            org_score = await risk_scorer.calculate_organization_risk_score(requesting_user=current_user)
            return org_score
            
    except Exception as e:
        logger.error(f"Failed to get risk score: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to get risk score. Please check logs.")


# ============================================================================
# Advanced Analytics Endpoints
# ============================================================================

@router.get("/vulnerability-trends")
async def get_vulnerability_trends(
    period: str = Query("30d", description="Time period: 7d, 30d, 90d, 1y"),
    vuln_type: Optional[str] = Query(None, description="Filter by vulnerability type"),
    current_user: Dict = Depends(require_permission(Permission.FINDINGS_READ))
) -> Dict[str, Any]:
    """Get vulnerability trends over time."""
    if not scan_service:
        raise HTTPException(status_code=503, detail="Scan service not available")
    
    try:
        import time
        from datetime import datetime, timedelta
        
        period_days = {
            "7d": 7, "30d": 30, "90d": 90, "1y": 365
        }.get(period.lower(), 30)
        
        cutoff_time = time.time() - (period_days * 24 * 60 * 60)
        all_scans, _ = await scan_service.list_scans(limit=10000, offset=0, requesting_user=current_user)
        recent_scans = [s for s in all_scans if s.created_at >= cutoff_time]
        
        daily_vulns = {}
        for scan in recent_scans:
            scan_date = datetime.fromtimestamp(scan.created_at).date()
            day_key = scan_date.isoformat()
            
            if day_key not in daily_vulns:
                daily_vulns[day_key] = {}
            
            findings = await scan_service.get_findings(scan.job_id, limit=10000, offset=0, requesting_user=current_user)
            for f in findings:
                vtype = f.get("vulnerability", f.get("type", "unknown"))
                if vuln_type and vtype != vuln_type:
                    continue
                
                daily_vulns[day_key][vtype] = daily_vulns[day_key].get(vtype, 0) + 1
        
        trends = sorted([
            {"date": k, "vulnerabilities": v}
            for k, v in daily_vulns.items()
        ], key=lambda x: x["date"])
        
        return {
            "period": period,
            "vulnerability_type": vuln_type,
            "trends": trends
        }
    except Exception as e:
        logger.error(f"Failed to get vulnerability trends: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to get vulnerability trends. Please check logs.")


@router.get("/severity-distribution")
async def get_severity_distribution(
    scan_id: Optional[str] = Query(None, description="Optional scan ID"),
    current_user: Dict = Depends(require_permission(Permission.FINDINGS_READ))
) -> Dict[str, Any]:
    """Get severity distribution charts data."""
    if not scan_service:
        raise HTTPException(status_code=503, detail="Scan service not available")
    
    try:
        if scan_id:
            findings = await scan_service.get_findings(scan_id, limit=10000, offset=0, requesting_user=current_user)
        else:
            all_scans, _ = await scan_service.list_scans(limit=10000, offset=0, requesting_user=current_user)
            findings = []
            for scan in all_scans:
                findings.extend(await scan_service.get_findings(scan.job_id, limit=10000, offset=0, requesting_user=current_user))
        
        severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        for f in findings:
            sev = _severity(f)
            if sev in severity_counts:
                severity_counts[sev] += 1
        
        return {
            "scan_id": scan_id,
            "distribution": severity_counts,
            "total": sum(severity_counts.values())
        }
    except Exception as e:
        logger.error(f"Failed to get severity distribution: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to get severity distribution. Please check logs.")


@router.get("/attack-surface")
async def get_attack_surface(
    scan_id: Optional[str] = Query(None, description="Optional scan ID"),
    current_user: Dict = Depends(require_permission(Permission.FINDINGS_READ))
) -> Dict[str, Any]:
    """Get attack surface analysis."""
    if not scan_service:
        raise HTTPException(status_code=503, detail="Scan service not available")
    
    try:
        if scan_id:
            scan = await scan_service.get_scan(scan_id, requesting_user=current_user)
            if not scan:
                raise HTTPException(status_code=404, detail=f"Scan {scan_id} not found")
            scans = [scan]
        else:
            scans, _ = await scan_service.list_scans(limit=10000, offset=0, requesting_user=current_user)
        
        endpoints = set()
        parameters = set()
        vuln_types = set()
        
        for scan in scans:
            findings = await scan_service.get_findings(scan.job_id, limit=10000, offset=0, requesting_user=current_user)
            for f in findings:
                if f.get("endpoint"):
                    endpoints.add(f["endpoint"])
                if f.get("parameter"):
                    parameters.add(f["parameter"])
                if f.get("vulnerability"):
                    vuln_types.add(f["vulnerability"])
        
        return {
            "scan_id": scan_id,
            "unique_endpoints": len(endpoints),
            "unique_parameters": len(parameters),
            "unique_vulnerability_types": len(vuln_types),
            "endpoints": list(endpoints)[:100],  # Limit to 100
            "parameters": list(parameters)[:100],
            "vulnerability_types": list(vuln_types)
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to get attack surface: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to get attack surface. Please check logs.")


@router.get("/compliance")
async def get_compliance_score(
    current_user: Dict = Depends(require_permission(Permission.FINDINGS_READ))
) -> Dict[str, Any]:
    """Get compliance scoring."""
    if not scan_service:
        raise HTTPException(status_code=503, detail="Scan service not available")
    
    try:
        all_scans, _ = await scan_service.list_scans(limit=10000, offset=0, requesting_user=current_user)
        all_findings = []

        for scan in all_scans:
            findings = await scan_service.get_findings(scan.job_id, limit=10000, offset=0, requesting_user=current_user)
            all_findings.extend(findings)

        # Only unresolved findings count. "verified" means confirmed real and
        # "accepted-risk" is not remediated, so both stay open.
        open_findings = [f for f in all_findings if not _is_resolved(f)]
        completed_scans = sum(1 for s in all_scans if _scan_state_value(s).lower() == "completed")
        critical_count = sum(1 for f in open_findings if _severity(f) == "critical")
        high_count = sum(1 for f in open_findings if _severity(f) == "high")

        # Compliance score (100 - penalties)
        score = 100
        score -= critical_count * 10
        score -= high_count * 5
        score = max(0, min(100, score))

        if not completed_scans:
            # Nothing was assessed, so there is nothing to score.
            score, rating = None, "not_assessed"
        elif score < 50:
            rating = "non-compliant"
        elif critical_count or high_count or score < 80:
            rating = "needs-improvement"
        else:
            rating = "compliant"

        return {
            "compliance_score": score,
            "critical_findings": critical_count,
            "high_findings": high_count,
            "total_findings": len(open_findings),
            "resolved_findings": len(all_findings) - len(open_findings),
            "completed_scans": completed_scans,
            "status": rating
        }
    except Exception as e:
        logger.error(f"Failed to get compliance score: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to get compliance score. Please check logs.")


@router.get("/remediation")
async def get_remediation_tracking(
    current_user: Dict = Depends(require_permission(Permission.FINDINGS_READ))
) -> Dict[str, Any]:
    """Get remediation tracking data."""
    if not scan_service:
        raise HTTPException(status_code=503, detail="Scan service not available")
    
    try:
        all_scans, _ = await scan_service.list_scans(limit=10000, offset=0, requesting_user=current_user)
        all_findings = []
        
        for scan in all_scans:
            findings = await scan_service.get_findings(scan.job_id, limit=10000, offset=0, requesting_user=current_user)
            all_findings.extend(findings)
        
        # Count by status
        status_counts = {
            "open": 0,
            "fixed": 0,
            "false_positive": 0,
            "accepted_risk": 0
        }
        
        for f in all_findings:
            status = str(f.get("status") or "open").lower().replace("-", "_")
            if status in status_counts:
                status_counts[status] += 1
        
        return {
            "status_breakdown": status_counts,
            "total_findings": len(all_findings),
            "remediation_rate": (status_counts["fixed"] / len(all_findings) * 100) if all_findings else 0
        }
    except Exception as e:
        logger.error(f"Failed to get remediation tracking: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to get remediation tracking. Please check logs.")


@router.get("/performance")
async def get_scan_performance(
    period: str = Query("30d", description="Window for scans_per_day: 7d, 30d, 90d, 1y"),
    current_user: Dict = Depends(require_permission(Permission.SCANS_READ))
) -> Dict[str, Any]:
    """Get scan performance metrics."""
    if not scan_service:
        raise HTTPException(status_code=503, detail="Scan service not available")
    period_days = {"7d": 7, "30d": 30, "90d": 90, "1y": 365}.get(str(period).lower())
    if period_days is None:
        raise HTTPException(status_code=400, detail="period must be one of 7d, 30d, 90d, 1y")

    try:
        all_scans, _ = await scan_service.list_scans(limit=10000, offset=0, requesting_user=current_user)
        cutoff = time.time() - period_days * 24 * 60 * 60
        scans_in_window = sum(1 for s in all_scans if float(_scan_attr(s, "created_at", 0) or 0) >= cutoff)

        durations = []
        for scan in all_scans:
            if scan.stats and scan.stats.get("duration"):
                durations.append(scan.stats["duration"])
        
        avg_duration = sum(durations) / len(durations) if durations else 0
        max_duration = max(durations) if durations else 0
        min_duration = min(durations) if durations else 0
        
        return {
            "total_scans": len(all_scans),
            "completed_scans": len([s for s in all_scans if s.state.value == "completed"]),
            "failed_scans": len([s for s in all_scans if s.state.value == "failed"]),
            "average_duration": avg_duration,
            "max_duration": max_duration,
            "min_duration": min_duration,
            "scans_per_day": scans_in_window / period_days,
            "scans_per_day_window_days": period_days,
            "scans_in_window": scans_in_window
        }
    except Exception as e:
        logger.error(f"Failed to get scan performance: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to get scan performance. Please check logs.")


def _endpoint_keys(summaries: Any) -> set:
    """(method, url) pairs from the endpoint summaries a scan stores in its stats."""
    keys = set()
    for item in summaries if isinstance(summaries, list) else []:
        if isinstance(item, dict) and item.get("url"):
            keys.add((str(item.get("method") or "GET").upper(), str(item["url"])))
        elif isinstance(item, str) and item:
            keys.add(("GET", item))
    return keys


@router.get("/coverage")
async def get_test_coverage(
    scan_id: Optional[str] = Query(None, description="Optional scan ID"),
    current_user: Dict = Depends(require_permission(Permission.FINDINGS_READ))
) -> Dict[str, Any]:
    """Get test coverage analysis."""
    if not scan_service:
        raise HTTPException(status_code=503, detail="Scan service not available")
    
    try:
        if scan_id:
            scan = await scan_service.get_scan(scan_id, requesting_user=current_user)
            if not scan:
                raise HTTPException(status_code=404, detail=f"Scan {scan_id} not found")
            scans = [scan]
        else:
            scans, _ = await scan_service.list_scans(limit=10000, offset=0, requesting_user=current_user)
        
        all_endpoints = set()
        tested_endpoints = set()
        endpoints_with_findings = set()
        test_types = {}

        for scan in scans:
            # Inventory recorded by the crawler and attack phases; scans without it add nothing.
            stats = _scan_attr(scan, "stats") or {}
            discovered = _endpoint_keys(stats.get("discovered_endpoints"))
            if discovered:
                attacked = _endpoint_keys(stats.get("tested_endpoints"))
                all_endpoints |= discovered | attacked
                tested_endpoints |= attacked
            findings = await scan_service.get_findings(scan.job_id, limit=10000, offset=0, requesting_user=current_user)
            for f in findings:
                endpoint = f.get("endpoint", "")
                if endpoint:
                    endpoints_with_findings.add(endpoint)
                    test_type = f.get("vulnerability", f.get("type", "unknown"))
                    test_types[test_type] = test_types.get(test_type, 0) + 1
        
        coverage_percentage = (len(tested_endpoints) / len(all_endpoints) * 100) if all_endpoints else None
        
        return {
            "scan_id": scan_id,
            "tested_endpoints": len(tested_endpoints) if all_endpoints else "unknown",
            "total_endpoints": len(all_endpoints) if all_endpoints else "unknown",
            "endpoints_with_findings": len(endpoints_with_findings),
            "coverage_percentage": coverage_percentage,
            "test_types": test_types
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to get test coverage: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to get test coverage. Please check logs.")


@router.get("/false-positives")
async def get_false_positive_analysis(
    current_user: Dict = Depends(require_permission(Permission.FINDINGS_READ))
) -> Dict[str, Any]:
    """Get false positive analysis."""
    if not scan_service:
        raise HTTPException(status_code=503, detail="Scan service not available")
    
    try:
        all_scans, _ = await scan_service.list_scans(limit=10000, offset=0, requesting_user=current_user)
        all_findings = []
        
        for scan in all_scans:
            findings = await scan_service.get_findings(scan.job_id, limit=10000, offset=0, requesting_user=current_user)
            all_findings.extend(findings)
        
        false_positives = [f for f in all_findings if str(f.get("status") or "").lower().replace("-", "_") == "false_positive"]
        fp_by_type = {}
        
        for fp in false_positives:
            vtype = fp.get("vulnerability", fp.get("type", "unknown"))
            fp_by_type[vtype] = fp_by_type.get(vtype, 0) + 1
        
        fp_rate = (len(false_positives) / len(all_findings) * 100) if all_findings else 0
        
        return {
            "total_findings": len(all_findings),
            "false_positives": len(false_positives),
            "false_positive_rate": fp_rate,
            "false_positives_by_type": fp_by_type
        }
    except Exception as e:
        logger.error(f"Failed to get false positive analysis: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to get false positive analysis. Please check logs.")


@router.get("/exploitability")
async def get_exploitability_score(
    scan_id: Optional[str] = Query(None, description="Optional scan ID"),
    current_user: Dict = Depends(require_permission(Permission.FINDINGS_READ))
) -> Dict[str, Any]:
    """Get exploitability scoring."""
    if not scan_service:
        raise HTTPException(status_code=503, detail="Scan service not available")
    
    try:
        if scan_id:
            findings = await scan_service.get_findings(scan_id, limit=10000, offset=0, requesting_user=current_user)
        else:
            all_scans, _ = await scan_service.list_scans(limit=10000, offset=0, requesting_user=current_user)
            findings = []
            for scan in all_scans:
                findings.extend(await scan_service.get_findings(scan.job_id, limit=10000, offset=0, requesting_user=current_user))
        
        # Calculate exploitability based on severity and confidence
        exploitability_scores = []
        for f in findings:
            severity = _severity(f)
            confidence = coerce_number(f.get("confidence"), 0.5)
            
            severity_score = {"critical": 10, "high": 7, "medium": 4, "low": 2, "info": 0}.get(severity, 4)
            exploitability = severity_score * confidence
            exploitability_scores.append(exploitability)
        
        avg_exploitability = sum(exploitability_scores) / len(exploitability_scores) if exploitability_scores else 0
        max_exploitability = max(exploitability_scores) if exploitability_scores else 0
        
        return {
            "scan_id": scan_id,
            "average_exploitability": avg_exploitability,
            "max_exploitability": max_exploitability,
            "total_findings": len(findings),
            "highly_exploitable": len([s for s in exploitability_scores if s >= 7])
        }
    except Exception as e:
        logger.error(f"Failed to get exploitability score: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to get exploitability score. Please check logs.")


@router.get("/cvss")
async def get_cvss_scores(
    scan_id: Optional[str] = Query(None, description="Optional scan ID"),
    current_user: Dict = Depends(require_permission(Permission.FINDINGS_READ))
) -> Dict[str, Any]:
    """Get CVSS scoring data."""
    if not scan_service:
        raise HTTPException(status_code=503, detail="Scan service not available")
    
    try:
        if scan_id:
            findings = await scan_service.get_findings(scan_id, limit=10000, offset=0, requesting_user=current_user)
        else:
            all_scans, _ = await scan_service.list_scans(limit=10000, offset=0, requesting_user=current_user)
            findings = []
            for scan in all_scans:
                findings.extend(await scan_service.get_findings(scan.job_id, limit=10000, offset=0, requesting_user=current_user))
        
        cvss_scores = []
        for f in findings:
            cvss = coerce_number(f.get("cvss_score"))
            if cvss:
                cvss_scores.append(cvss)
        
        return {
            "scan_id": scan_id,
            "average_cvss": sum(cvss_scores) / len(cvss_scores) if cvss_scores else 0,
            "max_cvss": max(cvss_scores) if cvss_scores else 0,
            "min_cvss": min(cvss_scores) if cvss_scores else 0,
            "critical_count": len([s for s in cvss_scores if s >= 9.0]),
            "high_count": len([s for s in cvss_scores if 7.0 <= s < 9.0]),
            "medium_count": len([s for s in cvss_scores if 4.0 <= s < 7.0]),
            "low_count": len([s for s in cvss_scores if s < 4.0])
        }
    except Exception as e:
        logger.error(f"Failed to get CVSS scores: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to get CVSS scores. Please check logs.")


@router.get("/owasp-top10")
async def get_owasp_top10_mapping(
    current_user: Dict = Depends(require_permission(Permission.FINDINGS_READ))
) -> Dict[str, Any]:
    """Get OWASP Top 10 mapping."""
    if not scan_service:
        raise HTTPException(status_code=503, detail="Scan service not available")
    
    try:
        all_scans, _ = await scan_service.list_scans(limit=10000, offset=0, requesting_user=current_user)
        all_findings = []
        
        for scan in all_scans:
            findings = await scan_service.get_findings(scan.job_id, limit=10000, offset=0, requesting_user=current_user)
            all_findings.extend(findings)
        
        # OWASP Top 10 mapping (simplified)
        owasp_mapping = {
            "A01:2021-Broken Access Control": 0,
            "A02:2021-Cryptographic Failures": 0,
            "A03:2021-Injection": 0,
            "A04:2021-Insecure Design": 0,
            "A05:2021-Security Misconfiguration": 0,
            "A06:2021-Vulnerable Components": 0,
            "A07:2021-Authentication Failures": 0,
            "A08:2021-Software and Data Integrity": 0,
            "A09:2021-Security Logging Failures": 0,
            "A10:2021-SSRF": 0
        }
        
        # Map vulnerabilities to OWASP categories (simplified)
        for f in all_findings:
            vuln = str(f.get("vulnerability") or f.get("type") or "").lower()
            if "access" in vuln or "idor" in vuln or "csrf" in vuln or "clickjacking" in vuln:
                owasp_mapping["A01:2021-Broken Access Control"] += 1
            elif "crypto" in vuln or "tls" in vuln or "ssl" in vuln or "weak_hash" in vuln:
                owasp_mapping["A02:2021-Cryptographic Failures"] += 1
            elif "sql" in vuln or "injection" in vuln or "xss" in vuln or "xxe" in vuln:
                owasp_mapping["A03:2021-Injection"] += 1
            elif "business" in vuln or "logic" in vuln or "content_spoofing" in vuln:
                owasp_mapping["A04:2021-Insecure Design"] += 1
            elif "misconfiguration" in vuln or "csp_bypass" in vuln or "directory_listing" in vuln:
                owasp_mapping["A05:2021-Security Misconfiguration"] += 1
            elif "outdated_component" in vuln or "vulnerable_component" in vuln:
                owasp_mapping["A06:2021-Vulnerable Components"] += 1
            elif "auth" in vuln or "session" in vuln:
                owasp_mapping["A07:2021-Authentication Failures"] += 1
            elif "integrity" in vuln or "deserializ" in vuln or "file_upload" in vuln:
                owasp_mapping["A08:2021-Software and Data Integrity"] += 1
            elif "logging" in vuln or "monitoring" in vuln:
                owasp_mapping["A09:2021-Security Logging Failures"] += 1
            elif "ssrf" in vuln:
                owasp_mapping["A10:2021-SSRF"] += 1
        
        return {
            "owasp_top10": owasp_mapping,
            "total_findings": len(all_findings)
        }
    except Exception as e:
        logger.error(f"Failed to get OWASP Top 10 mapping: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to get OWASP Top 10 mapping. Please check logs.")


@router.get("/cwe")
async def get_cwe_classification(
    current_user: Dict = Depends(require_permission(Permission.FINDINGS_READ))
) -> Dict[str, Any]:
    """Get CWE classification."""
    if not scan_service:
        raise HTTPException(status_code=503, detail="Scan service not available")
    
    try:
        all_scans, _ = await scan_service.list_scans(limit=10000, offset=0, requesting_user=current_user)
        all_findings = []
        
        for scan in all_scans:
            findings = await scan_service.get_findings(scan.job_id, limit=10000, offset=0, requesting_user=current_user)
            all_findings.extend(findings)
        
        cwe_counts = {}
        for f in all_findings:
            cwe = f.get("cwe", f.get("cwe_id", ""))
            if cwe:
                cwe_counts[cwe] = cwe_counts.get(cwe, 0) + 1
        
        return {
            "cwe_classification": cwe_counts,
            "total_cwe_types": len(cwe_counts),
            "total_findings": len(all_findings)
        }
    except Exception as e:
        logger.error(f"Failed to get CWE classification: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to get CWE classification. Please check logs.")


@router.get("/export")
async def export_analytics_data(
    format: str = Query("json", description="Export format: json, csv"),
    period: str = Query("30d", description="Time period: 7d, 30d, 90d, 1y"),
    current_user: Dict = Depends(require_permission(Permission.FINDINGS_READ))
):
    """Export the per-day trend data (same numbers and visibility as /trends) as JSON or CSV."""
    if not scan_service:
        raise HTTPException(status_code=503, detail="Scan service not available")

    fmt = format.lower()
    if fmt not in ("json", "csv"):
        raise HTTPException(status_code=400, detail="format must be 'json' or 'csv'")
    if period.lower() not in ("7d", "30d", "90d", "1y"):
        raise HTTPException(status_code=400, detail="period must be one of 7d, 30d, 90d, 1y")

    trend_data = await get_trends(period=period, current_user=current_user)

    if fmt == "csv":
        columns = [
            "date", "scans", "findings", "critical_severity", "high_severity",
            "medium_severity", "low_severity", "info_severity",
        ]
        # Every value is a server-computed date or integer, so no CSV formula escaping is needed.
        lines = [",".join(columns)]
        lines += [",".join(str(row.get(c, 0)) for c in columns) for row in trend_data["trends"]]
        return Response(
            content="\n".join(lines) + "\n",
            media_type="text/csv",
            headers={"Content-Disposition": f'attachment; filename="analytics-{period.lower()}.csv"'},
        )

    return {
        "exported_at": time.time(),
        "period": period,
        "format": fmt,
        "total_scans": trend_data["summary"]["total_scans"],
        "summary": trend_data["summary"],
        "data": trend_data["trends"],
    }
