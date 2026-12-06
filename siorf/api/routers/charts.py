"""
Charts Router - Visualization and chart data endpoints

Provides endpoints for generating chart data for various visualizations.
"""

from typing import Optional, List, Dict, Any
from fastapi import APIRouter, HTTPException, Query, Depends, Body
import time
from datetime import datetime, timedelta

from siorf.api.models import ErrorResponse
from siorf.api.auth.dependencies import require_permission
from siorf.api.auth.rbac import Permission
from siorf.utils.logger import Logger
from siorf.api.services.scan_service import ScanService

router = APIRouter(prefix="/api/v1/charts", tags=["charts"])
logger = Logger.get_logger(__name__)

# Global scan service (will be injected)
scan_service: Optional[ScanService] = None


def set_scan_service(service: ScanService):
    """Set scan service instance."""
    global scan_service
    scan_service = service


# ============================================================================
# Chart Data Endpoints
# ============================================================================

@router.get("/vulnerability-timeline")
async def get_vulnerability_timeline(
    period: str = Query("30d", description="Time period: 7d, 30d, 90d, 1y"),
    current_user: Dict = Depends(require_permission(Permission.SCANS_READ))
) -> Dict[str, Any]:
    """Get vulnerability timeline chart data."""
    if not scan_service:
        raise HTTPException(status_code=503, detail="Scan service not available")
    
    try:
        period_days = {
            "7d": 7, "30d": 30, "90d": 90, "1y": 365
        }.get(period.lower(), 30)
        
        cutoff_time = time.time() - (period_days * 24 * 60 * 60)
        all_scans, _ = await scan_service.list_scans(limit=10000, offset=0, requesting_user=current_user)
        recent_scans = [s for s in all_scans if s.created_at >= cutoff_time]
        
        timeline_data = []
        for scan in recent_scans:
            findings = await scan_service.get_findings(scan.job_id, limit=10000, offset=0, requesting_user=current_user)
            
            timeline_data.append({
                "date": datetime.fromtimestamp(scan.created_at).isoformat(),
                "timestamp": scan.created_at,
                "vulnerabilities": len(findings),
                "critical": len([f for f in findings if str(f.get("severity") or "").lower() == "critical"]),
                "info": len([f for f in findings if str(f.get("severity") or "").lower() == "info"]),
                "high": len([f for f in findings if str(f.get("severity") or "").lower() == "high"]),
                "medium": len([f for f in findings if str(f.get("severity") or "").lower() == "medium"]),
                "low": len([f for f in findings if str(f.get("severity") or "").lower() == "low"])
            })
        
        timeline_data.sort(key=lambda x: x["timestamp"])
        
        return {
            "period": period,
            "data": timeline_data,
            "count": len(timeline_data)
        }
    except Exception as e:
        logger.error(f"Failed to get vulnerability timeline: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to get vulnerability timeline. Please check logs.")


@router.get("/severity-pie")
async def get_severity_pie(
    scan_id: Optional[str] = Query(None, description="Optional scan ID"),
    current_user: Dict = Depends(require_permission(Permission.SCANS_READ))
) -> Dict[str, Any]:
    """Get severity distribution pie chart data."""
    if not scan_service:
        raise HTTPException(status_code=503, detail="Scan service not available")
    
    try:
        if scan_id:
            findings = await scan_service.get_findings(scan_id, limit=10000, offset=0, requesting_user=current_user)
        else:
            all_scans, _ = await scan_service.list_scans(limit=100, offset=0, requesting_user=current_user)
            findings = []
            for scan in all_scans:
                findings.extend(await scan_service.get_findings(scan.job_id, limit=1000, offset=0, requesting_user=current_user))
        
        severity_counts = {
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
            "info": 0
        }
        
        for f in findings:
            sev = str(f.get("severity") or "medium").lower()
            if sev in severity_counts:
                severity_counts[sev] += 1
        
        pie_data = [
            {"label": k.capitalize(), "value": v, "color": _get_severity_color(k)}
            for k, v in severity_counts.items()
            if v > 0
        ]
        
        return {
            "scan_id": scan_id,
            "data": pie_data,
            "total": sum(severity_counts.values())
        }
    except Exception as e:
        logger.error(f"Failed to get severity pie: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to get severity pie. Please check logs.")


def _get_severity_color(severity: str) -> str:
    """Get color for severity level."""
    colors = {
        "critical": "#FF0000",
        "high": "#FF6B6B",
        "medium": "#FFA500",
        "low": "#FFD700",
        "info": "#87CEEB"
    }
    return colors.get(severity.lower(), "#CCCCCC")


_TREND_METRICS = ("vulnerabilities", "scans", "findings")


@router.get("/trend-line")
async def get_trend_line(
    metric: str = Query("vulnerabilities", description="Metric: vulnerabilities, scans, findings"),
    period: str = Query("30d", description="Time period"),
    current_user: Dict = Depends(require_permission(Permission.SCANS_READ))
) -> Dict[str, Any]:
    """Get trend line chart data."""
    if not scan_service:
        raise HTTPException(status_code=503, detail="Scan service not available")
    if metric not in _TREND_METRICS:
        raise HTTPException(status_code=400, detail=f"Unknown metric. Supported: {', '.join(_TREND_METRICS)}")

    try:
        period_days = {
            "7d": 7, "30d": 30, "90d": 90, "1y": 365
        }.get(period.lower(), 30)

        cutoff_time = time.time() - (period_days * 24 * 60 * 60)
        all_scans, _ = await scan_service.list_scans(limit=10000, offset=0, requesting_user=current_user)
        recent_scans = [s for s in all_scans if s.created_at >= cutoff_time]

        # Group by day
        daily_data = {}
        for scan in recent_scans:
            date_key = datetime.fromtimestamp(scan.created_at).date().isoformat()
            
            if date_key not in daily_data:
                daily_data[date_key] = {
                    "date": date_key,
                    "scans": 0,
                    "vulnerabilities": 0,
                    "findings": 0
                }
            
            daily_data[date_key]["scans"] += 1
            
            if metric in ["vulnerabilities", "findings"]:
                findings = await scan_service.get_findings(scan.job_id, limit=1000, offset=0, requesting_user=current_user)
                daily_data[date_key]["vulnerabilities"] += len(findings)
                daily_data[date_key]["findings"] += len(findings)
        
        trend_data = sorted(daily_data.values(), key=lambda x: x["date"])
        
        return {
            "metric": metric,
            "period": period,
            "data": [{"date": d["date"], "value": d[metric]} for d in trend_data],
            "count": len(trend_data)
        }
    except Exception as e:
        logger.error(f"Failed to get trend line: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to get trend line. Please check logs.")


@router.get("/heatmap")
async def get_heatmap(
    dimension_x: str = Query("vulnerability_type", description="X dimension"),
    dimension_y: str = Query("severity", description="Y dimension"),
    current_user: Dict = Depends(require_permission(Permission.SCANS_READ))
) -> Dict[str, Any]:
    """Get heatmap chart data."""
    if not scan_service:
        raise HTTPException(status_code=503, detail="Scan service not available")
    
    try:
        all_scans, _ = await scan_service.list_scans(limit=100, offset=0, requesting_user=current_user)
        all_findings = []
        
        for scan in all_scans:
            findings = await scan_service.get_findings(scan.job_id, limit=1000, offset=0, requesting_user=current_user)
            all_findings.extend(findings)
        
        heatmap_data = {}
        
        for finding in all_findings:
            x_value = finding.get(dimension_x, "unknown")
            y_value = finding.get(dimension_y, "unknown")
            
            # Tuple keys: values such as URLs contain ":" and must not be split apart.
            key = (str(x_value), str(y_value))
            heatmap_data[key] = heatmap_data.get(key, 0) + 1
        
        heatmap = [
            {
                "x": k[0],
                "y": k[1],
                "value": v
            }
            for k, v in heatmap_data.items()
        ]
        
        return {
            "dimension_x": dimension_x,
            "dimension_y": dimension_y,
            "data": heatmap,
            "count": len(heatmap)
        }
    except Exception as e:
        logger.error(f"Failed to get heatmap: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to get heatmap. Please check logs.")


@router.get("/sankey")
async def get_sankey(
    source_field: str = Query("vulnerability", description="Source field"),
    target_field: str = Query("endpoint", description="Target field"),
    current_user: Dict = Depends(require_permission(Permission.SCANS_READ))
) -> Dict[str, Any]:
    """Get Sankey diagram data."""
    if not scan_service:
        raise HTTPException(status_code=503, detail="Scan service not available")
    
    try:
        all_scans, _ = await scan_service.list_scans(limit=50, offset=0, requesting_user=current_user)
        all_findings = []
        
        for scan in all_scans:
            findings = await scan_service.get_findings(scan.job_id, limit=500, offset=0, requesting_user=current_user)
            all_findings.extend(findings)
        
        # Build nodes and links
        nodes = set()
        links = []
        
        for finding in all_findings:
            source = str(finding.get(source_field, "unknown"))
            target = str(finding.get(target_field, "unknown"))
            
            nodes.add(source)
            nodes.add(target)
            
            links.append({
                "source": source,
                "target": target,
                "value": 1
            })
        
        # Aggregate links
        aggregated_links = {}
        for link in links:
            key = (link["source"], link["target"])
            aggregated_links[key] = aggregated_links.get(key, 0) + 1
        
        final_links = [
            {
                "source": k[0],
                "target": k[1],
                "value": v
            }
            for k, v in aggregated_links.items()
        ]
        
        return {
            "nodes": [{"id": n, "name": n} for n in nodes],
            "links": final_links,
            "node_count": len(nodes),
            "link_count": len(final_links)
        }
    except Exception as e:
        logger.error(f"Failed to get Sankey data: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to get Sankey data. Please check logs.")


@router.get("/network-graph")
async def get_network_graph(
    entity_type: str = Query("findings", description="Entity type: findings, scans"),
    current_user: Dict = Depends(require_permission(Permission.SCANS_READ))
) -> Dict[str, Any]:
    """Get network graph data."""
    if not scan_service:
        raise HTTPException(status_code=503, detail="Scan service not available")
    
    try:
        if entity_type == "findings":
            all_scans, _ = await scan_service.list_scans(limit=20, offset=0, requesting_user=current_user)
            nodes = []
            edges = []
            
            for scan in all_scans:
                findings = await scan_service.get_findings(scan.job_id, limit=100, offset=0, requesting_user=current_user)
                
                for finding in findings:
                    node_id = str(finding.get("endpoint") or "unknown")
                    nodes.append({
                        "id": node_id,
                        "label": node_id,
                        "group": finding.get("severity") or "medium"
                    })

                    # Create edges between related findings
                    vuln_type = str(finding.get("vulnerability") or finding.get("type") or "unknown")
                    edges.append({
                        "from": node_id,
                        "to": vuln_type,
                        "value": 1
                    })
            
            # Deduplicate nodes, then add the vulnerability end of every edge
            by_id = {n["id"]: n for n in nodes}
            for edge in edges:
                by_id.setdefault(edge["to"], {"id": edge["to"], "label": edge["to"], "group": "vulnerability"})
            unique_nodes = by_id.values()
            
            return {
                "entity_type": entity_type,
                "nodes": list(unique_nodes),
                "edges": edges,
                "node_count": len(unique_nodes),
                "edge_count": len(edges)
            }
        else:
            # For scans, create graph of scan relationships
            scans, _ = await scan_service.list_scans(limit=50, offset=0, requesting_user=current_user)
            
            nodes = [{"id": s.job_id, "label": s.target, "group": s.state.value} for s in scans]
            edges = []  # Could add relationships based on target domains
            
            return {
                "entity_type": entity_type,
                "nodes": nodes,
                "edges": edges,
                "node_count": len(nodes),
                "edge_count": len(edges)
            }
    except Exception as e:
        logger.error(f"Failed to get network graph: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to get network graph. Please check logs.")


@router.post("/custom")
async def get_custom_chart(
    chart_config: Dict[str, Any] = Body(...),
    current_user: Dict = Depends(require_permission(Permission.SCANS_READ))
) -> Dict[str, Any]:
    """Fixed per-scan series: "line" (findings per scan) or "bar" (scans per state). Custom queries are not supported."""
    if not scan_service:
        raise HTTPException(status_code=503, detail="Scan service not available")
    chart_type = chart_config.get("type", "line")
    if chart_type not in ("line", "bar"):
        raise HTTPException(status_code=400, detail="Unsupported chart type. Supported: line, bar")
    unsupported = sorted(k for k, v in chart_config.items() if k != "type" and v not in (None, "", {}, []))
    if unsupported:
        raise HTTPException(
            status_code=400,
            detail=f"Custom queries are not supported; remove: {', '.join(unsupported)}",
        )

    try:
        all_scans, _ = await scan_service.list_scans(limit=100, offset=0, requesting_user=current_user)
        
        # Process based on chart type
        if chart_type == "line":
            data = []
            for scan in all_scans:
                data.append({
                    "x": scan.created_at,
                    "y": len(await scan_service.get_findings(scan.job_id, limit=1000, offset=0, requesting_user=current_user))
                })
            return {"type": chart_type, "data": data}
        
        else:
            # Group by state
            grouped = {}
            for scan in all_scans:
                key = scan.state.value
                grouped[key] = grouped.get(key, 0) + 1
            
            data = [{"label": k, "value": v} for k, v in grouped.items()]
            return {"type": chart_type, "data": data}
    except Exception as e:
        logger.error(f"Failed to get custom chart: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to get custom chart. Please check logs.")

