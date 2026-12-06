"""
Advanced Search Router - Advanced search and filtering endpoints

Provides advanced search capabilities with autocomplete, saved searches, and filter metadata.
"""

from typing import Optional, List, Dict, Any
from fastapi import APIRouter, HTTPException, Query, Depends
from pydantic import BaseModel, Field
import time
import uuid
import json

from siorf.api.auth.dependencies import require_permission
from siorf.api.auth.rbac import Permission
from siorf.utils.logger import Logger
from siorf.api.services.scan_service import ScanService
from siorf.api.services import search_service

router = APIRouter(prefix="/api/v1/search", tags=["search"])
logger = Logger.get_logger(__name__)

# Global scan service (will be injected)
scan_service: Optional[ScanService] = None


def set_scan_service(service: ScanService):
    """Set scan service instance."""
    global scan_service
    scan_service = service


class AdvancedSearchRequest(BaseModel):
    """Advanced search request model"""
    query: Optional[str] = None
    filters: Dict[str, Any] = Field(default_factory=dict)
    entity_types: List[str] = Field(default_factory=list, description="Types: scans, findings, binary_analysis")
    sort_by: Optional[str] = "created_at"
    sort_order: str = "desc"
    limit: int = Field(50, ge=1, le=1000)
    offset: int = Field(0, ge=0)


class SavedSearchCreate(BaseModel):
    """Saved search creation model"""
    name: str = Field(..., description="Search name")
    query: Optional[str] = None
    filters: Dict[str, Any] = Field(default_factory=dict)
    entity_types: List[str] = Field(default_factory=list)


# ============================================================================
# Advanced Search
# ============================================================================

@router.post("/advanced")
async def advanced_search(
    search_request: AdvancedSearchRequest,
    current_user: Dict = Depends(require_permission(Permission.SCANS_READ))
) -> Dict[str, Any]:
    """
    Search scans, findings and binary analyses.

    ``filters`` is keyed by entity type, e.g. {"findings": {"severity": "high"}}; the
    accepted names and values are those of GET /search/filters/metadata. Filtering and
    sorting happen before limit/offset, which apply to each entity type separately.
    """
    if not scan_service:
        raise HTTPException(status_code=503, detail="Scan service not available")

    requested = search_request.entity_types or list(search_service.ENTITY_TYPES)
    unknown = [t for t in [*requested, *search_request.filters] if t not in search_service.ENTITY_TYPES]
    if unknown:
        raise HTTPException(
            status_code=400,
            detail=f"Unknown entity type: {', '.join(unknown)}. Filters are keyed by entity type.",
        )
    metadata = search_service.filter_metadata()
    sort_by = search_request.sort_by or "created_at"
    if not any(sort_by in metadata[t]["sort_fields"] for t in requested):
        raise HTTPException(status_code=400, detail=f"Cannot sort the requested entity types by '{sort_by}'")
    sort_order = search_request.sort_order.lower()
    if sort_order not in ("asc", "desc"):
        raise HTTPException(status_code=400, detail="sort_order must be 'asc' or 'desc'")
    try:
        filters = {t: search_service.validate_filters(t, f) for t, f in search_request.filters.items()}
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))

    try:
        results: Dict[str, List[Dict[str, Any]]] = {t: [] for t in search_service.ENTITY_TYPES}
        matched: Dict[str, int] = {t: 0 for t in search_service.ENTITY_TYPES}
        sorted_by: Dict[str, str] = {}
        end = search_request.offset + search_request.limit

        for entity in search_service.ENTITY_TYPES:
            if entity not in requested:
                continue
            records = [
                r for r in await search_service.collect(entity, scan_service, current_user)
                if search_service.matches(
                    r, filters.get(entity, {}), search_request.query, search_service.QUERY_FIELDS[entity]
                )
            ]
            # A type without the requested field keeps its own default order.
            field = sort_by if sort_by in metadata[entity]["sort_fields"] else metadata[entity]["default_sort"]
            sorted_by[entity] = field
            matched[entity] = len(records)
            page = search_service.sort_records(records, field, sort_order)[search_request.offset:end]
            # Search results identify findings; request payloads stay on the finding itself.
            results[entity] = [{k: v for k, v in r.items() if k != "payload"} for r in page]

        return {
            "query": search_request.query,
            "results": results,
            "total_count": sum(len(rows) for rows in results.values()),
            "matched": matched,
            "sorted_by": sorted_by,
            "sort_order": sort_order,
            "limit": search_request.limit,
            "offset": search_request.offset
        }
    except Exception as e:
        logger.error(f"Failed to perform advanced search: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to perform advanced search. Please check logs.")


@router.get("/suggestions")
async def get_search_suggestions(
    q: str = Query(..., description="Search query"),
    entity_type: Optional[str] = Query(None, description="Entity type filter"),
    current_user: Dict = Depends(require_permission(Permission.SCANS_READ))
) -> Dict[str, Any]:
    """Get search autocomplete suggestions."""
    if not scan_service:
        raise HTTPException(status_code=503, detail="Scan service not available")
    
    try:
        suggestions = []
        query_lower = q.lower()
        
        if not entity_type or entity_type == "scans":
            scans, _ = await scan_service.list_scans(limit=20, offset=0, requesting_user=current_user)
            for scan in scans:
                if query_lower in str(scan.target or "").lower():
                    suggestions.append({
                        "type": "scan",
                        "text": scan.target,
                        "id": scan.job_id
                    })
        
        if not entity_type or entity_type == "findings":
            all_scans, _ = await scan_service.list_scans(limit=10, offset=0, requesting_user=current_user)
            for scan in all_scans:
                findings = await scan_service.get_findings(scan.job_id, limit=50, offset=0, requesting_user=current_user)
                for index, finding in enumerate(findings):
                    vuln = str(finding.get("vulnerability") or "")
                    if query_lower in vuln.lower():
                        suggestions.append({
                            "type": "finding",
                            "text": vuln,
                            "id": f"{scan.job_id}_{index}"
                        })
        
        return {
            "query": q,
            "suggestions": suggestions[:20],  # Limit to 20
            "count": len(suggestions[:20])
        }
    except Exception as e:
        logger.error(f"Failed to get search suggestions: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to get search suggestions. Please check logs.")


@router.get("/saved-searches")
async def list_saved_searches(
    current_user: Dict = Depends(require_permission(Permission.SCANS_READ))
) -> Dict[str, Any]:
    """List saved searches for current user."""
    try:
        from siorf.storage.shared_db import shared_database
        db = shared_database()
        user_id = current_user.get("user_id", "default")
        
        rows = await db.fetchall(
            "SELECT * FROM saved_searches WHERE user_id = ? ORDER BY created_at DESC",
            (user_id,)
        )
        
        searches = []
        for row in rows:
            searches.append({
                "search_id": row["search_id"],
                "name": row["name"],
                "query": row.get("query"),
                "filters": json.loads(row["filters"]) if row["filters"] else {},
                "entity_types": json.loads(row["entity_types"]) if row["entity_types"] else [],
                "created_at": row["created_at"]
            })
        
        return {
            "searches": searches,
            "count": len(searches)
        }
    except Exception as e:
        logger.error(f"Failed to list saved searches: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to list saved searches. Please check logs.")


@router.post("/saved-searches")
async def save_search(
    search: SavedSearchCreate,
    current_user: Dict = Depends(require_permission(Permission.SCANS_CREATE))
) -> Dict[str, Any]:
    """Save a search."""
    try:
        from siorf.storage.shared_db import shared_database
        db = shared_database()
        user_id = current_user.get("user_id", "default")
        search_id = str(uuid.uuid4())
        
        await db.execute(
            """
            INSERT INTO saved_searches (
                search_id, user_id, name, query, filters, entity_types, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                search_id,
                user_id,
                search.name,
                search.query,
                json.dumps(search.filters),
                json.dumps(search.entity_types),
                time.time()
            )
        )
        
        return {
            "status": "success",
            "search_id": search_id,
            "search": {
                "search_id": search_id,
                "name": search.name
            }
        }
    except Exception as e:
        logger.error(f"Failed to save search: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to save search. Please check logs.")


@router.delete("/saved-searches/{search_id}")
async def delete_saved_search(
    search_id: str,
    current_user: Dict = Depends(require_permission(Permission.SCANS_DELETE))
) -> Dict[str, Any]:
    """Delete saved search."""
    try:
        from siorf.storage.shared_db import shared_database
        db = shared_database()
        user_id = current_user.get("user_id", "default")
        
        await db.execute(
            "DELETE FROM saved_searches WHERE search_id = ? AND user_id = ?",
            (search_id, user_id)
        )
        
        return {
            "status": "success",
            "message": f"Search {search_id} deleted"
        }
    except Exception as e:
        logger.error(f"Failed to delete saved search: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to delete saved search. Please check logs.")


@router.get("/filters/metadata")
async def get_filter_metadata(
    entity_type: str = Query(..., description="Entity type: scans, findings, binary_analysis"),
    current_user: Dict = Depends(require_permission(Permission.SCANS_READ))
) -> Dict[str, Any]:
    """Get filter metadata for entity type."""
    try:
        metadata = search_service.filter_metadata()

        if entity_type not in metadata:
            raise HTTPException(status_code=400, detail=f"Unknown entity type: {entity_type}")

        return {
            "entity_type": entity_type,
            "metadata": metadata[entity_type]
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to get filter metadata: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to get filter metadata. Please check logs.")
