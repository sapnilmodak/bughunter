"""
Search Service - record collection, filtering and sorting shared by search and export.

Visibility is always the caller's: scans and findings come from ScanService with
requesting_user, binary analyses are limited to the uploader unless the caller is admin.
"""

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

ENTITY_TYPES = ("scans", "findings", "binary_analysis")
MAX_ROWS = 10000

SCAN_STATUSES = ["pending", "running", "paused", "completed", "failed", "cancelled"]
SEVERITIES = ["critical", "high", "medium", "low", "info"]
BINARY_STATUSES = ["running", "completed", "failed"]
ANALYSIS_TYPES = ["static", "dynamic", "comprehensive"]


def finding_statuses() -> List[str]:
    from siorf.api.routers.findings import VALID_FINDING_STATUSES

    return sorted(VALID_FINDING_STATUSES)


def filter_metadata() -> Dict[str, Dict[str, Any]]:
    """What search and export actually accept, per entity type."""
    def select(name: str, options: List[str]) -> Dict[str, Any]:
        return {"name": name, "type": "select", "options": options}

    def text(name: str) -> Dict[str, Any]:
        return {"name": name, "type": "text"}

    dates = [{"name": "created_after", "type": "date"}, {"name": "created_before", "type": "date"}]
    return {
        "scans": {
            "filters": [select("status", SCAN_STATUSES), text("target"), *dates],
            "sort_fields": ["created_at", "updated_at", "target"],
            "default_sort": "created_at",
        },
        "findings": {
            "filters": [
                select("severity", SEVERITIES), text("vulnerability"), select("status", finding_statuses()),
                text("endpoint"), text("scan_id"), *dates,
            ],
            "sort_fields": ["severity", "created_at", "vulnerability"],
            "default_sort": "severity",
        },
        "binary_analysis": {
            "filters": [select("status", BINARY_STATUSES), select("analysis_type", ANALYSIS_TYPES), text("file_path"), *dates],
            "sort_fields": ["created_at", "updated_at", "file_path"],
            "default_sort": "created_at",
        },
    }


def _timestamp(value: Any) -> float:
    if isinstance(value, bool):
        raise ValueError("not a date")
    if isinstance(value, (int, float)):
        return float(value)
    parsed = datetime.fromisoformat(str(value).strip().replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.timestamp()


def _status_key(value: Any) -> str:
    return str(value or "").strip().lower().replace("_", "-")


def validate_filters(entity: str, filters: Any) -> Dict[str, Any]:
    """Normalize one entity's filters. Raises ValueError on anything that would otherwise be ignored."""
    if not isinstance(filters, dict):
        raise ValueError(f"Filters for {entity} must be an object")
    known = {f["name"]: f for f in filter_metadata()[entity]["filters"]}
    result: Dict[str, Any] = {}
    for name, value in filters.items():
        if value is None or value == "" or value == []:
            continue
        spec = known.get(name)
        if spec is None:
            raise ValueError(f"Unknown filter '{name}' for {entity}. Supported: {', '.join(known)}")
        if spec["type"] == "date":
            try:
                stamp = _timestamp(value)
            except (TypeError, ValueError):
                raise ValueError(f"Filter '{name}' must be a date (YYYY-MM-DD) or a unix timestamp")
            # A bare day as the upper bound includes that whole day.
            if name == "created_before" and isinstance(value, str) and len(value.strip()) == 10:
                stamp += 86399.999
            result[name] = stamp
        elif spec["type"] == "select":
            values = value if isinstance(value, list) else [value]
            allowed = {_status_key(o) for o in spec["options"]}
            keys = {_status_key(v) for v in values}
            if not keys <= allowed:
                raise ValueError(f"Filter '{name}' for {entity} must be chosen from {', '.join(spec['options'])}")
            result[name] = keys
        else:
            if not isinstance(value, str):
                raise ValueError(f"Filter '{name}' must be a string")
            result[name] = value
    return result


def matches(record: Dict[str, Any], filters: Dict[str, Any], query: Optional[str] = None,
            query_fields: tuple = ()) -> bool:
    if query:
        needle = query.lower()
        if not any(needle in str(record.get(f) or "").lower() for f in query_fields):
            return False
    for name, wanted in filters.items():
        if name in ("created_after", "created_before"):
            stamp = record.get("created_at")
            if not isinstance(stamp, (int, float)):
                return False
            if (name == "created_after" and stamp < wanted) or (name == "created_before" and stamp > wanted):
                return False
        elif isinstance(wanted, set):
            field = "state" if name == "status" and "state" in record else name
            if _status_key(record.get(field)) not in wanted:
                return False
        elif name == "scan_id":
            if str(record.get(name) or "") != wanted:
                return False
        elif wanted.lower() not in str(record.get(name) or "").lower():
            return False
    return True


def sort_records(records: List[Dict[str, Any]], field: str, order: str) -> List[Dict[str, Any]]:
    """Sort by one field; records missing the value stay last. For severity, "desc" is most severe first."""
    def key(record: Dict[str, Any]):
        value = record.get(field)
        if field == "severity":
            name = str(value or "").lower()
            return len(SEVERITIES) - SEVERITIES.index(name) if name in SEVERITIES else None
        if value is None or value == "":
            return None
        if field in ("created_at", "updated_at"):
            return value if isinstance(value, (int, float)) else None
        return str(value).lower()

    present = [r for r in records if key(r) is not None]
    missing = [r for r in records if key(r) is None]
    present.sort(key=key, reverse=order == "desc")
    return present + missing


QUERY_FIELDS = {
    "scans": ("target",),
    "findings": ("vulnerability", "endpoint"),
    "binary_analysis": ("file_path",),
}


async def collect_scans(scan_service: Any, user: Dict[str, Any]) -> List[Dict[str, Any]]:
    scans, _ = await scan_service.list_scans(limit=MAX_ROWS, offset=0, requesting_user=user)
    return [
        {
            "type": "scan",
            "id": s.job_id,
            "target": s.target,
            "state": s.state.value,
            "created_at": getattr(s, "created_at", None),
            "updated_at": getattr(s, "updated_at", None),
        }
        for s in scans
    ]


async def collect_findings(scan_service: Any, user: Dict[str, Any]) -> List[Dict[str, Any]]:
    scans, _ = await scan_service.list_scans(limit=MAX_ROWS, offset=0, requesting_user=user)
    records: List[Dict[str, Any]] = []
    for scan in scans:
        findings = await scan_service.get_findings(scan.job_id, limit=MAX_ROWS, offset=0, requesting_user=user)
        for index, finding in enumerate(findings):
            lifecycle = finding.get("lifecycle") if isinstance(finding.get("lifecycle"), dict) else {}
            stamp = finding.get("timestamp")
            records.append({
                "type": "finding",
                "id": f"{scan.job_id}_{index}",
                "scan_id": scan.job_id,
                "finding_index": index,
                "vulnerability": finding.get("vulnerability") or finding.get("type") or "",
                "severity": finding.get("severity") or "",
                "status": finding.get("status") or lifecycle.get("status") or "open",
                "endpoint": finding.get("endpoint") or "",
                "parameter": finding.get("parameter"),
                "method": finding.get("method"),
                "payload": finding.get("payload"),
                "confidence": finding.get("confidence"),
                "created_at": stamp if isinstance(stamp, (int, float)) else getattr(scan, "created_at", None),
            })
    return records


async def collect_binary_analyses(user: Dict[str, Any]) -> List[Dict[str, Any]]:
    from siorf.api.services.binary_analysis_service import get_binary_analysis_service

    service = await get_binary_analysis_service()
    # Same visibility rule as the binary analysis list: non-admins see their own.
    is_admin = str(user.get("role", "")).lower() == "admin"
    analyses = await service.list_analyses(
        limit=MAX_ROWS, offset=0, uploaded_by=None if is_admin else user.get("user_id"),
    )
    return [
        {
            "type": "binary_analysis",
            "id": a["analysis_id"],
            "file_path": a.get("file_path") or "",
            "status": a.get("status") or "",
            "analysis_type": a.get("analysis_type") or "",
            "created_at": a.get("created_at"),
            "updated_at": a.get("updated_at"),
        }
        for a in analyses
    ]


async def collect(entity: str, scan_service: Any, user: Dict[str, Any]) -> List[Dict[str, Any]]:
    if entity == "scans":
        return await collect_scans(scan_service, user)
    if entity == "findings":
        return await collect_findings(scan_service, user)
    return await collect_binary_analyses(user)
