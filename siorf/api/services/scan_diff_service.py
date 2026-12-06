"""
Scan Diff Service - compares two scans of the same type (SAST, SCA, or
secrets) and reports which findings are newly introduced, which were
fixed, and which persisted unchanged, at the granularity CI/CD gates need
(e.g. block a build only on what it actually introduced).

Finding-identity matching is scan-type-specific because each engine's
finding shape is different (SASTFinding: rule_id+file+line, SCAFinding:
vulnerability_id+package, SecretFinding: rule_id+file+line) - there is no
universal identity key across scan types, so this service does not
attempt to diff across different scan_type values.

Matching is deliberately conservative: an identity key that doesn't
stably match the same logical finding across scans produces a false
"fixed" + false "newly_introduced" pair rather than a false "persisted" -
noisier, but not confidently wrong.

Tenant isolation: given a ``scope`` (the HTTP routes always pass one), both scans
must be visible in it, and a cached diff is readable only by the tenant both
scans belonged to. Any other diff, including one cached before tenant
isolation, is for administrators only.
"""

from __future__ import annotations

import time
import uuid
from typing import Any, Dict, List, Optional, Tuple

from siorf.api.auth.rbac import TenantScope
from siorf.storage.database import Database
from siorf.storage.postgres import PostgreSQLDatabase
from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)

# Maps scan_type -> (identity_key_fn, service_module_path, service_class_name,
# get_scan_method_name). Deliberately explicit rather than reflective, so an
# unsupported scan_type fails with a clear error instead of a confusing
# AttributeError deep in per-service internals.
_IDENTITY_KEY_FIELDS: Dict[str, Tuple[str, ...]] = {
    "sast": ("rule_id", "file", "line"),
    "secrets": ("rule_id", "file", "line"),
    "sca": ("vulnerability_id", "package"),
}

_SERVICE_LOOKUP: Dict[str, Tuple[str, str]] = {
    "sast": ("siorf.api.services.sast_service", "get_sast_service"),
    "secrets": ("siorf.api.services.secrets_service", "get_secrets_service"),
    "sca": ("siorf.api.services.sca_service", "get_sca_service"),
}


class ScanNotComparableError(ValueError):
    """The two scans exist but a diff between them would not mean anything."""


def _scan_target(file_path: Any) -> str:
    """What a stored scan looked at, independent of the revision scanned.

    Git scans are stored as ``git:<repo_url>@<commit>``; uploads carry only the
    uploaded file name.
    """
    path = str(file_path or "").strip()
    if not path.startswith("git:"):
        return path
    url = path.rsplit("@", 1)[0] if "@" in path else path
    url = url.rstrip("/")
    return url[:-4] if url.endswith(".git") else url


def _require_comparable(baseline: Dict[str, Any], current: Dict[str, Any]) -> None:
    """Both scans must have completed and must have scanned the same target.

    Otherwise a failed, unfinished or unrelated current scan has no findings in
    common with the baseline and every baseline finding would be reported fixed.
    """
    for label, scan in (("baseline", baseline), ("current", current)):
        state = str(scan.get("status") or "unknown")
        if state != "completed":
            raise ScanNotComparableError(
                f"{label} scan {scan.get('scan_id')!r} is not completed (status: {state}); "
                "findings cannot be compared"
            )
    same_content = bool(baseline.get("file_hash")) and baseline.get("file_hash") == current.get("file_hash")
    target = _scan_target(baseline.get("file_path"))
    if not same_content and (not target or target != _scan_target(current.get("file_path"))):
        raise ScanNotComparableError(
            f"scans are of different targets ({baseline.get('file_path')!r} and "
            f"{current.get('file_path')!r}); findings cannot be compared"
        )


def _finding_identity(scan_type: str, finding: Dict[str, Any]) -> Optional[Tuple[Any, ...]]:
    fields = _IDENTITY_KEY_FIELDS.get(scan_type)
    if fields is None:
        return None
    key = tuple(finding.get(f) for f in fields)
    if any(v is None for v in key):
        # A finding missing one of its identity fields can't be matched
        # reliably - excluded from matching (treated as unmatched on both
        # sides) rather than matched on a partial/None key that could
        # collide with unrelated findings.
        return None
    return key


class ScanDiffService:
    """Service layer for cross-scan regression/diff comparison."""

    def __init__(self, db: "Database | PostgreSQLDatabase"):
        self.db = db
        self.logger = Logger.get_logger(__name__)

    async def _ensure_table_exists(self) -> None:
        if hasattr(self.db, "__await__"):
            self.db = await self.db
        if hasattr(self.db, "connect"):
            try:
                if hasattr(self.db, "_conn") and self.db._conn is None:
                    await self.db.connect()
                elif hasattr(self.db, "_pool") and self.db._pool is None:
                    await self.db.connect()
                elif not hasattr(self.db, "_conn") and not hasattr(self.db, "_pool"):
                    await self.db.connect()
            except Exception:
                pass

    async def _load_scan(
        self, scan_type: str, scan_id: str, scope: Optional[TenantScope] = None
    ) -> Optional[Dict[str, Any]]:
        if scan_type not in _SERVICE_LOOKUP:
            raise ValueError(
                f"Unsupported scan_type {scan_type!r}; diff-aware scanning currently supports: "
                f"{sorted(_SERVICE_LOOKUP.keys())}"
            )
        module_path, factory_name = _SERVICE_LOOKUP[scan_type]
        import importlib
        module = importlib.import_module(module_path)
        factory = getattr(module, factory_name)
        service = await factory()
        scan = await service.get_scan(scan_id)
        if scan is None or (scope is not None and not scope.allows(scan.get("tenant_workspace_id"))):
            return None
        return scan

    @staticmethod
    def _findings_of(scan: Dict[str, Any]) -> List[Dict[str, Any]]:
        results = scan.get("results") or {}
        findings = results.get("findings")
        return findings if isinstance(findings, list) else []

    async def diff_scans(
        self, scan_type: str, baseline_scan_id: str, current_scan_id: str,
        scope: Optional[TenantScope] = None,
    ) -> Dict[str, Any]:
        """
        Returns {newly_introduced, fixed, persisted, unmatched_baseline,
        unmatched_current, baseline_scan_id, current_scan_id, scan_type}.

        unmatched_* holds findings that could not be assigned an identity
        key (see _finding_identity) - surfaced separately rather than
        silently dropped or silently bucketed as new/fixed.

        Raises ScanNotComparableError (a ValueError) unless both scans completed
        and scanned the same target.
        """
        baseline = await self._load_scan(scan_type, baseline_scan_id, scope)
        if baseline is None:
            raise ValueError(f"baseline_scan_id {baseline_scan_id!r} not found for scan_type {scan_type!r}")

        current = await self._load_scan(scan_type, current_scan_id, scope)
        if current is None:
            raise ValueError(f"current_scan_id {current_scan_id!r} not found for scan_type {scan_type!r}")

        _require_comparable(baseline, current)
        tenant = baseline.get("tenant_workspace_id")
        if tenant != current.get("tenant_workspace_id"):
            tenant = None  # a legacy scan is mixed in: the cached diff stays administrator-only
        baseline_findings = self._findings_of(baseline)
        current_findings = self._findings_of(current)

        baseline_by_key: Dict[Tuple[Any, ...], Dict[str, Any]] = {}
        unmatched_baseline: List[Dict[str, Any]] = []
        for f in baseline_findings:
            key = _finding_identity(scan_type, f)
            if key is None:
                unmatched_baseline.append(f)
            else:
                baseline_by_key[key] = f

        current_by_key: Dict[Tuple[Any, ...], Dict[str, Any]] = {}
        unmatched_current: List[Dict[str, Any]] = []
        for f in current_findings:
            key = _finding_identity(scan_type, f)
            if key is None:
                unmatched_current.append(f)
            else:
                current_by_key[key] = f

        baseline_keys = set(baseline_by_key.keys())
        current_keys = set(current_by_key.keys())

        newly_introduced = [current_by_key[k] for k in (current_keys - baseline_keys)]
        fixed = [baseline_by_key[k] for k in (baseline_keys - current_keys)]
        persisted = [current_by_key[k] for k in (baseline_keys & current_keys)]

        return {
            "scan_type": scan_type,
            "tenant_workspace_id": tenant,
            "baseline_scan_id": baseline_scan_id,
            "current_scan_id": current_scan_id,
            "scanned_target": str(current.get("file_path") or ""),
            "newly_introduced": newly_introduced,
            "fixed": fixed,
            "persisted": persisted,
            "unmatched_baseline": unmatched_baseline,
            "unmatched_current": unmatched_current,
            "summary": {
                "newly_introduced_count": len(newly_introduced),
                "fixed_count": len(fixed),
                "persisted_count": len(persisted),
                "unmatched_baseline_count": len(unmatched_baseline),
                "unmatched_current_count": len(unmatched_current),
            },
        }

    async def save_diff(self, diff_result: Dict[str, Any]) -> str:
        """Persist a computed diff to the cache table and return its diff_id."""
        import json

        await self._ensure_table_exists()
        diff_id = str(uuid.uuid4())
        now = time.time()
        await self.db.execute(
            """
            INSERT INTO scan_diff_cache (
                diff_id, scan_type, baseline_scan_id, current_scan_id, result, created_at
            ) VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                diff_id,
                diff_result["scan_type"],
                diff_result["baseline_scan_id"],
                diff_result["current_scan_id"],
                json.dumps(diff_result),
                now,
            ),
        )
        return diff_id

    async def get_cached_diff(
        self, diff_id: str, scope: Optional[TenantScope] = None
    ) -> Optional[Dict[str, Any]]:
        import json

        await self._ensure_table_exists()
        row = await self.db.fetchone(
            "SELECT * FROM scan_diff_cache WHERE diff_id = ?", (diff_id,)
        )
        if not row:
            return None
        result = json.loads(row["result"]) if row["result"] else {}
        if scope is not None and not scope.allows(result.get("tenant_workspace_id")):
            return None
        return {
            "diff_id": row["diff_id"],
            "scan_type": row["scan_type"],
            "baseline_scan_id": row["baseline_scan_id"],
            "current_scan_id": row["current_scan_id"],
            "created_at": row["created_at"],
            **result,
        }


_scan_diff_service: Optional[ScanDiffService] = None


async def get_scan_diff_service() -> ScanDiffService:
    """FastAPI DI provider, mirrors get_sast_service()."""
    global _scan_diff_service
    from siorf.api.dependencies import get_database

    if _scan_diff_service is None:
        db = await get_database()
        _scan_diff_service = ScanDiffService(db)
    return _scan_diff_service
