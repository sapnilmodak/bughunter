"""
Re-evaluation service - keeps a small findings-by-technology index current,
and re-scores previously-stored findings' exploit-intelligence after an
operator explicitly runs an ExploitDB/CVE feed sync.

This is opt-in (config flag `reeval.post_sync_enabled`, default False) and
explicitly distinct from ContinuousScanLoop's `airgapped` flag - airgapped
still means exactly what it means today ("loop-triggered scans must not
reach exploit-db/CVE feeds"). This hook only ever runs after an operator
explicitly triggered a sync, never on its own schedule, and never triggers a
new scan - it only re-scores findings already sitting in previously-completed
scans.
"""

from __future__ import annotations

import time
import uuid
from typing import Any, Dict, List, Optional

from siorf.intel.feed_manager import FeedIntelStore
from siorf.intel.version_matcher import match_product_version_bulk
from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)


class ReevalService:
    def __init__(self, db: Any, scan_service: Any, feed_store: Optional[FeedIntelStore] = None):
        self.db = db
        self.scan_service = scan_service
        self.feed_store = feed_store or FeedIntelStore()

    async def index_scan_findings(self, scan_id: str, findings: List[Dict[str, Any]]) -> int:
        """Populate/refresh finding_tech_index rows for one scan's findings,
        from each finding's evidence.product/evidence.version/cve_ids fields.
        Called at end-of-scan. Returns count indexed. Findings lacking a
        product+version pair are skipped (nothing to index for them)."""
        import json

        indexed = 0
        now = time.time()
        for index, finding in enumerate(findings):
            if not isinstance(finding, dict):
                continue
            evidence = finding.get("evidence") if isinstance(finding.get("evidence"), dict) else {}
            product = evidence.get("product")
            version = evidence.get("version")
            if not product or not version:
                continue
            cve_ids = list(finding.get("cve_ids") or [])
            try:
                await self.db.execute(
                    """
                    INSERT INTO finding_tech_index (
                        scan_id, finding_index, finding_id, product, version, cve_ids, indexed_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(scan_id, finding_index) DO UPDATE SET
                        product = excluded.product,
                        version = excluded.version,
                        cve_ids = excluded.cve_ids,
                        indexed_at = excluded.indexed_at
                    """,
                    (
                        scan_id,
                        index,
                        f"{scan_id}_{index}",
                        str(product),
                        str(version),
                        json.dumps(cve_ids),
                        now,
                    ),
                )
                indexed += 1
            except Exception as exc:  # noqa: BLE001
                logger.warning(f"Failed to index finding {scan_id}_{index} for tech index: {exc}")
        return indexed

    async def reevaluate_after_sync(self, trigger_source: str) -> Dict[str, Any]:
        """
        1. Insert a reeval_runs row.
        2. Read distinct (scan_id, finding_index, product, version, cve_ids)
           rows from finding_tech_index.
        3. For each row, match_product_version_bulk(product, version, ...).
        4. For exact_version_in_range matches, update that finding's
           evidence.version_match in place, batched per scan_id.
        5. Update reeval_runs row with finished_at/counts.
        """
        import json

        run_id = f"reeval-{uuid.uuid4().hex[:12]}"
        started_at = time.time()
        try:
            await self.db.execute(
                "INSERT INTO reeval_runs (run_id, trigger_source, started_at, findings_scanned, findings_updated) "
                "VALUES (?, ?, ?, 0, 0)",
                (run_id, trigger_source, started_at),
            )
        except Exception as exc:  # noqa: BLE001
            logger.warning(f"Failed to record reeval_runs start for {run_id}: {exc}")

        findings_scanned = 0
        findings_updated = 0
        error: Optional[str] = None

        try:
            rows = await self.db.fetchall(
                "SELECT scan_id, finding_index, product, version, cve_ids FROM finding_tech_index"
            )
            by_scan: Dict[str, List[Dict[str, Any]]] = {}
            for row in rows:
                by_scan.setdefault(row["scan_id"], []).append(row)

            for scan_id, scan_rows in by_scan.items():
                findings = await self.scan_service.get_findings(scan_id, limit=10000, offset=0)
                changed = False
                for row in scan_rows:
                    findings_scanned += 1
                    finding_index = row["finding_index"]
                    if not (0 <= finding_index < len(findings)):
                        continue
                    cve_ids = json.loads(row["cve_ids"]) if row.get("cve_ids") else []
                    if not cve_ids:
                        continue
                    records = self.feed_store.lookup_many(cve_ids)
                    matches = match_product_version_bulk(row["product"], row["version"], records)
                    if not matches:
                        continue
                    finding = findings[finding_index]
                    evidence = finding.get("evidence") if isinstance(finding.get("evidence"), dict) else {}
                    if evidence.get("version_match") == matches[0]:
                        continue
                    finding["evidence"] = {**evidence, "version_match": matches[0]}
                    findings[finding_index] = finding
                    changed = True
                    findings_updated += 1
                if changed:
                    await self.scan_service.replace_findings(scan_id, findings)
        except Exception as exc:  # noqa: BLE001
            error = str(exc)
            logger.error(f"Reevaluation run {run_id} failed: {exc}", exc_info=True)

        finished_at = time.time()
        try:
            await self.db.execute(
                "UPDATE reeval_runs SET finished_at = ?, findings_scanned = ?, findings_updated = ?, error = ? "
                "WHERE run_id = ?",
                (finished_at, findings_scanned, findings_updated, error, run_id),
            )
        except Exception as exc:  # noqa: BLE001
            logger.warning(f"Failed to record reeval_runs completion for {run_id}: {exc}")

        return {
            "run_id": run_id,
            "findings_scanned": findings_scanned,
            "findings_updated": findings_updated,
            "error": error,
        }
