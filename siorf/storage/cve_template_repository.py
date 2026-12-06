"""
CVE template repository - persistence for the CVE/NVD/OSV-derived template
library (cve_templates, cve_template_cpe_index, cve_template_sync_runs).

Raw SQL against the shared Database/PostgreSQLDatabase wrapper, following the
same pattern used throughout siorf.storage (see exploitdb_repository.py) -
no ORM layer in this codebase. `?` placeholders work against both backends;
PostgreSQLDatabase._convert_query() rewrites them to $1/$2/... internally.
"""

import json
import time
from typing import Any, Dict, List, Optional, Tuple


class CveTemplateRepository:
    """Read/write access to cve_templates, cve_template_cpe_index and
    cve_template_sync_runs."""

    def __init__(self, db):
        self.db = db

    # --- Tier 1: bulk metadata upsert -------------------------------------

    async def upsert_metadata_batch(self, records: List[Dict[str, Any]]) -> int:
        """
        Bulk upsert CVE/OSV/KEV metadata rows.

        Each record dict: cve_id, source, title, description, severity,
        cvss_score, cvss_vector, cwes (list), references (list),
        raw_ranges (dict - cpe_matches/affected_ranges/affected_versions,
        passed straight to siorf.intel.version_matcher).

        Deliberately does NOT touch tier/status/yaml_content in the UPDATE
        clause, so a prior Tier-2 "active" row's generated template survives
        a metadata re-sync of the same CVE.
        """
        now = time.time()
        count = 0
        for record in records:
            cve_id = str(record.get("cve_id") or "").upper()
            if not cve_id:
                continue
            await self.db.execute(
                """
                INSERT INTO cve_templates (
                    cve_id, source, title, description, severity, cvss_score,
                    cvss_vector, cwes, "references", raw_ranges, tier, status,
                    published_at, modified_at, generated_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'metadata', 'candidate', ?, ?, ?, ?)
                ON CONFLICT(cve_id) DO UPDATE SET
                    source=excluded.source,
                    title=excluded.title,
                    description=excluded.description,
                    severity=excluded.severity,
                    cvss_score=excluded.cvss_score,
                    cvss_vector=excluded.cvss_vector,
                    cwes=excluded.cwes,
                    "references"=excluded."references",
                    raw_ranges=excluded.raw_ranges,
                    published_at=excluded.published_at,
                    modified_at=excluded.modified_at,
                    updated_at=excluded.updated_at
                """,
                (
                    cve_id,
                    record.get("source", "unknown"),
                    record.get("title"),
                    record.get("description"),
                    record.get("severity"),
                    record.get("cvss_score"),
                    record.get("cvss_vector"),
                    json.dumps(record.get("cwes") or []),
                    json.dumps(record.get("references") or []),
                    json.dumps(record.get("raw_ranges") or {}),
                    record.get("published_at"),
                    record.get("modified_at"),
                    now,
                    now,
                ),
            )
            count += 1
        return count

    async def replace_cpe_index(self, cve_id: str, entries: List[Dict[str, Optional[str]]]) -> None:
        """Delete and re-insert the vendor/product/version-range rows for one
        CVE (mirrors exploitdb_repository's delete-then-insert cve map
        refresh)."""
        cve_id = cve_id.upper()
        await self.db.execute("DELETE FROM cve_template_cpe_index WHERE cve_id = ?", (cve_id,))
        for entry in entries:
            product = str(entry.get("cpe_product") or "").strip()
            if not product:
                continue
            await self.db.execute(
                """
                INSERT INTO cve_template_cpe_index
                    (cve_id, cpe_vendor, cpe_product, version_start, version_end)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    cve_id,
                    entry.get("cpe_vendor"),
                    product,
                    entry.get("version_start"),
                    entry.get("version_end"),
                ),
            )

    # --- Tier 2: active template upsert ------------------------------------

    async def upsert_active_template(self, cve_id: str, yaml_content: str) -> None:
        """Promote a CVE row to tier='active' with rendered YAML content.
        Assumes the row already exists from a metadata upsert in the same
        run (Tier 1 always runs before Tier 2 in CveTemplateGenerator)."""
        now = time.time()
        await self.db.execute(
            """
            UPDATE cve_templates
            SET tier = 'active', status = 'active', yaml_content = ?, updated_at = ?
            WHERE cve_id = ?
            """,
            (yaml_content, now, cve_id.upper()),
        )

    # --- Read side -----------------------------------------------------------

    async def search(
        self,
        q: Optional[str] = None,
        cve_id: Optional[str] = None,
        severity: Optional[str] = None,
        source: Optional[str] = None,
        tier: Optional[str] = None,
        status: Optional[str] = None,
        limit: int = 50,
        offset: int = 0,
    ) -> Tuple[List[Dict[str, Any]], int]:
        conditions: List[str] = []
        params: List[Any] = []
        if q:
            safe = q.strip()[:200].replace("%", "")
            conditions.append("(LOWER(cve_id) LIKE ? OR LOWER(title) LIKE ? OR LOWER(description) LIKE ?)")
            like = f"%{safe.lower()}%"
            params.extend([like, like, like])
        if cve_id:
            conditions.append("cve_id = ?")
            params.append(cve_id.upper())
        if severity:
            conditions.append("LOWER(severity) = ?")
            params.append(severity.lower())
        if source:
            conditions.append("source = ?")
            params.append(source)
        if tier:
            conditions.append("tier = ?")
            params.append(tier)
        if status:
            conditions.append("status = ?")
            params.append(status)
        where = (" WHERE " + " AND ".join(conditions)) if conditions else ""

        count_row = await self.db.fetchone(f"SELECT COUNT(*) AS count FROM cve_templates{where}", tuple(params))
        total = int(count_row["count"] if count_row else 0)

        rows = await self.db.fetchall(
            f"""
            SELECT id, cve_id, source, title, description, severity, cvss_score,
                   cvss_vector, cwes, "references", tier, status,
                   published_at, modified_at, generated_at, updated_at
            FROM cve_templates{where}
            ORDER BY updated_at DESC
            LIMIT ? OFFSET ?
            """,
            tuple([*params, limit, offset]),
        )
        return [self._decode(r, include_yaml=False, include_raw_ranges=False) for r in rows], total

    async def get(self, cve_id: str) -> Optional[Dict[str, Any]]:
        row = await self.db.fetchone(
            """
            SELECT id, cve_id, source, title, description, severity, cvss_score,
                   cvss_vector, cwes, "references", raw_ranges, tier, status,
                   yaml_content, published_at, modified_at, generated_at, updated_at
            FROM cve_templates WHERE cve_id = ?
            """,
            (cve_id.upper(),),
        )
        return self._decode(row, include_yaml=True, include_raw_ranges=True) if row else None

    async def stats(self) -> Dict[str, Any]:
        total_row = await self.db.fetchone("SELECT COUNT(*) AS count FROM cve_templates")
        by_severity = await self.db.fetchall(
            "SELECT COALESCE(severity, 'unknown') AS key, COUNT(*) AS count FROM cve_templates GROUP BY severity"
        )
        by_tier = await self.db.fetchall("SELECT tier AS key, COUNT(*) AS count FROM cve_templates GROUP BY tier")
        by_source = await self.db.fetchall("SELECT source AS key, COUNT(*) AS count FROM cve_templates GROUP BY source")
        by_status = await self.db.fetchall("SELECT status AS key, COUNT(*) AS count FROM cve_templates GROUP BY status")
        return {
            "total": int(total_row["count"] if total_row else 0),
            "by_severity": {r["key"]: r["count"] for r in by_severity},
            "by_tier": {r["key"]: r["count"] for r in by_tier},
            "by_source": {r["key"]: r["count"] for r in by_source},
            "by_status": {r["key"]: r["count"] for r in by_status},
        }

    async def find_candidates_by_product(self, product: str) -> List[Dict[str, Any]]:
        """SQL prefilter for the scan engine's guided-testing lookup: cheap
        indexed match by product name against active templates only. Callers
        must do the real version-range check in Python via
        siorf.intel.version_matcher against each candidate's raw_ranges
        (see orchestrator._run_cve_template_guided_testing)."""
        if not product:
            return []
        rows = await self.db.fetchall(
            """
            SELECT t.cve_id, t.severity, t.raw_ranges, t.yaml_content
            FROM cve_template_cpe_index idx
            JOIN cve_templates t ON t.cve_id = idx.cve_id
            WHERE LOWER(idx.cpe_product) = ? AND t.tier = 'active' AND t.status = 'active'
            """,
            (product.strip().lower(),),
        )
        decoded = []
        for row in rows:
            decoded.append({
                "cve_id": row["cve_id"],
                "severity": row.get("severity"),
                "raw_ranges": json.loads(row.get("raw_ranges") or "{}"),
                "yaml_content": row.get("yaml_content"),
            })
        return decoded

    def _decode(self, row: Dict[str, Any], include_yaml: bool, include_raw_ranges: bool) -> Dict[str, Any]:
        decoded = {
            "id": row.get("id"),
            "cve_id": row["cve_id"],
            "source": row.get("source"),
            "title": row.get("title"),
            "description": row.get("description"),
            "severity": row.get("severity"),
            "cvss_score": row.get("cvss_score"),
            "cvss_vector": row.get("cvss_vector"),
            "cwes": json.loads(row.get("cwes") or "[]"),
            "references": json.loads(row.get("references") or "[]"),
            "tier": row.get("tier"),
            "status": row.get("status"),
            "published_at": row.get("published_at"),
            "modified_at": row.get("modified_at"),
            "generated_at": row.get("generated_at"),
            "updated_at": row.get("updated_at"),
        }
        if include_yaml:
            decoded["yaml_content"] = row.get("yaml_content")
        if include_raw_ranges:
            decoded["raw_ranges"] = json.loads(row.get("raw_ranges") or "{}")
        return decoded

    # --- Sync run tracking (mirrors reeval_runs) ----------------------------

    async def create_sync_run(self, run_id: str, trigger_source: str) -> None:
        await self.db.execute(
            """
            INSERT INTO cve_template_sync_runs (run_id, trigger_source, started_at, status)
            VALUES (?, ?, ?, 'running')
            """,
            (run_id, trigger_source, time.time()),
        )

    async def update_sync_run(self, run_id: str, **fields: Any) -> None:
        if not fields:
            return
        allowed = {
            "finished_at", "records_processed", "templates_created", "templates_updated",
            "tier1_count", "tier2_count", "status", "error",
        }
        set_clauses = []
        params: List[Any] = []
        for key, value in fields.items():
            if key not in allowed:
                continue
            set_clauses.append(f"{key} = ?")
            params.append(value)
        if not set_clauses:
            return
        params.append(run_id)
        await self.db.execute(
            f"UPDATE cve_template_sync_runs SET {', '.join(set_clauses)} WHERE run_id = ?",
            tuple(params),
        )

    async def get_sync_run(self, run_id: str) -> Optional[Dict[str, Any]]:
        return await self.db.fetchone("SELECT * FROM cve_template_sync_runs WHERE run_id = ?", (run_id,))

    async def list_sync_runs(self, limit: int = 20) -> List[Dict[str, Any]]:
        return await self.db.fetchall(
            "SELECT * FROM cve_template_sync_runs ORDER BY started_at DESC LIMIT ?",
            (limit,),
        )
