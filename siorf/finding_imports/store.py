"""Persistence of imports. Every query is scoped by workspace_id.

Text from reports is untrusted and may carry credentials, so it is redacted before it is stored.
Writes do not rely on ``db.transaction()``; a failed import is removed explicitly.
"""
from __future__ import annotations

import json
import time
import uuid
from typing import Any, Dict, List, Optional

from siorf.finding_imports.models import SEVERITIES, ParsedFinding, ParseResult
from siorf.finding_imports.schema import DDL
from siorf.intelligence import normalize as nz

_CHUNK = 50          # 18 columns * 50 rows stays under SQLite's 999-parameter limit of old builds
_COLUMNS = ("finding_id", "import_id", "workspace_id", "position", "severity", "severity_rank", "title", "target",
            "target_kind", "rule_id", "description", "remediation", "cves", "cwes", "cvss_score", "cvss_vector",
            "location", "evidence")


class DuplicateImport(Exception):
    def __init__(self, existing: Dict[str, Any]):
        super().__init__(f"This file was already imported as '{existing['filename']}' (import {existing['import_id']}).")
        self.existing = existing


def _clean(text: str) -> str:
    # PostgreSQL rejects NUL in TEXT.
    return nz.redact(str(text or "").replace("\x00", ""))


class ImportStore:
    def __init__(self, db: Any):
        self.db = db
        self._ready = False

    async def ensure_schema(self) -> None:
        if self._ready:
            return
        for statement in DDL:
            await self.db.execute(statement)
        self._ready = True

    async def find_by_content(self, ws: str, project: str, sha256: str) -> Optional[Dict[str, Any]]:
        await self.ensure_schema()
        return await self.db.fetchone(
            "SELECT * FROM fi_imports WHERE workspace_id=? AND project=? AND content_sha256=?", (ws, project, sha256))

    async def create(self, ws: str, project: str, filename: str, sha256: str, result: ParseResult,
                     actor: str) -> Dict[str, Any]:
        existing = await self.find_by_content(ws, project, sha256)
        if existing:
            raise DuplicateImport(existing)
        import_id = str(uuid.uuid4())
        counts = {s: 0 for s in SEVERITIES}
        rows = [self._row(import_id, ws, i, f) for i, f in enumerate(result.findings)]
        for row in rows:
            counts[row[4]] += 1
        if result.skipped:
            status = "partial" if rows else "failed"
        else:
            status = "completed"
        now = time.time()
        try:
            # 'storing' rows are invisible to readers until every finding is written.
            await self.db.execute(
                "INSERT INTO fi_imports (import_id, workspace_id, project, filename, content_sha256, format_id, tool, status, "
                "finding_count, skipped_count, severity_counts, warnings, batch_id, created_by, created_at, updated_at) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (import_id, ws, project, filename, sha256, result.format_id, _clean(result.tool)[:120], "storing",
                 len(rows), result.skipped, json.dumps(counts),
                 json.dumps([_clean(w)[:500] for w in result.warnings[:50]]), None, actor, now, now))
        except Exception:
            existing = await self.find_by_content(ws, project, sha256)      # lost a race on the unique key
            if existing:
                raise DuplicateImport(existing) from None
            raise
        try:
            placeholders = "(" + ",".join("?" * len(_COLUMNS)) + ")"
            for start in range(0, len(rows), _CHUNK):
                chunk = rows[start:start + _CHUNK]
                await self.db.execute(
                    f"INSERT INTO fi_findings ({','.join(_COLUMNS)}) VALUES {','.join([placeholders] * len(chunk))}",
                    tuple(value for row in chunk for value in row))
            await self.db.execute("UPDATE fi_imports SET status=?, updated_at=? WHERE import_id=?",
                                  (status, time.time(), import_id))
        except BaseException:
            await self.delete(ws, import_id)
            raise
        return await self.get(ws, import_id)

    @staticmethod
    def _row(import_id: str, ws: str, position: int, f: ParsedFinding) -> tuple:
        severity = f.severity if f.severity in SEVERITIES else "unknown"
        cves, cwes, _ = nz.extract_refs({"cves": f.cves, "cwes": f.cwes})
        score = f.cvss_score
        score = float(score) if isinstance(score, (int, float)) and 0 <= float(score) <= 10 else None
        return (str(uuid.uuid4()), import_id, ws, position, severity, SEVERITIES.index(severity), _clean(f.title),
                _clean(f.target), f.target_kind, _clean(f.rule_id), _clean(f.description), _clean(f.remediation),
                json.dumps(cves), json.dumps(cwes), score, _clean(f.cvss_vector), _clean(f.location), _clean(f.evidence))

    async def get(self, ws: str, import_id: str) -> Optional[Dict[str, Any]]:
        await self.ensure_schema()
        return await self.db.fetchone(
            "SELECT * FROM fi_imports WHERE workspace_id=? AND import_id=? AND status<>'storing'", (ws, import_id))

    async def list(self, ws: str, limit: int, offset: int) -> Dict[str, Any]:
        await self.ensure_schema()
        where = "FROM fi_imports WHERE workspace_id=? AND status<>'storing'"
        total = await self.db.fetchone(f"SELECT COUNT(*) AS c {where}", (ws,))
        rows = await self.db.fetchall(
            f"SELECT * {where} ORDER BY created_at DESC, import_id LIMIT ? OFFSET ?", (ws, limit, offset))
        return {"items": rows, "total": int(total["c"])}

    async def findings(self, ws: str, import_id: str, limit: int, offset: int,
                       severity: Optional[str] = None) -> Dict[str, Any]:
        where, params = "FROM fi_findings WHERE workspace_id=? AND import_id=?", [ws, import_id]
        if severity:
            where += " AND severity=?"
            params.append(severity)
        total = await self.db.fetchone(f"SELECT COUNT(*) AS c {where}", tuple(params))
        rows = await self.db.fetchall(
            f"SELECT * {where} ORDER BY severity_rank, position LIMIT ? OFFSET ?", (*params, limit, offset))
        items: List[Dict[str, Any]] = []
        for r in rows:
            item = {k: r[k] for k in _COLUMNS if k not in ("import_id", "workspace_id", "position", "severity_rank")}
            item["cves"], item["cwes"] = json.loads(r["cves"]), json.loads(r["cwes"])
            items.append(item)
        return {"items": items, "total": int(total["c"])}

    async def set_batch(self, ws: str, import_id: str, batch_id: str) -> None:
        # updated_at is left alone: it marks when the findings changed, which incremental ingestion relies on.
        await self.db.execute("UPDATE fi_imports SET batch_id=? WHERE workspace_id=? AND import_id=?",
                              (batch_id, ws, import_id))

    async def delete(self, ws: str, import_id: str) -> None:
        await self.db.execute("DELETE FROM fi_findings WHERE workspace_id=? AND import_id=?", (ws, import_id))
        await self.db.execute("DELETE FROM fi_imports WHERE workspace_id=? AND import_id=?", (ws, import_id))
