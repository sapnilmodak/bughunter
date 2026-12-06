"""Persist workbench pipeline runs for audit and replay of metadata."""

from __future__ import annotations

import json
import time
import uuid
from typing import Any, Dict, List, Optional

from siorf.storage.database_factory import create_database
from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)

MAX_BUNDLE_CHARS = 450_000


async def save_workbench_run(
    scan_id: str,
    user_id: Optional[str],
    result: Dict[str, Any],
    report_format: str,
) -> str:
    db = create_database()
    run_id = str(uuid.uuid4())
    now = time.time()
    stages_json = json.dumps(result.get("stages") or [], default=str)
    summary = {
        "elapsed_seconds": result.get("elapsed_seconds"),
        "markdown_chars": len(result.get("markdown") or ""),
        "report_chars": len(result.get("report") or "") if result.get("report") else 0,
        "report_error": result.get("report_error"),
        "scan_id": result.get("scan_id"),
    }
    summary_json = json.dumps(summary, default=str)
    bundle = result.get("bundle")
    bundle_str = json.dumps(bundle, default=str) if bundle is not None else None
    if bundle_str and len(bundle_str) > MAX_BUNDLE_CHARS:
        bundle_str = bundle_str[:MAX_BUNDLE_CHARS] + "\n/* truncated */"
    report_ok = 1 if (result.get("report") and not result.get("report_error")) else 0
    await db.execute(
        """
        INSERT INTO workbench_runs (
            run_id, scan_id, user_id, created_at, stages_json, summary_json,
            bundle_json, report_available, report_format, report_error, elapsed_seconds
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            run_id,
            scan_id,
            user_id or "",
            now,
            stages_json,
            summary_json,
            bundle_str,
            report_ok,
            report_format,
            result.get("report_error"),
            float(result.get("elapsed_seconds") or 0),
        ),
    )
    logger.info("Workbench run persisted run_id=%s scan_id=%s", run_id, scan_id)
    return run_id


async def list_workbench_runs(scan_id: str, limit: int = 20) -> List[Dict[str, Any]]:
    db = create_database()
    rows = await db.fetchall(
        """
        SELECT run_id, scan_id, user_id, created_at, summary_json, report_available, report_format, elapsed_seconds
        FROM workbench_runs WHERE scan_id = ? ORDER BY created_at DESC LIMIT ?
        """,
        (scan_id, min(limit, 100)),
    )
    out: List[Dict[str, Any]] = []
    for row in rows or []:
        summ = {}
        try:
            summ = json.loads(row["summary_json"]) if row.get("summary_json") else {}
        except (json.JSONDecodeError, TypeError):
            pass
        out.append(
            {
                "run_id": row["run_id"],
                "scan_id": row["scan_id"],
                "user_id": row.get("user_id"),
                "created_at": row["created_at"],
                "summary": summ,
                "report_available": bool(row.get("report_available")),
                "report_format": row.get("report_format"),
                "elapsed_seconds": row.get("elapsed_seconds"),
            }
        )
    return out


async def get_workbench_run(run_id: str) -> Optional[Dict[str, Any]]:
    db = create_database()
    row = await db.fetchone("SELECT * FROM workbench_runs WHERE run_id = ?", (run_id,))
    if not row:
        return None
    try:
        stages = json.loads(row["stages_json"]) if row.get("stages_json") else []
    except (json.JSONDecodeError, TypeError):
        stages = []
    try:
        summary = json.loads(row["summary_json"]) if row.get("summary_json") else {}
    except (json.JSONDecodeError, TypeError):
        summary = {}
    bundle = None
    if row.get("bundle_json"):
        try:
            bundle = json.loads(row["bundle_json"])
        except (json.JSONDecodeError, TypeError):
            bundle = {"raw": row["bundle_json"][:5000]}
    return {
        "run_id": row["run_id"],
        "scan_id": row["scan_id"],
        "user_id": row.get("user_id"),
        "created_at": row["created_at"],
        "stages": stages,
        "summary": summary,
        "bundle": bundle,
        "report_available": bool(row.get("report_available")),
        "report_format": row.get("report_format"),
        "report_error": row.get("report_error"),
        "elapsed_seconds": row.get("elapsed_seconds"),
    }
