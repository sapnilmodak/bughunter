"""
Export Service - processes export jobs into files.

A job runs as a background task with the requester's own visibility. The file is
written under SIORF_EXPORT_DIR (default: an "exports" folder next to STORAGE_PATH),
named after the job id, and removed after RETENTION_SECONDS.
"""

import asyncio
import csv
import json
import os
import re
import time
import uuid
from html import escape
from io import BytesIO, StringIO
from pathlib import Path
from typing import Any, Dict, List, Optional
from xml.etree import ElementTree

from siorf.api.auth.rbac import Permission, check_permission
from siorf.api.services import search_service
from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)

FORMATS = {
    "scans": ["json", "csv", "pdf", "html", "excel"],
    "findings": ["json", "csv", "pdf", "html", "excel", "xml"],
    "binary_analysis": ["json", "pdf", "html"],
}
FIELDS = {
    "scans": ["id", "target", "state", "created_at", "updated_at"],
    "findings": [
        "id", "scan_id", "finding_index", "vulnerability", "severity", "status", "endpoint",
        "parameter", "method", "payload", "confidence", "created_at",
    ],
    "binary_analysis": ["id", "file_path", "status", "analysis_type", "created_at", "updated_at"],
}
# Exporting findings in bulk needs the same permission as GET /findings/export.
REQUIRED_PERMISSION = {
    "scans": Permission.SCANS_READ,
    "findings": Permission.FINDINGS_EXPORT,
    "binary_analysis": Permission.SCANS_READ,
}
MEDIA_TYPES = {
    "json": ("application/json", "json"),
    "csv": ("text/csv", "csv"),
    "pdf": ("application/pdf", "pdf"),
    "html": ("text/html", "html"),
    "excel": ("application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", "xlsx"),
    "xml": ("application/xml", "xml"),
}
RETENTION_SECONDS = 7 * 24 * 3600
STALE_AFTER_SECONDS = 3600
_XML_INVALID = re.compile("[^\t\n\r\x20-퟿-�\U00010000-\U0010ffff]")


def may_export(entity: str, user: Dict[str, Any]) -> bool:
    return check_permission(user.get("permissions", []), REQUIRED_PERMISSION[entity])


def export_dir() -> Path:
    configured = os.getenv("SIORF_EXPORT_DIR")
    if configured:
        return Path(configured)
    return Path(os.getenv("STORAGE_PATH", "./storage/uploads")).parent / "exports"


def export_path(export_id: str, fmt: str, user: Dict[str, Any]) -> Path:
    # uuid.UUID() rejects anything that could traverse out of the export directory.
    # The role is part of the name: visibility depends on it, so a file generated under
    # one role is not served after the requester's role changes.
    role = re.sub(r"[^a-z0-9_-]", "", str(user.get("role", "")).lower()) or "none"
    return export_dir() / f"{uuid.UUID(export_id)}.{role}.{MEDIA_TYPES[fmt][1]}"


def purge_old_files(now: Optional[float] = None) -> None:
    now = time.time() if now is None else now
    directory = export_dir()
    if not directory.is_dir():
        return
    for path in directory.iterdir():
        try:
            if path.is_file() and now - path.stat().st_mtime > RETENTION_SECONDS:
                path.unlink()
        except OSError as exc:
            logger.warning(f"Could not remove expired export {path.name}: {exc}")


def _cell(value: Any) -> str:
    return "" if value is None else str(value)


def _spreadsheet_safe(value: str) -> str:
    """Neutralize formula injection: findings carry attacker-controlled text."""
    return "'" + value if value[:1] in ("=", "+", "-", "@", "\t", "\r") else value


def render(fmt: str, entity: str, records: List[Dict[str, Any]], fields: List[str],
           metadata: Optional[Dict[str, Any]]) -> bytes:
    rows = [{f: r.get(f) for f in fields} for r in records]
    if fmt == "json":
        payload: Any = {"metadata": metadata, "records": rows} if metadata else rows
        return json.dumps(payload, indent=2, default=str).encode("utf-8")
    if fmt == "csv":
        out = StringIO()
        writer = csv.writer(out)
        writer.writerow(fields)
        for row in rows:
            writer.writerow([_spreadsheet_safe(_cell(row[f])) for f in fields])
        return out.getvalue().encode("utf-8")
    if fmt == "html":
        head = "".join(f"<th>{escape(f)}</th>" for f in fields)
        body = "".join(
            "<tr>" + "".join(f"<td>{escape(_cell(row[f]))}</td>" for f in fields) + "</tr>" for row in rows
        )
        info = "".join(
            f"<li>{escape(str(k))}: {escape(json.dumps(v, default=str))}</li>" for k, v in (metadata or {}).items()
        )
        return (
            f'<!DOCTYPE html><html><head><meta charset="utf-8"><title>{escape(entity)} export</title>'
            "<style>body{font-family:sans-serif}table{border-collapse:collapse}"
            "td,th{border:1px solid #999;padding:4px;text-align:left;word-break:break-word}</style></head>"
            f"<body><h1>{escape(entity)} export</h1><ul>{info}</ul>"
            f"<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table></body></html>"
        ).encode("utf-8")
    if fmt == "excel":
        import openpyxl
        from openpyxl.cell.cell import ILLEGAL_CHARACTERS_RE

        book = openpyxl.Workbook()
        sheet = book.active
        sheet.title = entity[:31]
        sheet.append(fields)
        for row_number, row in enumerate(rows, 2):
            for column, name in enumerate(fields, 1):
                cell = sheet.cell(row=row_number, column=column)
                cell.value = ILLEGAL_CHARACTERS_RE.sub("", _cell(row[name]))[:32767]
                cell.data_type = "s"  # never a formula
        if metadata:
            info_sheet = book.create_sheet("Metadata")
            for key, value in metadata.items():
                info_sheet.append([key, ILLEGAL_CHARACTERS_RE.sub("", json.dumps(value, default=str))])
        buffer = BytesIO()
        book.save(buffer)
        return buffer.getvalue()
    if fmt == "xml":
        root = ElementTree.Element("export", entity=entity)
        if metadata:
            info = ElementTree.SubElement(root, "metadata")
            for key, value in metadata.items():
                ElementTree.SubElement(info, key).text = _XML_INVALID.sub("", json.dumps(value, default=str))
        for row in rows:
            node = ElementTree.SubElement(root, "record")
            for name in fields:
                ElementTree.SubElement(node, name).text = _XML_INVALID.sub("", _cell(row[name]))
        return ElementTree.tostring(root, encoding="utf-8", xml_declaration=True)
    if fmt == "pdf":
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.styles import getSampleStyleSheet
        from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer

        styles = getSampleStyleSheet()

        def text(value: str) -> str:
            return escape(_XML_INVALID.sub("", value)[:2000], quote=False)

        story = [Paragraph(text(f"{entity} export"), styles["Title"])]
        for key, value in (metadata or {}).items():
            story.append(Paragraph(text(f"{key}: {json.dumps(value, default=str)}"), styles["Normal"]))
        for number, row in enumerate(rows, 1):
            story.append(Spacer(1, 10))
            story.append(Paragraph(f"Record {number}", styles["Heading3"]))
            for name in fields:
                story.append(Paragraph(f"<b>{text(name)}</b>: {text(_cell(row[name]))}", styles["Normal"]))
        buffer = BytesIO()
        SimpleDocTemplate(buffer, pagesize=A4).build(story)
        return buffer.getvalue()
    raise ValueError(f"Unsupported export format: {fmt}")


async def run_export(db: Any, scan_service: Any, user: Dict[str, Any], export_id: str, entity: str, fmt: str,
                     filters: Dict[str, Any], fields: List[str], include_metadata: bool) -> None:
    """Process one job: pending -> processing -> completed | failed."""
    try:
        await db.execute(
            "UPDATE export_jobs SET status = ?, progress = ? WHERE export_id = ?", ("processing", 10, export_id)
        )
        normalized = search_service.validate_filters(entity, filters)
        records = [
            r for r in await search_service.collect(entity, scan_service, user)
            if search_service.matches(r, normalized)
        ]
        metadata = None
        if include_metadata:
            metadata = {
                "export_id": export_id, "entity_type": entity, "generated_at": time.time(),
                "filters": filters, "record_count": len(records),
            }
        content = await asyncio.to_thread(render, fmt, entity, records, fields, metadata)
        path = export_path(export_id, fmt, user)
        path.parent.mkdir(parents=True, exist_ok=True)
        await asyncio.to_thread(path.write_bytes, content)
        await db.execute(
            "UPDATE export_jobs SET status = ?, progress = ?, completed_at = ? WHERE export_id = ?",
            ("completed", 100, time.time(), export_id),
        )
    except Exception as exc:  # noqa: BLE001
        logger.error(f"Export {export_id} failed: {exc}", exc_info=True)
        await db.execute(
            "UPDATE export_jobs SET status = ?, completed_at = ? WHERE export_id = ?",
            ("failed", time.time(), export_id),
        )


async def fail_stale_jobs(db: Any, user_id: str) -> None:
    """A job still unfinished after an hour lost its worker (restart): report it as failed."""
    now = time.time()
    await db.execute(
        "UPDATE export_jobs SET status = ?, completed_at = ? "
        "WHERE user_id = ? AND status IN ('pending', 'processing') AND created_at < ?",
        ("failed", now, user_id, now - STALE_AFTER_SECONDS),
    )
