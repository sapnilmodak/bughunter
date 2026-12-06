"""Import third-party security reports into a workspace and the Intelligence Core."""
from __future__ import annotations

import asyncio
import hashlib
import json
from typing import Any, Dict, Optional

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, UploadFile

from siorf.api.auth.dependencies import require_permission
from siorf.api.auth.rbac import Permission, enforce_workspace
from siorf.api.dependencies import get_database
from siorf.billing.entitlements import require_entitlement
from siorf.finding_imports.adapter import ADAPTER_ID
from siorf.finding_imports.models import MAX_UPLOAD_BYTES, SEVERITIES, ParseError
from siorf.finding_imports.parsers import FORMATS, parse
from siorf.finding_imports.store import DuplicateImport, ImportStore
from siorf.intelligence.adapters import ADAPTERS
from siorf.intelligence.service import IntelligenceError, IntelligenceService
from siorf.utils.logger import Logger
from siorf.finding_validation.scanner_evidence import scanner_assessment

router = APIRouter(prefix="/api/v1/finding-imports", tags=["finding-imports"])
logger = Logger.get_logger(__name__)

READ = Depends(require_permission(Permission.INTELLIGENCE_READ))
WRITE = Depends(require_permission(Permission.INTELLIGENCE_INGEST))
WS = Query(..., min_length=1, max_length=128, description="Workspace (tenant) scope; membership is enforced")

_services: Dict[int, tuple] = {}
_tasks: set = set()
# A large JSON report can need over 1 GB while parsing, so one report is parsed at a time per worker.
_parse_slot = asyncio.Semaphore(1)


async def get_services(db=Depends(get_database)) -> tuple:
    services = _services.get(id(db))
    if services is None or services[0].db is not db:
        services = _services[id(db)] = (ImportStore(db), IntelligenceService(db))
    return services


async def _scope(user: Dict[str, Any], workspace_id: str, db: Any) -> str:
    ws = await enforce_workspace(user, workspace_id, db)
    if not ws:
        raise HTTPException(status_code=422, detail="workspace_id is required")
    return ws


def _actor(user: Dict[str, Any]) -> str:
    return str(user.get("user_id") or user.get("username") or "unknown")


async def _out(row: Dict[str, Any], db: Any) -> Dict[str, Any]:
    ingestion = None
    if row.get("batch_id"):
        batch = await db.fetchone("SELECT * FROM ic_batches WHERE batch_id=? AND workspace_id=?",
                                  (row["batch_id"], row["workspace_id"]))
        if batch:
            ingestion = {"batch_id": batch["batch_id"], "status": batch["status"],
                         "counts": json.loads(batch.get("counts") or "{}"),
                         "errors": json.loads(batch.get("errors") or "[]")}
    keys = ("import_id", "project", "filename", "format_id", "tool", "status", "finding_count", "skipped_count",
            "created_by", "created_at")
    return {**{k: row[k] for k in keys}, "severity_counts": json.loads(row["severity_counts"]),
            "warnings": json.loads(row["warnings"]), "ingestion": ingestion}


async def _start_ingestion(ws: str, import_id: str, actor: str, store: ImportStore, service: IntelligenceService) -> None:
    """Create the batch now so the caller can follow it; run it in the background."""
    adapter = ADAPTERS[ADAPTER_ID]
    batch, _ = await service.create_batch(adapter, ws, actor)
    await store.set_batch(ws, import_id, batch["batch_id"])
    # A limit keeps a single-import run from advancing the adapter checkpoint past other imports.
    task = asyncio.create_task(service.run_batch(adapter, ws, actor, {"import_id": import_id, "limit": 1}, batch["batch_id"]))
    _tasks.add(task)
    task.add_done_callback(_finished)


def _finished(task: "asyncio.Task") -> None:
    _tasks.discard(task)
    if not task.cancelled() and task.exception():
        logger.error("Finding import ingestion failed: %s", task.exception())


async def _required(store: ImportStore, ws: str, import_id: str) -> Dict[str, Any]:
    row = await store.get(ws, import_id)
    if not row:
        raise HTTPException(status_code=404, detail="Import not found")
    return row


@router.get("/formats")
async def list_formats(workspace_id: str = WS, user=READ, db=Depends(get_database)):
    await _scope(user, workspace_id, db)
    return {"items": [f.describe() for f in FORMATS]}


@router.post("", status_code=201, dependencies=[Depends(require_entitlement("finding_import"))])
async def create_import(file: UploadFile = File(...), format: str = Form("auto", max_length=32),
                        project: str = Form("default", max_length=120), workspace_id: str = WS, user=WRITE,
                        db=Depends(get_database), services: tuple = Depends(get_services)):
    store, service = services
    ws = await _scope(user, workspace_id, db)
    if not await service.workspace_exists(ws):
        raise HTTPException(status_code=404, detail=f"Workspace '{ws}' does not exist")
    if format != "auto" and format not in {f.format_id for f in FORMATS}:
        raise HTTPException(status_code=400, detail=f"Unknown format '{format}'")
    data = await file.read(MAX_UPLOAD_BYTES + 1)
    if len(data) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail=f"File is larger than {MAX_UPLOAD_BYTES // (1024 * 1024)} MB")
    if not data:
        raise HTTPException(status_code=400, detail="File is empty")
    filename = (file.filename or "report").replace("\\", "/").rsplit("/", 1)[-1].replace("\x00", "")[:200] or "report"
    project = project.replace("\x00", "").strip() or "default"
    sha256 = hashlib.sha256(data).hexdigest()
    existing = await store.find_by_content(ws, project, sha256)
    if existing:
        raise HTTPException(status_code=409, detail=str(DuplicateImport(existing)))
    try:
        async with _parse_slot:
            result = await asyncio.to_thread(parse, data, filename, format)
    except ParseError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    try:
        row = await store.create(ws, project, filename, sha256, result, _actor(user))
    except DuplicateImport as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    if row["finding_count"]:
        try:
            await _start_ingestion(ws, row["import_id"], _actor(user), store, service)
        except IntelligenceError as exc:               # the import is kept; /ingest retries it
            logger.warning("Import %s stored but ingestion could not start: %s", row["import_id"], exc)
        row = await store.get(ws, row["import_id"])
    return await _out(row, db)


@router.get("")
async def list_imports(workspace_id: str = WS, limit: int = Query(25, ge=1, le=200), offset: int = Query(0, ge=0),
                       user=READ, db=Depends(get_database), services: tuple = Depends(get_services)):
    store, service = services
    ws = await _scope(user, workspace_id, db)
    await service.ensure_schema()
    page = await store.list(ws, limit, offset)
    return {"items": [await _out(r, db) for r in page["items"]], "total": page["total"]}


@router.get("/{import_id}")
async def get_import(import_id: str, workspace_id: str = WS, user=READ, db=Depends(get_database),
                     services: tuple = Depends(get_services)):
    store, service = services
    ws = await _scope(user, workspace_id, db)
    await service.ensure_schema()
    return await _out(await _required(store, ws, import_id), db)


@router.get("/{import_id}/findings")
async def list_import_findings(import_id: str, workspace_id: str = WS, limit: int = Query(50, ge=1, le=500),
                               offset: int = Query(0, ge=0), severity: Optional[str] = Query(None), user=READ,
                               db=Depends(get_database), services: tuple = Depends(get_services)):
    store, _ = services
    ws = await _scope(user, workspace_id, db)
    if severity and severity not in SEVERITIES:
        raise HTTPException(status_code=422, detail=f"severity must be one of {', '.join(SEVERITIES)}")
    report = await _required(store, ws, import_id)
    page = await store.findings(ws, import_id, limit, offset, severity)
    for item in page["items"]:
        item["assessment"] = {
            **scanner_assessment("import", {**item, "source_tool": report.get("tool") or report.get("format_id")}),
            "finding_ref": item["finding_id"],
        }
    return page


@router.post("/{import_id}/ingest", status_code=202, dependencies=[Depends(require_entitlement("finding_import", charge=False))])
async def retry_ingestion(import_id: str, workspace_id: str = WS, user=WRITE, db=Depends(get_database),
                          services: tuple = Depends(get_services)):
    store, service = services
    ws = await _scope(user, workspace_id, db)
    await service.ensure_schema()
    current = await _out(await _required(store, ws, import_id), db)
    if current["ingestion"] and current["ingestion"]["status"] == "running":
        # A batch left 'running' by a restart is retried after an hour.
        batch = await db.fetchone("SELECT started_at FROM ic_batches WHERE batch_id=?", (current["ingestion"]["batch_id"],))
        import time
        if batch and time.time() - float(batch["started_at"]) < 3600:
            raise HTTPException(status_code=409, detail="Ingestion of this import is already running")
    try:
        await _start_ingestion(ws, import_id, _actor(user), store, service)
    except IntelligenceError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc
    return await _out(await _required(store, ws, import_id), db)


@router.delete("/{import_id}")
async def delete_import(import_id: str, workspace_id: str = WS, user=WRITE, db=Depends(get_database),
                        services: tuple = Depends(get_services)):
    store, service = services
    ws = await _scope(user, workspace_id, db)
    await _required(store, ws, import_id)
    await store.delete(ws, import_id)
    await service._audit_log(_actor(user), "finding_import.delete", {"workspace_id": ws, "import_id": import_id})
    return {"status": "deleted", "import_id": import_id}
