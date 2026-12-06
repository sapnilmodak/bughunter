"""Persistence + orchestration for the Phase 0 platform audit.

Schema is created idempotently (``CREATE TABLE IF NOT EXISTS``, matching the
convention used by other services here) and mirrored by Alembic migration 028.

Logical-entity mapping (the 23 requested entities are consolidated, not
duplicated): AuditRun=pa_runs, AuditTask=pa_stages, Repository/Component/
FrontendModule/BackendService/Engine/Module/Dependency/Test inventories=
pa_items(kind), APIEndpoint=pa_apis, DatabaseTable/DatabaseInventory=
pa_db_tables, DatabaseRelationship+ArchitectureRelationship=pa_relationships,
SecurityAuditFinding+TechnicalDebt=pa_findings(kind), EvidenceArtifact=
pa_evidence, AuditEvent=pa_events, AuditReport=pa_reports, uploaded test and
coverage results=pa_test_reports (Alembic 061; parsing in result_reports.py).
"""
from __future__ import annotations

import asyncio
import copy
import base64
import hashlib
import json
import os
import re
import shutil
import time
import uuid
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from siorf.platform_audit import targets as tg
from siorf.platform_audit.scanner import Cancelled, RepoScanner
from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)

STAGES = ["repository_discovery", "technology_stack", "frontend_analysis", "api_discovery", "database_schema",
          "engine_discovery", "authentication_analysis", "attack_graph_inspection", "purple_team_inspection",
          "test_discovery", "deployment_analysis", "technical_debt", "manual_review_import", "report_generation"]

# Per stage: (ctx key, RepoScanner method) pairs that later stages depend on. Used to rebuild ctx when a retry skips the stage.
_STAGE_CTX = {
    "repository_discovery": (("repo", "repository"),), "technology_stack": (("deps", "dependencies"),),
    "frontend_analysis": (("frontend", "frontend_modules"),), "api_discovery": (("apis", "api_endpoints"), ("runtime", "runtime_components")),
    "database_schema": (("db", "database"),), "engine_discovery": (("engines", "engines"),),
    "test_discovery": (("tests", "tests"),), "deployment_analysis": (("deploy", "deployment"),),
}

RUN_STATUSES = {"queued", "running", "completed", "failed", "cancelled", "partially_completed"}
FINDING_STATUSES = {"open", "accepted_risk", "resolved", "false_positive"}
SORTABLE = {
    "pa_apis": {"path", "method", "router_file", "auth_required"},
    "pa_db_tables": {"name", "defined_in"},
    "pa_findings": {"severity_rank", "title", "created_at", "component"},
    "pa_items": {"name", "key", "status", "verification_status"},
    "pa_runs": {"created_at", "status"},
    "pa_evidence": {"path", "type", "collected_at"},
}
SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

DDL = [
    """CREATE TABLE IF NOT EXISTS pa_runs (run_id TEXT PRIMARY KEY, status TEXT NOT NULL, scope_root TEXT NOT NULL,
        workspace_id TEXT, created_by TEXT, created_at REAL NOT NULL, updated_at REAL NOT NULL, started_at REAL,
        completed_at REAL, cancel_requested INTEGER NOT NULL DEFAULT 0, summary TEXT, error TEXT,
        target_type TEXT NOT NULL DEFAULT 'self', target_ref TEXT, target_branch TEXT, scope_key TEXT NOT NULL DEFAULT 'self')""",
    """CREATE TABLE IF NOT EXISTS pa_stages (stage_id TEXT PRIMARY KEY, run_id TEXT NOT NULL REFERENCES pa_runs(run_id),
        name TEXT NOT NULL, ordinal INTEGER NOT NULL, status TEXT NOT NULL, progress REAL NOT NULL DEFAULT 0,
        started_at REAL, completed_at REAL, duration_ms INTEGER, error TEXT, retry_count INTEGER NOT NULL DEFAULT 0,
        item_count INTEGER NOT NULL DEFAULT 0, UNIQUE(run_id, name))""",
    """CREATE TABLE IF NOT EXISTS pa_items (item_id TEXT PRIMARY KEY, run_id TEXT NOT NULL REFERENCES pa_runs(run_id),
        kind TEXT NOT NULL, key TEXT NOT NULL, name TEXT NOT NULL, status TEXT, verification_status TEXT NOT NULL,
        data TEXT NOT NULL, created_at REAL NOT NULL, UNIQUE(run_id, kind, key))""",
    """CREATE TABLE IF NOT EXISTS pa_apis (api_id TEXT PRIMARY KEY, run_id TEXT NOT NULL REFERENCES pa_runs(run_id),
        method TEXT NOT NULL, path TEXT NOT NULL, handler TEXT, router_file TEXT NOT NULL, auth_required INTEGER NOT NULL,
        permission TEXT, has_response_model INTEGER NOT NULL, data TEXT NOT NULL, UNIQUE(run_id, method, path, router_file, handler))""",
    """CREATE TABLE IF NOT EXISTS pa_db_tables (table_id TEXT PRIMARY KEY, run_id TEXT NOT NULL REFERENCES pa_runs(run_id),
        name TEXT NOT NULL, defined_in TEXT, in_alembic INTEGER NOT NULL, in_runtime_ddl INTEGER NOT NULL, data TEXT NOT NULL,
        UNIQUE(run_id, name))""",
    """CREATE TABLE IF NOT EXISTS pa_relationships (rel_id TEXT PRIMARY KEY, run_id TEXT NOT NULL REFERENCES pa_runs(run_id),
        src_kind TEXT NOT NULL, src_key TEXT NOT NULL, dst_kind TEXT NOT NULL, dst_key TEXT NOT NULL, rel_type TEXT NOT NULL,
        basis TEXT NOT NULL, data TEXT NOT NULL, UNIQUE(run_id, src_kind, src_key, dst_kind, dst_key, rel_type))""",
    """CREATE TABLE IF NOT EXISTS pa_findings (finding_id TEXT PRIMARY KEY, run_id TEXT NOT NULL REFERENCES pa_runs(run_id),
        fingerprint TEXT NOT NULL, kind TEXT NOT NULL, title TEXT NOT NULL, severity TEXT NOT NULL, severity_rank INTEGER NOT NULL,
        component TEXT, source_path TEXT, line INTEGER, description TEXT NOT NULL, impact TEXT, remediation TEXT,
        verification_status TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'open', status_note TEXT, updated_by TEXT,
        created_at REAL NOT NULL, updated_at REAL NOT NULL, UNIQUE(run_id, fingerprint))""",
    """CREATE TABLE IF NOT EXISTS pa_evidence (evidence_id TEXT PRIMARY KEY, run_id TEXT NOT NULL REFERENCES pa_runs(run_id),
        stage TEXT NOT NULL, owner_kind TEXT NOT NULL, owner_key TEXT NOT NULL, type TEXT NOT NULL, path TEXT NOT NULL,
        line_start INTEGER, line_end INTEGER, sha256 TEXT, verification_status TEXT NOT NULL, collected_at REAL NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS pa_events (event_id TEXT PRIMARY KEY, run_id TEXT, actor TEXT, action TEXT NOT NULL,
        detail TEXT, created_at REAL NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS pa_reports (report_id TEXT PRIMARY KEY, run_id TEXT NOT NULL REFERENCES pa_runs(run_id),
        format TEXT NOT NULL, content TEXT NOT NULL, sha256 TEXT NOT NULL, created_by TEXT, created_at REAL NOT NULL)""",
    # Uploaded JUnit/coverage results (Alembic 061). DOUBLE PRECISION: PostgreSQL REAL is float4 and cannot order epoch timestamps.
    """CREATE TABLE IF NOT EXISTS pa_test_reports (report_id TEXT PRIMARY KEY, run_id TEXT NOT NULL, scope_key TEXT NOT NULL,
        workspace_id TEXT, uploaded_by TEXT, uploaded_at DOUBLE PRECISION NOT NULL, commit_id TEXT, run_commit TEXT, files TEXT NOT NULL,
        totals TEXT NOT NULL, failures TEXT NOT NULL, outcomes TEXT NOT NULL, coverage TEXT, warnings TEXT NOT NULL)""",
    "CREATE INDEX IF NOT EXISTS ix_pa_test_reports_run ON pa_test_reports(run_id)",
    "CREATE INDEX IF NOT EXISTS ix_pa_test_reports_scope ON pa_test_reports(scope_key, uploaded_at)",
    "CREATE INDEX IF NOT EXISTS ix_pa_stages_run ON pa_stages(run_id)",
    "CREATE INDEX IF NOT EXISTS ix_pa_items_run_kind ON pa_items(run_id, kind)",
    "CREATE INDEX IF NOT EXISTS ix_pa_apis_run ON pa_apis(run_id)",
    "CREATE INDEX IF NOT EXISTS ix_pa_db_tables_run ON pa_db_tables(run_id)",
    "CREATE INDEX IF NOT EXISTS ix_pa_rel_run ON pa_relationships(run_id)",
    "CREATE INDEX IF NOT EXISTS ix_pa_findings_run ON pa_findings(run_id, kind)",
    "CREATE INDEX IF NOT EXISTS ix_pa_evidence_run ON pa_evidence(run_id)",
    "CREATE INDEX IF NOT EXISTS ix_pa_events_run ON pa_events(run_id)",
]

# Columns added after the first release of pa_runs; applied to existing databases by ensure_schema (and Alembic 032).
RUN_TARGET_COLUMNS = [("target_type", "TEXT NOT NULL DEFAULT 'self'"), ("target_ref", "TEXT"), ("target_branch", "TEXT"),
                      ("scope_key", "TEXT NOT NULL DEFAULT 'self'")]

_cancel_flags: set[str] = set()
_tasks: Dict[str, "asyncio.Task[None]"] = {}
# Routes that are public by design in almost every web project: not reported as "missing authentication" for foreign targets.
_PUBLIC_PATH = re.compile(r"^/?(?:api/?)?(?:v\d+/?)?(?:$|(?:health\w*|ping|ready\w*|live\w*|status|version|login|logout|register|signup|sign-up|signin|"
                          r"sign-in|auth|token|refresh|docs|redoc|openapi\.json|metrics|static|favicon\.ico|robots\.txt|webhook\w*|callback|oauth\w*|\.well-known)(?:/|$))", re.I)
_LOCKFILES = ("package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lockb", "npm-shrinkwrap.json")


class AuditError(Exception):
    def __init__(self, message: str, status_code: int = 400):
        super().__init__(message)
        self.status_code = status_code


def default_root() -> Path:
    env = os.getenv("PLATFORM_AUDIT_ROOT")
    return Path(env).resolve() if env else Path(__file__).resolve().parents[2]


def _j(v: Any) -> str:
    return json.dumps(v, default=str, separators=(",", ":"))


def _row(r: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    if r is None:
        return None
    r = dict(r)
    for k in ("data", "summary"):
        if isinstance(r.get(k), str):
            try:
                r[k] = json.loads(r[k])
            except json.JSONDecodeError:
                pass
    return r


class PlatformAuditService:
    def __init__(self, db: Any, root: Optional[Path] = None):
        self.db = db
        self.root = Path(root).resolve() if root else default_root()
        self._ready_done = False
        self.access: Any = None          # record_tenancy.RecordAccess of an API caller; None = trusted internal caller

    # ---- who may see which runs ---------------------------------------------
    def scoped(self, access: Any) -> "PlatformAuditService":
        """This service limited to what one caller may see: the runs of their workspaces, else the runs they created;
        platform administrators see all. Anything else behaves as if it did not exist."""
        view = copy.copy(self)
        view.access = access
        return view

    def _visible(self) -> Tuple[str, tuple]:
        """Condition on pa_runs columns ("" when nothing is hidden)."""
        if self.access is None:
            return "", ()
        clauses, params = self.access.sql("created_by")
        return " AND ".join(clauses).replace("tenant_workspace_id", "workspace_id"), tuple(params)

    def _of_visible_runs(self) -> Tuple[str, tuple]:
        """Condition on a ``run_id`` column of a child table."""
        condition, params = self._visible()
        return (f"run_id IN (SELECT run_id FROM pa_runs WHERE {condition})" if condition else ""), params

    async def _require_run(self, run_id: Optional[str], message: str = "Audit run not found") -> None:
        if self.access is None:
            return
        row = await self.db.fetchone("SELECT workspace_id, created_by FROM pa_runs WHERE run_id=?", (run_id,))
        if not row or not self.access.allows(row["workspace_id"], row["created_by"]):
            raise AuditError(message, 404)

    async def ensure_schema(self) -> None:
        if self._ready_done:
            return
        for stmt in DDL:
            await self.db.execute(stmt)
        await self._ensure_run_columns()
        self._ready_done = True

    async def _ensure_run_columns(self) -> None:
        """Databases created before multi-target support lack the pa_runs target columns; add them idempotently."""
        if self._sqlite():
            have = {r["name"] for r in await self.db.fetchall("PRAGMA table_info(pa_runs)")}
        else:
            have = {r["column_name"] for r in await self.db.fetchall(
                "SELECT column_name FROM information_schema.columns WHERE table_name=?", ("pa_runs",))}
        for col, ddl in RUN_TARGET_COLUMNS:
            if col not in have:
                await self.db.execute(f"ALTER TABLE pa_runs ADD COLUMN {col} {ddl}")

    async def _event(self, run_id: Optional[str], actor: Optional[str], action: str, detail: Optional[Dict[str, Any]] = None) -> None:
        await self.db.execute("INSERT INTO pa_events VALUES (?,?,?,?,?,?)",
                              (str(uuid.uuid4()), run_id, actor, action, _j(detail or {}), time.time()))

    async def record_event(self, run_id: Optional[str], actor: Optional[str], action: str, detail: Optional[Dict[str, Any]] = None) -> None:
        await self.ensure_schema()
        await self._event(run_id, actor, action, detail)

    # ---- runs --------------------------------------------------------------
    async def _normalize_target(self, target: Optional[Dict[str, Any]]) -> Dict[str, Any]:
        """Validate a requested target (everything is checked before a run row exists). Uploads go through create_upload_run."""
        t = dict(target or {})
        ttype = str(t.get("type") or "self")
        try:
            if ttype == "self":
                return {"type": "self", "ref": None, "branch": None, "label": self.root.name, "scope_key": "self"}
            if ttype == "git":
                url = await asyncio.to_thread(tg.validate_git_url, str(t.get("url") or ""))
                ref = tg.validate_ref(t.get("ref"))
                return {"type": "git", "ref": url, "branch": ref, "label": tg.clean_label(url.rsplit("/", 1)[-1]), "scope_key": tg.scope_key("git", url, ref)}
            if ttype == "path":
                p = await asyncio.to_thread(tg.validate_path_target, str(t.get("path") or ""))
                return {"type": "path", "ref": str(p), "branch": None, "label": tg.clean_label(p.name or "folder"), "scope_key": tg.scope_key("path", str(p))}
        except tg.TargetError as exc:
            raise AuditError(str(exc), exc.status_code) from exc
        raise AuditError("Unsupported target type (use self, git or path; ZIP files are uploaded)", 422)

    async def _insert_run(self, rid: str, actor: Optional[str], workspace_id: Optional[str], tgt: Dict[str, Any]) -> Dict[str, Any]:
        now = time.time()
        await self.db.execute(
            "INSERT INTO pa_runs (run_id,status,scope_root,workspace_id,created_by,created_at,updated_at,target_type,target_ref,target_branch,scope_key) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (rid, "queued", tgt["label"], workspace_id, actor, now, now, tgt["type"], tgt["ref"], tgt["branch"], tgt["scope_key"]))
        for i, name in enumerate(STAGES):
            await self.db.execute("INSERT INTO pa_stages (stage_id,run_id,name,ordinal,status) VALUES (?,?,?,?,?)",
                                  (str(uuid.uuid4()), rid, name, i, "queued"))
        await self._event(rid, actor, "run.created", {"target_type": tgt["type"], "target": tgt["label"]})
        return await self.get_run(rid)

    async def create_run(self, actor: Optional[str], workspace_id: Optional[str] = None, target: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        await self.ensure_schema()
        tgt = await self._normalize_target(target)
        await asyncio.to_thread(self._gc)
        return await self._insert_run(str(uuid.uuid4()), actor, workspace_id, tgt)

    async def create_upload_run(self, actor: Optional[str], workspace_id: Optional[str], filename: str, archive: Path) -> Dict[str, Any]:
        """The archive is unpacked now (so a bad ZIP is rejected immediately) into a private per-run directory."""
        await self.ensure_schema()
        await asyncio.to_thread(self._gc)
        rid, label = str(uuid.uuid4()), tg.clean_label(filename)
        try:
            await asyncio.to_thread(tg.extract_zip, archive, tg.run_dir(rid) / "src")
        except tg.TargetError as exc:
            await asyncio.to_thread(tg.cleanup_run_dir, rid)
            raise AuditError(str(exc), exc.status_code) from exc
        return await self._insert_run(rid, actor, workspace_id, {"type": "upload", "ref": label, "branch": None, "label": label,
                                                                  "scope_key": tg.scope_key("upload", label)})

    @staticmethod
    def _gc() -> None:
        try:
            tg.gc_workdirs()
        except OSError:
            pass

    @staticmethod
    def _public_run(run: Dict[str, Any]) -> Dict[str, Any]:
        if run.get("target_type") == "path":
            run["target_ref"] = None              # a server filesystem path is not shown to API clients
        return run

    async def get_run(self, run_id: str) -> Dict[str, Any]:
        await self.ensure_schema()
        run = _row(await self.db.fetchone("SELECT * FROM pa_runs WHERE run_id=?", (run_id,)))
        if not run:
            raise AuditError("Audit run not found", 404)
        await self._require_run(run_id)
        run["stages"] = [_row(s) for s in await self.db.fetchall("SELECT * FROM pa_stages WHERE run_id=? ORDER BY ordinal", (run_id,))]
        return self._public_run(run)

    async def list_runs(self, limit: int, offset: int, status: Optional[str] = None, sort: str = "created_at", desc: bool = True) -> Dict[str, Any]:
        await self.ensure_schema()
        visible, owned = self._visible()
        clauses = [c for c in ("status=?" if status else "", visible) if c]
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params = ([status] if status else []) + list(owned)
        page = await self._page("pa_runs", where, params, limit, offset, sort, desc, "created_at")
        page["items"] = [self._public_run(r) for r in page["items"]]
        return page

    async def start_run(self, run_id: str, actor: Optional[str]) -> Dict[str, Any]:
        run = await self.get_run(run_id)
        if run["status"] not in ("queued", "failed", "cancelled", "partially_completed"):
            raise AuditError(f"Run cannot be started from status '{run['status']}'", 409)
        if run_id in _tasks and not _tasks[run_id].done():
            raise AuditError("Run is already executing", 409)
        cap = tg._int_env("PLATFORM_AUDIT_MAX_CONCURRENT", 3)
        if sum(1 for t in _tasks.values() if not t.done()) >= cap:
            raise AuditError(f"{cap} audits are already running; try again when one finishes", 429)
        retry = run["status"] != "queued"
        _cancel_flags.discard(run_id)
        await self.db.execute("UPDATE pa_runs SET status='queued', cancel_requested=0, error=NULL, updated_at=? WHERE run_id=?", (time.time(), run_id))
        if retry:  # only incomplete stages are re-run; completed stages are kept (idempotent retry)
            await self.db.execute("UPDATE pa_stages SET retry_count=retry_count+1 WHERE run_id=? AND status!='completed'", (run_id,))
        await self._event(run_id, actor, "run.start_requested", {"retry": retry})
        # The audit itself is not re-checked while it runs: the caller was allowed to start it.
        _tasks[run_id] = asyncio.create_task(self.scoped(None)._execute(run_id, actor))
        return await self.get_run(run_id)

    async def cancel_run(self, run_id: str, actor: Optional[str]) -> Dict[str, Any]:
        run = await self.get_run(run_id)
        if run["status"] not in ("queued", "running"):
            raise AuditError(f"Run cannot be cancelled from status '{run['status']}'", 409)
        _cancel_flags.add(run_id)
        await self.db.execute("UPDATE pa_runs SET cancel_requested=1, updated_at=? WHERE run_id=?", (time.time(), run_id))
        await self._event(run_id, actor, "run.cancel_requested")
        if run_id not in _tasks or _tasks[run_id].done():  # nothing executing: finalize immediately
            await self.db.execute("UPDATE pa_runs SET status='cancelled', completed_at=?, updated_at=? WHERE run_id=?", (time.time(), time.time(), run_id))
        return await self.get_run(run_id)

    async def wait(self, run_id: str) -> None:
        t = _tasks.get(run_id)
        if t:
            await t

    # ---- execution ---------------------------------------------------------
    async def _materialize(self, run_id: str) -> Path:
        """Return the directory this run audits, fetching it first when needed (clone) or re-validating it (server folder)."""
        run = await self.db.fetchone("SELECT target_type, target_ref, target_branch FROM pa_runs WHERE run_id=?", (run_id,))
        ttype = (run or {}).get("target_type") or "self"
        if ttype == "self":
            return self.root
        if ttype == "path":                                   # re-validated at execution time: allowed roots may have changed
            return await asyncio.to_thread(tg.validate_path_target, run["target_ref"])
        dest = tg.run_dir(run_id) / "src"
        if ttype == "upload":
            if not dest.is_dir():
                raise tg.TargetError("The uploaded source is no longer available; upload the archive again", 410)
            return dest
        if ttype == "git":
            if dest.exists():
                await asyncio.to_thread(shutil.rmtree, dest, True)
            url = await asyncio.to_thread(tg.validate_git_url, run["target_ref"])           # DNS may have changed since creation
            await tg.clone_git(url, run["target_branch"], dest, lambda: run_id in _cancel_flags)
            return dest
        raise tg.TargetError(f"Unknown target type '{ttype}'")

    async def _execute(self, run_id: str, actor: Optional[str]) -> None:
        try:
            await self._execute_inner(run_id, actor)
        except Exception as exc:                              # never leave a run stuck in 'running'
            logger.error(f"platform audit run failed unexpectedly: {type(exc).__name__}")
            try:
                await self._finish(run_id, "failed", f"{type(exc).__name__}: {exc}"[:500])
            except Exception:
                pass
        finally:
            _cancel_flags.discard(run_id)
            _tasks.pop(run_id, None)
            row = await self.db.fetchone("SELECT target_type, status FROM pa_runs WHERE run_id=?", (run_id,))
            if row and (row["target_type"] == "git" or (row["target_type"] == "upload" and row["status"] in ("completed", "cancelled"))):
                await asyncio.to_thread(tg.cleanup_run_dir, run_id)      # source trees are not kept once they are no longer needed

    async def _execute_inner(self, run_id: str, actor: Optional[str]) -> None:
        now = time.time()
        await self.db.execute("UPDATE pa_runs SET status='running', started_at=COALESCE(started_at,?), updated_at=? WHERE run_id=?", (now, now, run_id))
        try:
            root = await self._materialize(run_id)
            scanner = RepoScanner(root, cancel_check=lambda: run_id in _cancel_flags)
        except tg.TargetError as exc:
            if run_id in _cancel_flags:
                await self._finish(run_id, "cancelled", None)
            else:
                await self._finish(run_id, "failed", f"Could not fetch the target: {exc}")
            return
        except Exception as exc:  # boundary / bad root
            await self._finish(run_id, "failed", f"{type(exc).__name__}: {exc}")
            return
        ctx: Dict[str, Any] = {}
        handlers = {
            "repository_discovery": self._st_repository, "technology_stack": self._st_stack, "frontend_analysis": self._st_frontend,
            "api_discovery": self._st_api, "database_schema": self._st_database, "engine_discovery": self._st_engines,
            "authentication_analysis": self._st_auth, "attack_graph_inspection": self._st_attack_graph,
            "purple_team_inspection": self._st_purple, "test_discovery": self._st_tests, "deployment_analysis": self._st_deploy,
            "technical_debt": self._st_debt, "manual_review_import": self._st_manual_review, "report_generation": self._st_report,
        }
        failed = cancelled = False
        for st in await self.db.fetchall("SELECT * FROM pa_stages WHERE run_id=? ORDER BY ordinal", (run_id,)):
            if st["status"] == "completed":
                # Retry: the stage is not re-run, but later stages read its results from ctx, which starts empty.
                try:
                    await self._rebuild_ctx(st["name"], scanner, ctx)
                except Cancelled:
                    cancelled = True
                    break
                continue
            if run_id in _cancel_flags:
                cancelled = True
                break
            t0 = time.time()
            await self.db.execute("UPDATE pa_stages SET status='running', started_at=?, error=NULL, progress=0 WHERE stage_id=?", (t0, st["stage_id"]))
            # Clear partial output from a previous attempt so retries are idempotent.
            await self._purge_stage_output(run_id, st["name"])
            try:
                count = await handlers[st["name"]](run_id, scanner, ctx)
                await self._stage_done(st["stage_id"], "completed", t0, 1.0, None, count)
            except Cancelled:
                await self._stage_done(st["stage_id"], "cancelled", t0, 0.0, "Cancelled by request", 0)
                await self._purge_stage_output(run_id, st["name"])
                cancelled = True
                break
            except Exception as exc:  # recorded, never silent; later stages still attempted
                logger.error(f"platform audit stage {st['name']} failed: {type(exc).__name__}")
                await self._stage_done(st["stage_id"], "failed", t0, 0.0, f"{type(exc).__name__}: {exc}"[:500], 0)
                failed = True
        stages = await self.db.fetchall("SELECT status FROM pa_stages WHERE run_id=?", (run_id,))
        done = sum(1 for s in stages if s["status"] == "completed")
        if cancelled:
            await self._finish(run_id, "cancelled", None)
        elif failed:
            await self._finish(run_id, "partially_completed" if done else "failed", "One or more stages failed; see stage errors")
        else:
            await self._finish(run_id, "completed", None)
        _cancel_flags.discard(run_id)
        _tasks.pop(run_id, None)

    async def _rebuild_ctx(self, stage: str, scanner: RepoScanner, ctx: Dict[str, Any]) -> None:
        """Re-read (never re-persist) what a completed stage puts into ctx. An error here fails the whole run: continuing
        would silently analyse empty input."""
        for key, method in _STAGE_CTX.get(stage, ()):
            ctx[key] = await asyncio.to_thread(getattr(scanner, method))

    async def _stage_done(self, stage_id: str, status: str, t0: float, progress: float, error: Optional[str], count: int) -> None:
        t1 = time.time()
        await self.db.execute("UPDATE pa_stages SET status=?, progress=?, completed_at=?, duration_ms=?, error=?, item_count=? WHERE stage_id=?",
                              (status, progress, t1, int((t1 - t0) * 1000), error, count, stage_id))

    async def _finish(self, run_id: str, status: str, error: Optional[str]) -> None:
        now = time.time()
        summary = await self.summary(run_id) if status in ("completed", "partially_completed") else None
        await self.db.execute("UPDATE pa_runs SET status=?, error=?, completed_at=?, updated_at=?, summary=? WHERE run_id=?",
                              (status, error, now, now, _j(summary) if summary else None, run_id))
        await self._event(run_id, None, f"run.{status}", {"error": error})

    async def _purge_stage_output(self, run_id: str, stage: str) -> None:
        await self.db.execute("DELETE FROM pa_evidence WHERE run_id=? AND stage=?", (run_id, stage))
        owned = {"repository_discovery": ["repository"], "technology_stack": ["dependency"], "frontend_analysis": ["frontend_module"],
                 "engine_discovery": ["engine", "module_library"], "attack_graph_inspection": ["attack_graph"], "purple_team_inspection": ["purple_team"],
                 "test_discovery": ["test_file"], "deployment_analysis": ["deployment"], "manual_review_import": ["assessment"],
                 "api_discovery": ["backend_service", "middleware", "worker", "agent", "background_task_site", "error_handler"],
                 "database_schema": ["migration", "database"]}
        for kind in owned.get(stage, []):
            await self.db.execute("DELETE FROM pa_items WHERE run_id=? AND kind=?", (run_id, kind))
        if stage == "api_discovery":
            await self.db.execute("DELETE FROM pa_apis WHERE run_id=?", (run_id,))
        if stage == "database_schema":
            await self.db.execute("DELETE FROM pa_db_tables WHERE run_id=?", (run_id,))
        if stage in ("authentication_analysis", "technical_debt", "deployment_analysis", "manual_review_import"):
            kinds = {"authentication_analysis": "finding", "technical_debt": "technical_debt", "deployment_analysis": "finding", "manual_review_import": "finding"}
            prefix = {"authentication_analysis": "auth:%", "technical_debt": "debt:%", "deployment_analysis": "deploy:%", "manual_review_import": "manual:%"}[stage]
            await self.db.execute("DELETE FROM pa_findings WHERE run_id=? AND kind=? AND fingerprint LIKE ?", (run_id, kinds[stage], prefix))
        rel_types = {"frontend_analysis": ["frontend_uses_api_client"], "database_schema": ["foreign_key", "router_uses_table"],
                     "engine_discovery": ["router_serves_engine", "engine_has_frontend"]}.get(stage)
        for rt in rel_types or []:
            await self.db.execute("DELETE FROM pa_relationships WHERE run_id=? AND rel_type=?", (run_id, rt))

    # ---- stage helpers -----------------------------------------------------
    async def _item(self, run_id: str, kind: str, key: str, name: str, data: Dict[str, Any], status: Optional[str] = None,
                    verification: str = "VERIFIED_STATIC", stage: str = "", owner_ev: Optional[List[Dict[str, Any]]] = None) -> None:
        await self.db.execute("INSERT OR REPLACE INTO pa_items VALUES (?,?,?,?,?,?,?,?,?)" if self._sqlite() else
                              "INSERT INTO pa_items VALUES (?,?,?,?,?,?,?,?,?) ON CONFLICT (run_id,kind,key) DO UPDATE SET data=EXCLUDED.data",
                              (str(uuid.uuid4()), run_id, kind, key, name, status, verification, _j({k: v for k, v in data.items() if k != "evidence"}), time.time()))
        await self._evidence(run_id, stage, kind, key, owner_ev or data.get("evidence", []))

    def _sqlite(self) -> bool:
        return "postgres" not in type(self.db).__name__.lower()

    async def _evidence(self, run_id: str, stage: str, owner_kind: str, owner_key: str, evs: List[Dict[str, Any]]) -> None:
        for e in evs:
            await self.db.execute("INSERT INTO pa_evidence VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                                  (str(uuid.uuid4()), run_id, stage, owner_kind, owner_key, e["type"], e["path"], e.get("line_start"),
                                   e.get("line_end"), e.get("sha256"), e.get("verification", "VERIFIED_STATIC"), time.time()))

    async def _rel(self, run_id: str, sk: str, s: str, dk: str, d: str, rt: str, basis: str, data: Optional[Dict[str, Any]] = None) -> None:
        exists = await self.db.fetchone(
            "SELECT 1 AS x FROM pa_relationships WHERE run_id=? AND src_kind=? AND src_key=? AND dst_kind=? AND dst_key=? AND rel_type=?",
            (run_id, sk, s, dk, d, rt))
        if not exists:
            await self.db.execute("INSERT INTO pa_relationships VALUES (?,?,?,?,?,?,?,?,?)",
                                  (str(uuid.uuid4()), run_id, sk, s, dk, d, rt, basis, _j(data or {})))

    async def _finding(self, run_id: str, fp: str, kind: str, title: str, sev: str, component: str, path: Optional[str], line: Optional[int],
                       desc: str, impact: str, fix: str, verification: str, stage: str, evs: List[Dict[str, Any]]) -> None:
        now = time.time()
        # Triage decisions survive re-audits of the SAME target: inherit the most recent decision recorded for this fingerprint.
        # A deliberate reopen is a decision too (open, but with updated_by), so it is not undone by an older non-open status.
        # Scoped by target (scope_key) so "false positive" on one project's Dockerfile never silences another project's finding.
        prev = await self.db.fetchone(
            "SELECT f.status AS status, f.status_note AS status_note, f.updated_by AS updated_by FROM pa_findings f JOIN pa_runs r ON r.run_id=f.run_id "
            "WHERE f.fingerprint=? AND f.run_id!=? AND (f.status!='open' OR f.updated_by IS NOT NULL OR f.updated_at>f.created_at) "
            "AND r.scope_key=(SELECT scope_key FROM pa_runs WHERE run_id=?) "
            # Notes and decisions never cross a visibility boundary: same workspace, else the same creator.
            "AND EXISTS (SELECT 1 FROM pa_runs c WHERE c.run_id=? AND (r.workspace_id=c.workspace_id OR "
            "(r.workspace_id IS NULL AND c.workspace_id IS NULL AND COALESCE(r.created_by,'')=COALESCE(c.created_by,'')))) "
            "ORDER BY f.updated_at DESC LIMIT 1", (fp, run_id, run_id, run_id))
        status, note, by = (prev["status"], prev["status_note"], prev["updated_by"]) if prev else ("open", None, None)
        await self.db.execute("INSERT INTO pa_findings (finding_id,run_id,fingerprint,kind,title,severity,severity_rank,component,source_path,line,description,impact,remediation,verification_status,status,status_note,updated_by,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                              (str(uuid.uuid4()), run_id, fp, kind, title, sev, SEV_RANK[sev], component, path, line, desc, impact, fix, verification, status, note, by, now, now))
        await self._evidence(run_id, stage, kind, fp, evs)

    # ---- stages ------------------------------------------------------------
    async def _st_repository(self, run_id, sc: RepoScanner, ctx) -> int:
        r = await asyncio.to_thread(sc.repository)
        ctx["repo"] = r
        await self._item(run_id, "repository", r["name"], r["name"], r, "discovered", stage="repository_discovery", owner_ev=[])
        return 1

    async def _st_stack(self, run_id, sc, ctx) -> int:
        deps = await asyncio.to_thread(sc.dependencies)
        ctx["deps"] = deps
        for d in deps:
            await self._item(run_id, "dependency", d.get("key") or f"{d['ecosystem']}:{d['name']}", d["name"], d, d["spec"] or "unpinned",
                             stage="technology_stack", owner_ev=d["evidence"][:1])
        return len(deps)

    async def _st_frontend(self, run_id, sc, ctx) -> int:
        mods = await asyncio.to_thread(sc.frontend_modules)
        ctx["frontend"] = mods
        for m in mods:
            if m.get("generic"):
                status = "IMPLEMENTED_UNVERIFIED"   # routes found, but API usage is not resolved for foreign projects: never claim UI_ONLY/BROKEN
            elif m["unresolved_api_imports"]:
                status = "BROKEN"
            elif not m["api_clients"]:
                status = "UI_ONLY"
            else:
                status = "IMPLEMENTED_UNVERIFIED"  # never VERIFIED: Phase 0 does not execute tests
            m["implementation_status"] = status
            await self._item(run_id, "frontend_module", m["name"], m["name"], m, status, "INFERRED", "frontend_analysis")
            for c in m["api_clients"]:
                await self._rel(run_id, "frontend_module", m["name"], "api_client", c, "frontend_uses_api_client", "VERIFIED_RELATIONSHIP")
        return len(mods)

    async def _st_api(self, run_id, sc, ctx) -> int:
        eps = await asyncio.to_thread(sc.api_endpoints)
        ctx["apis"] = eps
        calls = await asyncio.to_thread(sc.frontend_api_calls)
        test_refs = await asyncio.to_thread(sc.test_path_refs)
        refs_by_len: Dict[int, List[Dict[str, Any]]] = {}
        for t in test_refs:
            refs_by_len.setdefault(len(t["segments"]), []).append(t)
        seen = set()
        for e in eps:
            k = (e["method"], e["path"], e["router_file"], e["handler"])
            if k in seen:
                continue
            seen.add(k)
            segs = sc._segments(e["path"])
            consumers = [{"client": c["client"], "line": c["line"], "url": c["url"]} for c in calls
                         if c["method"] == e["method"] and sc._same_route(segs, c["segments"])]
            tfiles = sorted({t["file"] for t in refs_by_len.get(len(segs), []) if sc._same_route(segs, t["segments"])})
            data = {k2: e[k2] for k2 in ("request_schema", "response_model", "documented_error_codes", "raised_error_codes", "validation", "auth_mechanism")}
            data.update(evidence=e["evidence"], frontend_consumers=consumers[:10],
                        test_references={"count": len(tfiles), "files": tfiles[:8],
                                         "note": "route path appears in these test files; not proof the tests pass"})
            await self.db.execute("INSERT INTO pa_apis VALUES (?,?,?,?,?,?,?,?,?,?)",
                                  (str(uuid.uuid4()), run_id, e["method"], e["path"], e["handler"], e["router_file"], int(e["auth_required"]),
                                   e["permission"], int(e["has_response_model"]), _j(data)))
            await self._evidence(run_id, "api_discovery", "api", f"{e['method']} {e['path']}", e["evidence"])
        by_router: Dict[str, List[Dict[str, Any]]] = {}
        for e in eps:
            by_router.setdefault(e["router_file"], []).append(e)
        for rf, items in by_router.items():
            name = Path(rf).stem
            await self._item(run_id, "backend_service", rf, name, {"router_file": rf, "endpoint_count": len(items),
                             "unauthenticated_endpoints": sum(1 for i in items if not i["auth_required"]),
                             "permissions": sorted({i["permission"] for i in items if i["permission"]})},
                             "discovered", "VERIFIED_STATIC", "api_discovery", [items[0]["evidence"][0]])
        rc = await asyncio.to_thread(sc.runtime_components)
        ctx["runtime"] = rc
        for kind, rows, verification in (("middleware", rc["middleware"], "VERIFIED_STATIC"), ("worker", rc["workers"], "INFERRED"),
                                         ("agent", rc["agents"], "INFERRED"), ("background_task_site", rc["background_task_sites"], "VERIFIED_STATIC"),
                                         ("error_handler", rc["error_handlers"], "VERIFIED_STATIC")):
            for r in rows:
                key = f"{r['file']}::{r['name']}" if kind != "background_task_site" else r["file"]
                await self._item(run_id, kind, key, r["name"], r, "discovered", verification, "api_discovery")
        return len(seen) + sum(len(v) for v in rc.values())

    async def _st_database(self, run_id, sc, ctx) -> int:
        db = await asyncio.to_thread(sc.database)
        ctx["db"] = db
        for t in db["tables"]:
            await self.db.execute("INSERT INTO pa_db_tables VALUES (?,?,?,?,?,?,?)",
                                  (str(uuid.uuid4()), run_id, t["name"], t["defined_in"], int(t["in_alembic"]), int(t["in_runtime_ddl"]),
                                   _j({k: v for k, v in t.items() if k != "evidence"})))
            await self._evidence(run_id, "database_schema", "db_table", t["name"], t["evidence"])
        for r in db["relationships"]:
            await self._rel(run_id, "db_table", r["from_table"], "db_table", r["to_table"], "foreign_key",
                            "VERIFIED_RELATIONSHIP" if r["target_exists"] else "UNVERIFIED_RELATIONSHIP", r)
        for m in db["migrations"]:
            await self._item(run_id, "migration", m["file"], m["revision"] or m["file"], m, "present", "VERIFIED_STATIC", "database_schema", m["evidence"])
        routers = sorted({a["router_file"] for a in ctx.get("apis", [])})
        usage = await asyncio.to_thread(sc.table_usage, {t["name"] for t in db["tables"]}, routers)
        for u in usage:
            await self._rel(run_id, "backend_service", u["router_file"], "db_table", u["table"], "router_uses_table", "INFERRED_RELATIONSHIP",
                            {"basis": "SQL text referencing this table in the router or a service/storage module it imports", "via": u["via"]})
        revs = [m for m in db["migrations"] if m["revision"]]
        parents = {m["down_revision"] for m in revs if m["down_revision"]}
        heads = sorted(m["revision"] for m in revs if m["revision"] not in parents)
        generic = ctx.get("repo", {}).get("profile") == "generic"
        inv = {"engines": [{k: v for k, v in e.items() if k != "evidence"} for e in db["engines"]],
               "schemas": ["not determined statically"] if generic else ["main (sqlite)", "public (postgresql)"],
               "table_count": len(db["tables"]), "migration_count": len(db["migrations"]), "alembic_heads": heads,
               "chain_breaks": db["migration_chain_breaks"],
               "tables_in_alembic": sum(1 for t in db["tables"] if t["in_alembic"]),
               "tables_runtime_ddl_only": sum(1 for t in db["tables"] if t["in_runtime_ddl"] and not t["in_alembic"]),
               "foreign_keys": len(db["relationships"]), "unindexed_foreign_keys": len(db["unindexed_foreign_keys"]),
               "note": "Derived statically from DDL strings and Alembic files; no live database was connected to."}
        await self._item(run_id, "database", "inventory", "Database inventory", inv, "discovered", "VERIFIED_STATIC", "database_schema",
                         [e for en in db["engines"] for e in en["evidence"]])
        return len(db["tables"])

    async def _st_engines(self, run_id, sc, ctx) -> int:
        engs = await asyncio.to_thread(sc.engines)
        ctx["engines"] = engs
        for e in engs:
            # Source exists, but nothing is executed in Phase 0, so never IMPLEMENTED_AND_VERIFIED.
            await self._item(run_id, "engine", e["name"], e["name"], e, "IMPLEMENTED_UNVERIFIED", "INFERRED", "engine_discovery")
            if e["api_router"]:
                await self._rel(run_id, "backend_service", e["api_router"], "engine", e["name"], "router_serves_engine", "INFERRED_RELATIONSHIP",
                                {"basis": "router filename equals engine package name"})
            if e["frontend_module"]:
                await self._rel(run_id, "engine", e["name"], "frontend_module", Path(e["frontend_module"]).name, "engine_has_frontend", "INFERRED_RELATIONSHIP",
                                {"basis": "dashboard directory name equals engine package name (hyphenated)"})
        lib = await asyncio.to_thread(sc.yaml_test_library)
        if lib["total"]:
            await self._item(run_id, "module_library", "yaml_tests", "YAML assessment test library", lib, "discovered", "VERIFIED_STATIC", "engine_discovery", [])
        return len(engs) + (1 if lib["total"] else 0)

    async def _st_auth(self, run_id, sc, ctx) -> int:
        n = 0
        groups: Dict[str, List[Dict[str, Any]]] = {}
        for e in ctx.get("apis", []):
            if not e["auth_required"]:
                groups.setdefault(e["router_file"], []).append(e)
        generic = ctx.get("repo", {}).get("profile") == "generic"
        if generic:
            # Foreign projects: public-by-design routes (health, login, docs...) are not findings, and since auth recognition is
            # name-based the severities are one notch lower than for the platform's own, precisely-resolved routers.
            groups = {rf: [i for i in items if not _PUBLIC_PATH.match(i["path"])] for rf, items in groups.items()}
            groups = {rf: items for rf, items in groups.items() if items}
        for rf, items in sorted(groups.items()):
            mut = [i for i in items if i["method"] not in ("GET", "HEAD", "OPTIONS")]
            sev = ("medium" if mut else "low") if generic else ("high" if [i for i in items if i["method"] != "GET"] else "medium")
            listing = ", ".join(f"{i['method']} {i['path']}" for i in items[:12]) + (f" (+{len(items) - 12} more)" if len(items) > 12 else "")
            if generic:
                await self._finding(run_id, f"auth:{rf}", "finding", f"Routes without a recognised auth control in {Path(rf).name}", sev, rf, rf,
                                    items[0]["evidence"][0]["line_start"],
                                    f"{len(items)} route(s) have no authentication dependency, decorator, guard or middleware that this audit recognises: {listing}.",
                                    "If no app-wide authentication (reverse proxy, framework middleware, mounted sub-app) covers these paths, they are callable anonymously. "
                                    "Recognition is by common names (login_required, Depends(get_current_user), passport, @UseGuards...), so this is INFERRED, not confirmed.",
                                    "Confirm whether authentication is enforced elsewhere; if not (and the routes are not intentionally public), protect them.",
                                    "INFERRED", "authentication_analysis", [i["evidence"][0] for i in items[:5]])
                n += 1
                continue
            await self._finding(run_id, f"auth:{rf}", "finding", f"Routes without an in-router auth dependency in {Path(rf).name}", sev, rf, rf,
                                items[0]["evidence"][0]["line_start"],
                                f"{len(items)} route(s) declare no Depends(require_permission/require_role/get_current_user) and the router has no router-level auth dependency: {listing}.",
                                "If no app-level auth middleware covers these paths, they are callable unauthenticated. Static analysis cannot see middleware, so this is INFERRED, not confirmed.",
                                "Confirm whether middleware protects these paths; if not (and they are not intentionally public such as login/health), add Depends(require_permission(...)).",
                                "INFERRED", "authentication_analysis", [i["evidence"][0] for i in items[:5]])
            n += 1
        return n

    async def _inspect_group(self, run_id, ctx, kind: str, names: set, stage: str) -> int:
        engs = [e for e in ctx.get("engines", []) if e["name"] in names]
        apis = [a for a in ctx.get("apis", []) if Path(a["router_file"]).stem in names or any(n in a["path"] for n in names)]
        for e in engs:
            await self._item(run_id, kind, e["name"], e["name"], {
                "source_path": e["source_path"], "python_files": e["python_files"], "lines_of_code": e["lines_of_code"],
                "api_endpoints": sum(1 for a in apis if Path(a["router_file"]).stem == e["name"]),
                "has_frontend": bool(e["frontend_module"]), "test_files": e["test_files"],
                "assessment": "Factual inventory of source present. The reviewed capability assessment (status per feature, relationship classes, gaps) is the 'assessment' item imported from the manual review register, if the audited repository ships one.",
            }, "UNVERIFIED", "UNVERIFIED", stage, e["evidence"])
        return len(engs)

    async def _st_attack_graph(self, run_id, sc, ctx) -> int:
        return await self._inspect_group(run_id, ctx, "attack_graph", {"attack_graph", "attack_engine"}, "attack_graph_inspection")

    async def _st_purple(self, run_id, sc, ctx) -> int:
        return await self._inspect_group(run_id, ctx, "purple_team", {"purple_team", "detection"}, "purple_team_inspection")

    async def _st_tests(self, run_id, sc, ctx) -> int:
        ts = await asyncio.to_thread(sc.tests)
        ctx["tests"] = ts
        for t in ts:
            await self._item(run_id, "test_file", t["path"], t["path"], t, "not_executed", "VERIFIED_STATIC", "test_discovery", t["evidence"])
        return len(ts)

    async def _st_deploy(self, run_id, sc, ctx) -> int:
        d = await asyncio.to_thread(sc.deployment)
        ctx["deploy"] = d
        n = 0
        for kind in ("compose", "dockerfiles", "ci"):
            for x in d[kind]:
                await self._item(run_id, "deployment", x["file"], x["file"], {**x, "type": kind}, "present", "VERIFIED_STATIC", "deployment_analysis", x["evidence"])
                n += 1
        for x in d["dockerfiles"]:
            if x["runs_as_root"]:
                await self._finding(run_id, f"deploy:root:{x['file']}", "finding", f"{x['file']} has no USER directive (container runs as root)", "medium", x["file"], x["file"], None,
                                    "No USER instruction found in any stage of the Dockerfile.", "Container processes run as uid 0; a container escape or file-write bug has higher impact.",
                                    "Add a non-root USER (and chown required paths) in the final stage.", "VERIFIED_STATIC", "deployment_analysis", x["evidence"])
        return n

    async def _st_debt(self, run_id, sc, ctx) -> int:
        n = 0
        db = ctx.get("db", {"tables": [], "migrations": [], "migration_chain_breaks": [], "relationships": []})

        async def debt(fp, title, sev, comp, desc, impact, fix, evs, path=None):
            nonlocal n
            await self._finding(run_id, f"debt:{fp}", "technical_debt", title, sev, comp, path, None, desc, impact, fix, "VERIFIED_STATIC", "technical_debt", evs)
            n += 1

        generic = ctx.get("repo", {}).get("profile") == "generic"
        drift = [t for t in db["tables"] if t["in_runtime_ddl"] and not t["in_alembic"]]
        if drift and (not generic or db["migrations"]):      # "drift from Alembic" only means something when the project uses Alembic
            await debt("schema-drift", f"{len(drift)} tables are created only by runtime DDL, not Alembic", "medium", "database",
                       "Tables created via CREATE TABLE IF NOT EXISTS in application code with no matching alembic create_table: " + ", ".join(sorted(t["name"] for t in drift)[:30]),
                       "Two sources of schema truth; Alembic history cannot reproduce or roll back these tables, and column changes are not versioned.",
                       "Backfill Alembic migrations (guarded with has_table) for these tables, then keep runtime DDL as a fallback only.", [drift[0]["evidence"][0]])
        nodown = [m for m in db["migrations"] if not m["has_downgrade"]]
        if nodown:
            await debt("migrations-no-downgrade", f"{len(nodown)} Alembic migrations define no downgrade()", "low", "database",
                       ", ".join(m["file"] for m in nodown[:10]), "Migrations cannot be rolled back.", "Add reversible downgrade() functions.", [nodown[0]["evidence"][0]])
        if db["migration_chain_breaks"]:
            await debt("migration-chain-break", "Alembic down_revision points to a missing revision", "high", "database",
                       "Revisions with missing parent: " + ", ".join(map(str, db["migration_chain_breaks"])), "alembic upgrade head will fail.", "Fix down_revision chain.", [db["migrations"][0]["evidence"][0]])
        ufk = db.get("unindexed_foreign_keys", [])
        if ufk:
            await debt("unindexed-fks", f"{len(ufk)} foreign-key columns have no leading index", "low", "database",
                       ", ".join(f"{u['table']}.{u['column']}" for u in ufk[:25]),
                       "Joins and parent-row deletes scan the child table; cost grows with table size.", "Add an index whose first column is the FK column.", [ufk[0]["evidence"][0]])
        nopk = [t for t in db["tables"] if not t["primary_key"] and t["columns"]]
        if nopk:
            await debt("tables-no-pk", f"{len(nopk)} tables declare no primary key", "low", "database", ", ".join(sorted(t["name"] for t in nopk)[:30]),
                       "Row identity and replication/upsert behaviour are undefined.", "Add primary keys.", [nopk[0]["evidence"][0]])
        seen: Dict[tuple, Dict[str, Any]] = {}
        dups = []
        for e in ctx.get("apis", []):
            k = (e["method"], e["path"])
            prev = seen.get(k)
            if prev and (prev["router_file"], prev["handler"]) != (e["router_file"], e["handler"]):
                dups.append((k, prev, e))
            seen.setdefault(k, e)
        for k, a, b in dups[:20]:
            await debt(f"dup-route:{k[0]}:{k[1]}", f"Duplicate route {k[0]} {k[1]}", "medium", a["router_file"],
                       f"Registered in {a['router_file']}::{a['handler']} and {b['router_file']}::{b['handler']}.",
                       "Only the first-registered handler serves requests; the other is dead code.", "Remove or re-path one definition.", [a["evidence"][0], b["evidence"][0]], a["router_file"])
        for m in ctx.get("frontend", []):
            if m["unresolved_api_imports"]:
                await debt(f"fe-broken-import:{m['name']}", f"Frontend module '{m['name']}' imports missing API client(s)", "high", m["source_dir"],
                           "Unresolved: " + ", ".join(m["unresolved_api_imports"]), "Page fails to compile/render.", "Create or fix the import.", m["evidence"][:1], m["source_dir"])
        noeng = [e for e in ctx.get("engines", []) if e["test_files"] == 0 and not e.get("generic")]
        if noeng:
            await debt("engines-no-tests", f"{len(noeng)} engine packages have no tests/<engine>/ test files", "medium", "engines",
                       ", ".join(e["name"] for e in noeng), "No automated regression coverage located by directory convention (tests elsewhere may still cover them).",
                       "Add tests under tests/<engine>/ or document where coverage lives.", [noeng[0]["evidence"][0]] if noeng[0]["evidence"] else [])
        unpinned = [d for d in ctx.get("deps", []) if d["ecosystem"] == "pypi" and not d["pinned"] and not d.get("dev")]
        if unpinned:
            manifest = unpinned[0].get("manifest") or "requirements.txt"
            await debt("unpinned-python-deps", f"{len(unpinned)} Python dependencies are not pinned with ==", "low", manifest,
                       ", ".join(d["name"] for d in unpinned[:25]), "Builds are not reproducible and may pick up breaking/vulnerable releases.", "Pin versions (e.g. pip-compile).", unpinned[0]["evidence"][:1], manifest)
        if generic:
            await self._generic_debt(sc, ctx, debt)       # `debt` counts what it records
        return n

    async def _generic_debt(self, sc: RepoScanner, ctx: Dict[str, Any], debt) -> None:
        """Hygiene checks that make sense for any project. Each is a statement about files that were actually found (or not found)."""
        add = debt
        repo = ctx.get("repo", {})
        if not ctx.get("tests") and any(ext in (repo.get("files_by_extension") or {}) for ext in (".py", ".js", ".ts", ".tsx", ".go", ".java", ".rb", ".php", ".rs", ".cs")):
            await add("no-tests", "No automated test files were found", "medium", "tests",
                      "No test files were recognised (pytest/unittest, jest/vitest/playwright, go test, JUnit, RSpec) although the project contains source code.",
                      "Regressions are only caught by manual testing; refactoring and dependency upgrades carry more risk.",
                      "Add automated tests for the critical paths, or point the audit at the folder that contains them.", [])
        manifests = {d["manifest"]: d for d in ctx.get("deps", []) if d["ecosystem"] == "npm"}
        for manifest, d in sorted(manifests.items()):
            folder = Path(manifest).parent
            sibling = {p.name for p in (sc.root / folder).iterdir()} if (sc.root / folder).is_dir() else set()
            if not sibling & set(_LOCKFILES):
                await add(f"no-lockfile:{manifest}", f"{manifest} has no lockfile", "low", manifest,
                          f"No {', '.join(_LOCKFILES[:3])} next to {manifest}.", "Installs are not reproducible: each build can resolve different transitive versions, including vulnerable ones.",
                          "Commit the lockfile generated by your package manager.", d["evidence"][:1], manifest)
        loose = [d for d in ctx.get("deps", []) if d["ecosystem"] == "npm" and not d.get("dev") and d["spec"] in ("*", "latest", "x", "")]
        if loose:
            await add("npm-wildcard-deps", f"{len(loose)} npm dependencies accept any version", "low", loose[0]["manifest"],
                      ", ".join(d["name"] for d in loose[:25]), "Any release, including a breaking or compromised one, can be installed.",
                      "Declare a version range (^x.y.z) or pin exactly.", loose[0]["evidence"][:1], loose[0]["manifest"])
        deploy = ctx.get("deploy") or {}
        floating = []
        for x in deploy.get("dockerfiles", []):
            text = sc.read(sc.safe(x["file"])) or ""
            stages = {a.lower() for a in re.findall(r"^FROM\s+\S+\s+AS\s+(\S+)", text, re.I | re.M)}      # FROM <earlier-stage> is not an image
            floating += [(x["file"], b) for b in x["base_images"]
                         if b.lower() != "scratch" and b.lower() not in stages and (":" not in b.split("/")[-1] or b.endswith(":latest"))
                         and "$" not in b and "@sha256" not in b]
        if floating:
            await add("docker-floating-base", f"{len(floating)} Docker base image(s) are not pinned to a version", "low", floating[0][0],
                      ", ".join(f"{f}: {b}" for f, b in floating[:12]), "The same Dockerfile builds a different image over time; a bad upstream release changes your image silently.",
                      "Pin base images to a version tag, ideally a digest.", [], floating[0][0])
        if not deploy.get("ci") and repo.get("file_count"):
            await add("no-ci", "No CI/CD configuration found", "low", "ci",
                      "No .github/workflows or .gitlab-ci.yml was found.", "Tests and checks are not enforced on every change.",
                      "Add a CI pipeline that runs tests and security checks on each pull request.", [])

    async def _st_manual_review(self, run_id, sc, ctx) -> int:
        """Import reviewed findings/assessments, re-hashing every cited file. A malformed register fails the stage loudly."""
        from siorf.platform_audit.review_register import evaluate, load_register
        reg = await asyncio.to_thread(load_register, sc)
        if reg is None:
            return 0  # this repository ships no review register: nothing to import (not an error)
        ev = await asyncio.to_thread(evaluate, sc, reg)
        n = 0

        def dbev(e: Dict[str, Any]) -> Dict[str, Any]:
            return {"type": e.get("type", "code_location"), "path": e["path"], "line_start": e.get("line_start"), "line_end": e.get("line_end"),
                    "sha256": e.get("sha256"), "verification": "VERIFIED_MANUAL" if e["state"] == "current" else "STALE_REVIEW"}

        for f in ev["findings"]:
            first = f["evidence"][0]
            desc = (f"{f['description']}\n\nVerification: static code review on {ev['reviewed_at']}; read and traced, not dynamically exploited."
                    + (" STALE: cited code changed since this was confirmed; re-review before relying on it." if f["stale"] else ""))
            await self._finding(run_id, f"manual:{f['id']}", "finding", f"{f['id']}: {f['title']}", f["severity"], f.get("component"), first["path"], first.get("line_start"),
                                desc, f.get("impact"), f["remediation"], "STALE_REVIEW" if f["stale"] else "VERIFIED_MANUAL", "manual_review_import", [dbev(e) for e in f["evidence"]])
            n += 1
        for key, a in ev["assessments"].items():
            meta = {k: ev[k] for k in ("reviewed_at", "reviewer", "verification_method")}
            await self._item(run_id, "assessment", key, a.get("title", key), {**a, **meta}, "stale" if a["stale"] else "current",
                             "STALE_REVIEW" if a["stale"] else "VERIFIED_MANUAL", "manual_review_import",
                             [dbev(e) for ft in a["features"] for e in ft["evidence"]])
            n += 1
        return n

    async def _st_report(self, run_id, sc, ctx) -> int:
        await self.generate_report(run_id, "json", None)
        return 1

    # ---- queries -----------------------------------------------------------
    async def _page(self, table: str, where: str, params: List[Any], limit: int, offset: int, sort: str, desc: bool, default_sort: str) -> Dict[str, Any]:
        if sort not in SORTABLE.get(table, set()):
            sort = default_sort
        total = (await self.db.fetchone(f"SELECT COUNT(*) AS c FROM {table} {where}", tuple(params)))["c"]
        rows = await self.db.fetchall(f"SELECT * FROM {table} {where} ORDER BY {sort} {'DESC' if desc else 'ASC'} LIMIT ? OFFSET ?", tuple(params) + (limit, offset))
        return {"items": [_row(r) for r in rows], "total": total, "limit": limit, "offset": offset}

    async def _run_filter(self, run_id: Optional[str]) -> Tuple[str, list]:
        """WHERE clause of a listing over one run, or over every run the caller may see."""
        if run_id:
            await self._require_run(run_id)
            return "WHERE run_id=?", [run_id]
        condition, params = self._of_visible_runs()
        return (f"WHERE {condition}" if condition else ""), list(params)

    async def latest_run_id(self) -> Optional[str]:
        await self.ensure_schema()
        visible, params = self._visible()
        condition = f" AND {visible}" if visible else ""
        r = await self.db.fetchone(
            f"SELECT run_id FROM pa_runs WHERE status IN ('completed','partially_completed'){condition} ORDER BY created_at DESC LIMIT 1", params)
        return r["run_id"] if r else None

    async def _resolve(self, run_id: Optional[str]) -> Optional[str]:
        rid = run_id or await self.latest_run_id()
        if run_id:
            await self.get_run(run_id)
        return rid

    async def list_items(self, kind: str, run_id: Optional[str], q: Optional[str], status: Optional[str], limit: int, offset: int, sort: str, desc: bool) -> Dict[str, Any]:
        rid = await self._resolve(run_id)
        if not rid:
            return {"items": [], "total": 0, "limit": limit, "offset": offset, "run_id": None}
        where, p = "WHERE run_id=? AND kind=?", [rid, kind]
        if q:
            where += " AND (name LIKE ? OR key LIKE ?)"; p += [f"%{q}%"] * 2
        if status:
            where += " AND status=?"; p.append(status)
        out = await self._page("pa_items", where, p, limit, offset, sort, desc, "name")
        out["run_id"] = rid
        return out

    async def get_item(self, item_id: str) -> Dict[str, Any]:
        await self.ensure_schema()
        r = _row(await self.db.fetchone("SELECT * FROM pa_items WHERE item_id=?", (item_id,)))
        if not r:
            raise AuditError("Item not found", 404)
        await self._require_run(r["run_id"], "Item not found")
        r["evidence"] = [_row(e) for e in await self.db.fetchall("SELECT * FROM pa_evidence WHERE run_id=? AND owner_kind=? AND owner_key=?", (r["run_id"], r["kind"], r["key"]))]
        r["relationships"] = [_row(x) for x in await self.db.fetchall(
            "SELECT * FROM pa_relationships WHERE run_id=? AND ((src_kind=? AND src_key=?) OR (dst_kind=? AND dst_key=?))",
            (r["run_id"], r["kind"], r["key"], r["kind"], r["key"]))]
        # Findings attached to this component: by component name or by a source path under it.
        d = r["data"] if isinstance(r["data"], dict) else {}
        path = d.get("source_dir") or d.get("source_path") or d.get("router_file") or d.get("file") or r["key"]
        r["findings"] = [_row(x) for x in await self.db.fetchall(
            "SELECT finding_id, kind, title, severity, verification_status, status FROM pa_findings "
            "WHERE run_id=? AND (component=? OR source_path=? OR source_path LIKE ?) ORDER BY severity_rank LIMIT 50",
            (r["run_id"], r["key"], path, f"{path}/%"))]
        return r

    async def list_apis(self, run_id, q, method, auth, limit, offset, sort, desc) -> Dict[str, Any]:
        rid = await self._resolve(run_id)
        if not rid:
            return {"items": [], "total": 0, "limit": limit, "offset": offset, "run_id": None}
        where, p = "WHERE run_id=?", [rid]
        if q:
            where += " AND (path LIKE ? OR handler LIKE ? OR router_file LIKE ?)"; p += [f"%{q}%"] * 3
        if method:
            where += " AND method=?"; p.append(method.upper())
        if auth is not None:
            where += " AND auth_required=?"; p.append(int(auth))
        out = await self._page("pa_apis", where, p, limit, offset, sort, desc, "path")
        out["run_id"] = rid
        return out

    async def get_api(self, api_id: str) -> Dict[str, Any]:
        await self.ensure_schema()
        r = _row(await self.db.fetchone("SELECT * FROM pa_apis WHERE api_id=?", (api_id,)))
        if not r:
            raise AuditError("API endpoint not found", 404)
        await self._require_run(r["run_id"], "API endpoint not found")
        r["database_dependencies"] = [
            {"table": x["dst_key"], "basis": x["basis"], "via": (_row(x)["data"] or {}).get("via")} for x in await self.db.fetchall(
                "SELECT * FROM pa_relationships WHERE run_id=? AND rel_type='router_uses_table' AND src_key=?", (r["run_id"], r["router_file"]))]
        clients = {Path(c["client"]).stem for c in (r["data"] or {}).get("frontend_consumers", [])}
        mods = await self.db.fetchall("SELECT src_key, dst_key FROM pa_relationships WHERE run_id=? AND rel_type='frontend_uses_api_client'", (r["run_id"],))
        r["frontend_modules"] = sorted({m["src_key"] for m in mods if m["dst_key"] in clients})
        r["evidence"] = [_row(e) for e in await self.db.fetchall(
            "SELECT * FROM pa_evidence WHERE run_id=? AND owner_kind='api' AND owner_key=?", (r["run_id"], f"{r['method']} {r['path']}"))]
        return r

    async def list_tables(self, run_id, q, limit, offset, sort, desc) -> Dict[str, Any]:
        rid = await self._resolve(run_id)
        if not rid:
            return {"items": [], "total": 0, "limit": limit, "offset": offset, "run_id": None}
        where, p = "WHERE run_id=?", [rid]
        if q:
            where += " AND name LIKE ?"; p.append(f"%{q}%")
        out = await self._page("pa_db_tables", where, p, limit, offset, sort, desc, "name")
        out["run_id"] = rid
        return out

    async def get_table(self, table_id: str) -> Dict[str, Any]:
        await self.ensure_schema()
        r = _row(await self.db.fetchone("SELECT * FROM pa_db_tables WHERE table_id=?", (table_id,)))
        if not r:
            raise AuditError("Table not found", 404)
        await self._require_run(r["run_id"], "Table not found")
        r["evidence"] = [_row(e) for e in await self.db.fetchall("SELECT * FROM pa_evidence WHERE run_id=? AND owner_kind='db_table' AND owner_key=?", (r["run_id"], r["name"]))]
        r["relationships"] = [_row(x) for x in await self.db.fetchall(
            "SELECT * FROM pa_relationships WHERE run_id=? AND rel_type='foreign_key' AND (src_key=? OR dst_key=?)", (r["run_id"], r["name"], r["name"]))]
        return r

    async def get_item_of_kind(self, item_id: str, kinds: tuple) -> Dict[str, Any]:
        """get_item restricted to certain kinds, so /engines/{id} cannot be used to read an unrelated item."""
        item = await self.get_item(item_id)
        if item["kind"] not in kinds:
            raise AuditError("Item not found", 404)
        return item

    async def list_relationships(self, run_id, rel_type, limit, offset) -> Dict[str, Any]:
        rid = await self._resolve(run_id)
        if not rid:
            return {"items": [], "total": 0, "limit": limit, "offset": offset, "run_id": None}
        where, p = "WHERE run_id=?", [rid]
        if rel_type:
            where += " AND rel_type=?"; p.append(rel_type)
        total = (await self.db.fetchone(f"SELECT COUNT(*) AS c FROM pa_relationships {where}", tuple(p)))["c"]
        rows = await self.db.fetchall(f"SELECT * FROM pa_relationships {where} ORDER BY rel_type, src_key LIMIT ? OFFSET ?", tuple(p) + (limit, offset))
        return {"items": [_row(r) for r in rows], "total": total, "limit": limit, "offset": offset, "run_id": rid}

    async def list_findings(self, run_id, kind, severity, status, q, limit, offset, sort, desc) -> Dict[str, Any]:
        rid = await self._resolve(run_id)
        if not rid:
            return {"items": [], "total": 0, "limit": limit, "offset": offset, "run_id": None}
        where, p = "WHERE run_id=?", [rid]
        for col, val in (("kind", kind), ("severity", severity), ("status", status)):
            if val:
                where += f" AND {col}=?"; p.append(val)
        if q:
            where += " AND (title LIKE ? OR component LIKE ?)"; p += [f"%{q}%"] * 2
        out = await self._page("pa_findings", where, p, limit, offset, sort, desc, "severity_rank")
        out["run_id"] = rid
        return out

    async def get_finding(self, finding_id: str) -> Dict[str, Any]:
        await self.ensure_schema()
        r = _row(await self.db.fetchone("SELECT * FROM pa_findings WHERE finding_id=?", (finding_id,)))
        if not r:
            raise AuditError("Finding not found", 404)
        await self._require_run(r["run_id"], "Finding not found")
        r["evidence"] = [_row(e) for e in await self.db.fetchall("SELECT * FROM pa_evidence WHERE run_id=? AND owner_key=?", (r["run_id"], r["fingerprint"]))]
        return r

    async def update_finding(self, finding_id: str, status: str, note: Optional[str], actor: Optional[str]) -> Dict[str, Any]:
        if status not in FINDING_STATUSES:
            raise AuditError(f"status must be one of {sorted(FINDING_STATUSES)}", 422)
        f = await self.get_finding(finding_id)
        await self.db.execute("UPDATE pa_findings SET status=?, status_note=?, updated_by=?, updated_at=? WHERE finding_id=?", (status, note, actor, time.time(), finding_id))
        await self._event(f["run_id"], actor, "finding.status_changed", {"finding_id": finding_id, "from": f["status"], "to": status})
        return await self.get_finding(finding_id)

    async def list_evidence(self, run_id, q, etype, limit, offset, sort, desc) -> Dict[str, Any]:
        rid = await self._resolve(run_id)
        if not rid:
            return {"items": [], "total": 0, "limit": limit, "offset": offset, "run_id": None}
        where, p = "WHERE run_id=?", [rid]
        if q:
            where += " AND path LIKE ?"; p.append(f"%{q}%")
        if etype:
            where += " AND type=?"; p.append(etype)
        out = await self._page("pa_evidence", where, p, limit, offset, sort, desc, "path")
        out["run_id"] = rid
        return out

    async def list_events(self, run_id: Optional[str], limit: int, offset: int) -> Dict[str, Any]:
        await self.ensure_schema()
        where, p = await self._run_filter(run_id)
        total = (await self.db.fetchone(f"SELECT COUNT(*) AS c FROM pa_events {where}", tuple(p)))["c"]
        rows = await self.db.fetchall(f"SELECT * FROM pa_events {where} ORDER BY created_at DESC LIMIT ? OFFSET ?", tuple(p) + (limit, offset))
        return {"items": [_row(r) for r in rows], "total": total, "limit": limit, "offset": offset}

    async def graph(self, run_id: Optional[str]) -> Dict[str, Any]:
        """Architecture graph: nodes are persisted inventory records, edges persisted relationships (each with its basis)."""
        rid = await self._resolve(run_id)
        if not rid:
            return {"nodes": [], "edges": [], "run_id": None}
        nodes: Dict[str, Dict[str, Any]] = {}
        for it in await self.db.fetchall("SELECT item_id,kind,key,name,status,verification_status FROM pa_items WHERE run_id=? AND kind IN ('frontend_module','backend_service','engine','deployment','middleware','worker','agent')", (rid,)):
            nodes[f"{it['kind']}:{it['key']}"] = {"id": f"{it['kind']}:{it['key']}", "type": it["kind"], "label": it["name"], "status": it["status"],
                                                  "verification": it["verification_status"], "item_id": it["item_id"]}
        for t in await self.db.fetchall("SELECT table_id,name FROM pa_db_tables WHERE run_id=?", (rid,)):
            nodes[f"db_table:{t['name']}"] = {"id": f"db_table:{t['name']}", "type": "db_table", "label": t["name"], "status": None,
                                              "verification": "VERIFIED_STATIC", "table_id": t["table_id"]}
        run_row = await self.db.fetchone("SELECT completed_at, started_at FROM pa_runs WHERE run_id=?", (rid,))
        edges = []
        for r in await self.db.fetchall("SELECT * FROM pa_relationships WHERE run_id=?", (rid,)):
            s, d = f"{r['src_kind']}:{r['src_key']}", f"{r['dst_kind']}:{r['dst_key']}"
            nodes.setdefault(s, {"id": s, "type": r["src_kind"], "label": r["src_key"], "status": None, "verification": "VERIFIED_STATIC"})
            nodes.setdefault(d, {"id": d, "type": r["dst_kind"], "label": r["dst_key"], "status": None, "verification": "VERIFIED_STATIC"})
            edges.append({"source": s, "target": d, "type": r["rel_type"], "basis": r["basis"]})
        return {"nodes": list(nodes.values()), "edges": edges, "run_id": rid, "scanned_at": (run_row or {}).get("completed_at") or (run_row or {}).get("started_at")}

    async def summary(self, run_id: Optional[str]) -> Dict[str, Any]:
        rid = await self._resolve(run_id)
        if not rid:
            return {"run_id": None}

        async def cnt(sql: str, *p: Any) -> int:
            return (await self.db.fetchone(sql, (rid,) + p))["c"]
        kind = lambda k: cnt("SELECT COUNT(*) AS c FROM pa_items WHERE run_id=? AND kind=?", k)  # noqa: E731
        tests = [_row(x) for x in await self.db.fetchall("SELECT data FROM pa_items WHERE run_id=? AND kind='test_file'", (rid,))]
        fe_status = Counter(r["status"] for r in await self.db.fetchall("SELECT status FROM pa_items WHERE run_id=? AND kind='frontend_module'", (rid,)))
        sev = Counter(r["severity"] for r in await self.db.fetchall("SELECT severity FROM pa_findings WHERE run_id=? AND kind='finding' AND status='open'", (rid,)))
        debt = Counter(r["severity"] for r in await self.db.fetchall("SELECT severity FROM pa_findings WHERE run_id=? AND kind='technical_debt' AND status='open'", (rid,)))
        run_row = await self.db.fetchone("SELECT scope_root, target_type, target_ref, target_branch FROM pa_runs WHERE run_id=?", (rid,)) or {}
        repo_item = _row(await self.db.fetchone("SELECT data FROM pa_items WHERE run_id=? AND kind='repository'", (rid,)))
        repo_data = (repo_item or {}).get("data") or {}
        ttype = run_row.get("target_type") or "self"
        return {
            "run_id": rid,
            "profile": repo_data.get("profile") or ("platform" if ttype == "self" else None),
            "languages": repo_data.get("languages") or {},
            "target": {"type": ttype, "name": run_row.get("scope_root"), "branch": run_row.get("target_branch"),
                       "url": run_row.get("target_ref") if ttype == "git" else None},
            "frontend_modules": await kind("frontend_module"), "backend_services": await kind("backend_service"),
            "api_endpoints": await cnt("SELECT COUNT(*) AS c FROM pa_apis WHERE run_id=?"),
            "unauthenticated_api_endpoints": await cnt("SELECT COUNT(*) AS c FROM pa_apis WHERE run_id=? AND auth_required=0"),
            "database_tables": await cnt("SELECT COUNT(*) AS c FROM pa_db_tables WHERE run_id=?"),
            "migrations": await kind("migration"), "engines": await kind("engine"), "dependencies": await kind("dependency"),
            "test_files": len(tests), "tests_discovered": sum(t["data"]["test_count"] for t in tests),
            "tests_statically_skipped": sum(t["data"]["statically_skipped"] for t in tests),
            "tests_passing": None, "tests_failing": None,  # not executed in passive discovery; None = unknown, not zero
            "frontend_status_breakdown": dict(fe_status),
            "open_findings_by_severity": dict(sev), "open_technical_debt_by_severity": dict(debt),
            "evidence_records": await cnt("SELECT COUNT(*) AS c FROM pa_evidence WHERE run_id=?"),
            "relationships": await cnt("SELECT COUNT(*) AS c FROM pa_relationships WHERE run_id=?"),
            "repositories": await kind("repository"),
            "middleware": await kind("middleware"),
            # Worker/agent counts are by class-name convention (INFERRED); task sites are exact AST call sites.
            "background_workers": await kind("worker"), "agent_types": await kind("agent"),
            "background_task_call_sites": sum(r["data"].get("count", 0) for r in [_row(x) for x in await self.db.fetchall(
                "SELECT data FROM pa_items WHERE run_id=? AND kind='background_task_site'", (rid,))]),
            "error_handlers": await kind("error_handler"),
            "yaml_assessment_tests": sum(r["data"].get("total", 0) for r in [_row(x) for x in await self.db.fetchall(
                "SELECT data FROM pa_items WHERE run_id=? AND kind='module_library'", (rid,))]),
            "unverified_components": sum(n for s_, n in fe_status.items() if s_ == "IMPLEMENTED_UNVERIFIED") + await kind("engine"),
            "broken_components": fe_status.get("BROKEN", 0),
            "critical_technical_debt": debt.get("critical", 0) + debt.get("high", 0),
            "stale_reviews": await cnt("SELECT COUNT(*) AS c FROM pa_findings WHERE run_id=? AND verification_status='STALE_REVIEW'"),
            "pending_audit_tasks": await self._pending_tasks(rid if run_id else None),
        }

    async def _pending_tasks(self, run_id: Optional[str] = None) -> int:
        """Stages not yet completed in the selected run, or (no selection) in the most recent run (queued/running/failed/cancelled)."""
        if run_id:
            target = run_id
        else:
            visible, params = self._visible()
            where = f" WHERE {visible}" if visible else ""
            r = await self.db.fetchone(f"SELECT run_id FROM pa_runs{where} ORDER BY created_at DESC LIMIT 1", params)
            if not r:
                return 0
            target = r["run_id"]
        return (await self.db.fetchone("SELECT COUNT(*) AS c FROM pa_stages WHERE run_id=? AND status!='completed'", (target,)))["c"]

    # ---- reports -----------------------------------------------------------
    async def _collect(self, run_id: str) -> Dict[str, Any]:
        """Read everything the report needs from the audit tables (never from the repository)."""
        run = await self.get_run(run_id)
        rows = [_row(r) for r in await self.db.fetchall("SELECT * FROM pa_items WHERE run_id=? ORDER BY kind, name", (run_id,))]
        items: Dict[str, List[Dict[str, Any]]] = {}
        for r in rows:
            items.setdefault(r["kind"], []).append(r)
        ev_rows = await self.db.fetchall("SELECT type, verification_status FROM pa_evidence WHERE run_id=?", (run_id,))
        return {
            "run": run, "stages": run["stages"], "summary": await self.summary(run_id), "items": items,
            "apis": [_row(r) for r in await self.db.fetchall("SELECT * FROM pa_apis WHERE run_id=? ORDER BY path, method", (run_id,))],
            "tables": [_row(r) for r in await self.db.fetchall("SELECT * FROM pa_db_tables WHERE run_id=? ORDER BY name", (run_id,))],
            "relationships": [_row(r) for r in await self.db.fetchall(
                "SELECT * FROM pa_relationships WHERE run_id=? ORDER BY rel_type, src_key", (run_id,))],
            "findings": [_row(r) for r in await self.db.fetchall("SELECT * FROM pa_findings WHERE run_id=? ORDER BY severity_rank, title", (run_id,))],
            "evidence_stats": {"total": len(ev_rows), "by_type": dict(Counter(r["type"] for r in ev_rows)),
                               "by_status": dict(Counter(r["verification_status"] for r in ev_rows))},
        }

    async def generate_report(self, run_id: str, fmt: str, actor: Optional[str], inventory: str = "apis") -> Dict[str, Any]:
        from siorf.platform_audit import reporting
        if fmt not in ("json", "csv", "pdf"):
            raise AuditError("Supported report formats: json, csv, pdf", 422)
        run = await self.get_run(run_id)
        if run["status"] not in ("running", "completed", "partially_completed"):
            raise AuditError("Reports can only be generated from a run that has collected data", 409)
        data = await self._collect(run_id)
        sections = reporting.build_sections(data)
        body = {
            "run": {k: run[k] for k in ("run_id", "status", "created_at", "started_at", "completed_at", "scope_root")},
            "stages": [{k: x[k] for k in ("name", "status", "duration_ms", "error", "retry_count", "item_count")} for x in run["stages"]],
            "summary": data["summary"], "sections": sections, "limitations": reporting.LIMITATIONS,
        }
        if fmt == "json":
            content = json.dumps(body, default=str, indent=2)
        elif fmt == "csv":
            try:
                content = reporting.render_csv(sections, inventory)
            except ValueError as exc:
                raise AuditError(str(exc), 422) from exc
        else:
            try:
                pdf = await asyncio.to_thread(reporting.render_pdf, body)
            except ImportError as exc:  # never hand back non-PDF bytes labelled as PDF
                raise AuditError("PDF export requires the 'reportlab' package, which is not installed", 501) from exc
            content = base64.b64encode(pdf).decode("ascii")  # stored base64 in a TEXT column; decoded on download
        rep = {"report_id": str(uuid.uuid4()), "run_id": run_id, "format": fmt, "content": content, "sha256": hashlib.sha256(content.encode()).hexdigest(), "created_at": time.time()}
        await self.db.execute("INSERT INTO pa_reports VALUES (?,?,?,?,?,?,?)", (rep["report_id"], run_id, fmt, content, rep["sha256"], actor, rep["created_at"]))
        await self._event(run_id, actor, "report.generated", {"format": fmt, "report_id": rep["report_id"], "inventory": inventory if fmt == "csv" else None})
        return rep

    # ---- uploaded test / coverage reports ----------------------------------
    # The platform never runs tests: these are results somebody produced elsewhere and uploaded. They are parsed only.
    async def add_test_report(self, run_id: str, actor: Optional[str], workspace_id: Optional[str], junit: List[Tuple[str, bytes]],
                              coverage: List[Tuple[str, bytes]], commit_id: Optional[str] = None) -> Dict[str, Any]:
        from siorf.platform_audit import result_reports as rr
        run = await self.get_run(run_id)
        if run["status"] not in ("completed", "partially_completed"):
            raise AuditError("Test reports can only be attached to a completed audit run", 409)
        try:
            commit = (commit_id or "").strip().lower() or None
            if commit and not re.fullmatch(r"[0-9a-f]{7,64}", commit):
                raise rr.ReportError("commit_id must be 7 to 64 hexadecimal characters")
            if not junit:
                raise rr.ReportError("A JUnit XML report is required")
            if len(junit) > rr.MAX_JUNIT_FILES or len(coverage) > rr.MAX_COVERAGE_FILES:
                raise rr.ReportError(f"At most {rr.MAX_JUNIT_FILES} JUnit files and {rr.MAX_COVERAGE_FILES} coverage files per upload")
            files: List[Dict[str, Any]] = []
            labelled: Dict[str, List[Tuple[str, bytes]]] = {"junit": [], "coverage": []}
            for kind, group, cap in (("junit", junit, rr.MAX_JUNIT_BYTES), ("coverage", coverage, rr.MAX_COVERAGE_BYTES)):
                for filename, data in group:
                    name = rr.redact_text(re.split(r"[\\/]", filename or "")[-1] or f"{kind} file", 120)[0]
                    if not data:
                        raise rr.ReportError(f"{name}: the file is empty")
                    if len(data) > cap:
                        raise rr.ReportError(f"{name}: larger than the {cap // rr.MB} MB limit for a {kind} file", 413)
                    labelled[kind].append((name, data))
                    files.append({"kind": kind, "name": name, "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(),
                                  "format": "junit-xml" if kind == "junit" else rr.coverage_format(data)})
            if sum(f["bytes"] for f in files) > rr.MAX_UPLOAD_BYTES:
                raise rr.ReportError(f"The upload is larger than {rr.MAX_UPLOAD_BYTES // rr.MB} MB in total", 413)
            have = (await self.db.fetchone("SELECT COUNT(*) AS c FROM pa_test_reports WHERE run_id=?", (run_id,)))["c"]
            if have >= rr.MAX_REPORTS_PER_RUN:
                raise rr.ReportError(f"This run already has {rr.MAX_REPORTS_PER_RUN} test reports", 409)
            tests = await asyncio.to_thread(rr.parse_junit, labelled["junit"])
            cov = await asyncio.to_thread(rr.parse_coverage, labelled["coverage"]) if labelled["coverage"] else None
        except rr.ReportError as exc:
            await self._event(run_id, actor, "test_report.rejected", {"reason": str(exc)[:300]})
            raise AuditError(str(exc), exc.status_code) from exc

        repo = _row(await self.db.fetchone("SELECT data FROM pa_items WHERE run_id=? AND kind='repository'", (run_id,)))
        run_commit = ((repo or {}).get("data") or {}).get("head")
        warnings = list(tests["warnings"])
        if not commit:
            warnings.insert(0, "No commit id was given, so it is not known whether these results belong to the audited code.")
        elif not run_commit:
            warnings.insert(0, "The audit did not record a commit for its source, so the commit id of this report cannot be verified.")
        elif not (run_commit.startswith(commit) or commit.startswith(run_commit)):
            warnings.insert(0, f"Commit mismatch: this report is for {commit[:12]}, but the run audited {run_commit[:12]}.")
        rid = str(uuid.uuid4())
        await self.db.execute(
            "INSERT INTO pa_test_reports (report_id,run_id,scope_key,workspace_id,uploaded_by,uploaded_at,commit_id,run_commit,files,totals,"
            "failures,outcomes,coverage,warnings) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (rid, run_id, run.get("scope_key") or "self", workspace_id, actor, time.time(), commit, run_commit, _j(files), _j(tests["totals"]),
             _j(tests["failures"]), _j(tests["outcomes"]), _j(cov) if cov else None, _j(warnings)))
        await self._event(run_id, actor, "test_report.uploaded", {"report_id": rid, "commit_id": commit, "workspace_id": workspace_id,
                          "files": [{k: f[k] for k in ("kind", "name", "sha256")} for f in files], "totals": tests["totals"]})
        return await self.get_test_report(rid)

    @staticmethod
    def _decode_test_report(row: Dict[str, Any]) -> Dict[str, Any]:
        r = dict(row)
        for k in ("files", "totals", "failures", "outcomes", "coverage", "warnings"):
            if isinstance(r.get(k), str):
                r[k] = json.loads(r[k])
        return r

    @staticmethod
    def _test_report_head(r: Dict[str, Any]) -> Dict[str, Any]:
        head = {k: r[k] for k in ("report_id", "run_id", "uploaded_by", "uploaded_at", "commit_id", "run_commit", "files", "totals", "warnings")}
        cov = r.get("coverage")
        head["coverage"] = {**{k: cov[k] for k in ("formats", "lines", "covered", "percent")}, "file_count": len(cov["files"])} if cov else None
        return head

    async def _test_report_row(self, report_id: str) -> Dict[str, Any]:
        await self.ensure_schema()
        row = await self.db.fetchone("SELECT * FROM pa_test_reports WHERE report_id=?", (report_id,))
        if not row:
            raise AuditError("Test report not found", 404)
        await self._require_run(row["run_id"], "Test report not found")
        return self._decode_test_report(row)

    async def list_test_reports(self, run_id: str, limit: int, offset: int) -> Dict[str, Any]:
        await self.get_run(run_id)
        total = (await self.db.fetchone("SELECT COUNT(*) AS c FROM pa_test_reports WHERE run_id=?", (run_id,)))["c"]
        rows = await self.db.fetchall(
            "SELECT report_id,run_id,uploaded_by,uploaded_at,commit_id,run_commit,files,totals,coverage,warnings FROM pa_test_reports "
            "WHERE run_id=? ORDER BY uploaded_at DESC LIMIT ? OFFSET ?", (run_id, limit, offset))
        return {"items": [self._test_report_head(self._decode_test_report(r)) for r in rows], "total": total, "limit": limit, "offset": offset, "run_id": run_id}

    async def _mapped_coverage(self, report: Dict[str, Any]) -> List[Dict[str, Any]]:
        from siorf.platform_audit import result_reports as rr
        known = {r["path"] for r in await self.db.fetchall("SELECT DISTINCT path FROM pa_evidence WHERE run_id=?", (report["run_id"],))}
        known |= {r["router_file"] for r in await self.db.fetchall("SELECT DISTINCT router_file FROM pa_apis WHERE run_id=?", (report["run_id"],))}
        return await asyncio.to_thread(rr.map_coverage, report["coverage"]["files"], known)

    async def get_test_report(self, report_id: str) -> Dict[str, Any]:
        from siorf.platform_audit import result_reports as rr
        report = await self._test_report_row(report_id)
        out = self._test_report_head(report)
        out["failures"] = [{k: v for k, v in f.items() if k != "key"} for f in report["failures"]]
        # The previous report of the same target (same scope_key: any run of it, including this one), by upload time.
        visible, owned = self._of_visible_runs()
        condition = f" AND {visible}" if visible else ""
        prev_row = await self.db.fetchone(
            f"SELECT * FROM pa_test_reports WHERE scope_key=? AND uploaded_at<?{condition} ORDER BY uploaded_at DESC LIMIT 1",
            (report["scope_key"], report["uploaded_at"], *owned))
        out["comparison"] = None
        if prev_row:
            prev = self._decode_test_report(prev_row)
            out["comparison"] = {
                "previous": {k: prev[k] for k in ("report_id", "run_id", "uploaded_at", "commit_id", "totals")},
                **await asyncio.to_thread(rr.compare, report, prev),
                "coverage_percent": {"previous": (prev.get("coverage") or {}).get("percent"), "current": (report.get("coverage") or {}).get("percent")},
            }
        out["routers"] = None                  # None = no coverage report was uploaded: unknown for every router
        if report.get("coverage"):
            mapped = await self._mapped_coverage(report)
            routers = [r["key"] for r in await self.db.fetchall("SELECT key FROM pa_items WHERE run_id=? AND kind='backend_service'", (report["run_id"],))]
            out["routers"] = rr.router_coverage(mapped, routers)
            out["coverage"]["matches"] = dict(Counter(m["match"] for m in mapped))
        return out

    async def get_test_report_coverage(self, report_id: str, q: Optional[str], match: Optional[str], limit: int, offset: int) -> Dict[str, Any]:
        report = await self._test_report_row(report_id)
        if not report.get("coverage"):
            return {"items": [], "total": 0, "limit": limit, "offset": offset, "run_id": report["run_id"], "has_coverage": False}
        rows = await self._mapped_coverage(report)
        if q:
            needle = q.lower()
            rows = [r for r in rows if needle in r["path"].lower() or needle in (r["inventory_path"] or "").lower()]
        if match:
            rows = [r for r in rows if r["match"] == match]
        return {"items": rows[offset:offset + limit], "total": len(rows), "limit": limit, "offset": offset, "run_id": report["run_id"], "has_coverage": True}

    # ---- database explorer extras ------------------------------------------
    async def database_overview(self, run_id: Optional[str]) -> Dict[str, Any]:
        rid = await self._resolve(run_id)
        if not rid:
            return {"run_id": None, "items": []}
        rows = [_row(r) for r in await self.db.fetchall("SELECT * FROM pa_items WHERE run_id=? AND kind='database'", (rid,))]
        return {"run_id": rid, "items": rows}

    async def database_comparison(self, run_id: Optional[str]) -> Dict[str, Any]:
        """Schema comparison between the two schema sources: Alembic migrations vs. runtime CREATE TABLE statements."""
        rid = await self._resolve(run_id)
        if not rid:
            return {"run_id": None}
        rows = await self.db.fetchall("SELECT name, in_alembic, in_runtime_ddl, defined_in FROM pa_db_tables WHERE run_id=? ORDER BY name", (rid,))
        both = [r["name"] for r in rows if r["in_alembic"] and r["in_runtime_ddl"]]
        alembic_only = [r["name"] for r in rows if r["in_alembic"] and not r["in_runtime_ddl"]]
        runtime_only = [{"name": r["name"], "defined_in": r["defined_in"]} for r in rows if r["in_runtime_ddl"] and not r["in_alembic"]]
        return {"run_id": rid, "both": both, "alembic_only": alembic_only, "runtime_ddl_only": runtime_only,
                "limitation": "Compares which tables each source defines; column-level differences between sources are not compared."}

    def config_info(self) -> Dict[str, Any]:
        """Effective, non-secret configuration of the audit module (read-only; values come from the code that enforces them)."""
        from siorf.platform_audit import scanner as sc_mod
        from siorf.platform_audit.review_register import MAX_REGISTER_BYTES, REGISTER_REL
        return {
            "scope_root_name": self.root.name, "scope_root_source": "PLATFORM_AUDIT_ROOT env var" if os.getenv("PLATFORM_AUDIT_ROOT") else "repository root (default)",
            "client_supplied_paths_accepted": bool(tg.allowed_roots()),      # only under operator-configured allowed roots
            "targets": tg.capabilities(), "stages": STAGES, "report_formats": ["json", "csv", "pdf"],
            "csv_inventories": ["apis", "tables", "findings", "frontend", "engines"],
            "limits": {"max_files": 50_000, "max_file_bytes": sc_mod.MAX_FILE_BYTES, "max_register_bytes": MAX_REGISTER_BYTES},
            "skipped_directories": sorted(sc_mod.SKIP_DIRS), "skipped_root_only_directories": sorted(sc_mod.ROOT_ONLY_SKIP_DIRS),
            "skips_env_files": True, "follows_symlinks": False,
            "executes_repository_code": False, "review_register_path": REGISTER_REL,
            "permissions": {"read": "platform_audit:read", "run": "platform_audit:run", "manage_findings": "platform_audit:manage"},
            "finding_statuses": sorted(FINDING_STATUSES), "run_statuses": sorted(RUN_STATUSES),
        }

    async def list_reports(self, run_id: Optional[str], limit: int, offset: int) -> Dict[str, Any]:
        await self.ensure_schema()
        where, p = await self._run_filter(run_id)
        total = (await self.db.fetchone(f"SELECT COUNT(*) AS c FROM pa_reports {where}", tuple(p)))["c"]
        rows = await self.db.fetchall(f"SELECT report_id,run_id,format,sha256,created_by,created_at FROM pa_reports {where} ORDER BY created_at DESC LIMIT ? OFFSET ?", tuple(p) + (limit, offset))
        return {"items": rows, "total": total, "limit": limit, "offset": offset}

    async def get_report(self, report_id: str) -> Dict[str, Any]:
        await self.ensure_schema()
        r = await self.db.fetchone("SELECT * FROM pa_reports WHERE report_id=?", (report_id,))
        if not r:
            raise AuditError("Report not found", 404)
        await self._require_run(r["run_id"], "Report not found")
        return dict(r)
