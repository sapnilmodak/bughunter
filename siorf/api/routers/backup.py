"""
Backup Router - Database backup and restore endpoints

SQLite uses the sqlite3 online backup API for both directions. PostgreSQL uses
``pg_dump``/``psql`` (package ``postgresql-client``); without them the routes
answer 501. A restore always validates the file first, takes a safety backup of
the live database, and applies the copy atomically.
"""

import asyncio
import hashlib
import os
import shutil
import sqlite3
import subprocess
import tempfile
import time
import uuid
from contextlib import closing
from typing import Any, Dict, List, Tuple
from urllib.parse import parse_qsl, quote, unquote, urlencode, urlsplit, urlunsplit

from fastapi import APIRouter, HTTPException, Depends, Body
from fastapi.responses import StreamingResponse
from pydantic import BaseModel

from siorf.api.auth.dependencies import require_permission
from siorf.api.auth.rbac import Permission
from siorf.storage.shared_db import shared_database
from siorf.utils.logger import Logger

router = APIRouter(prefix="/api/v1/backup", tags=["backup"])
logger = Logger.get_logger(__name__)

_PG_HEADER = b"-- PostgreSQL database dump"
_PG_FOOTER = b"-- PostgreSQL database dump complete"
# Session settings pg_dump writes into the preamble that must not reach the restore:
# transaction_timeout is unknown to servers older than 17, and lock_timeout = 0
# would let a restore wait for a lock forever.
_PG_PREAMBLE_DROP = (b"SET transaction_timeout = ", b"SET lock_timeout = ")
_PG_PREAMBLE_LINES = 60

# One backup or restore at a time in this process.
_lock = asyncio.Lock()


class BackupResponse(BaseModel):
    """Backup response model"""
    backup_id: str
    filename: str
    size: int
    created_at: float


def _timeout() -> int:
    return int(os.getenv("BACKUP_TIMEOUT_SECONDS", "1800"))


def _backup_dir() -> str:
    """BACKUP_DIR, else next to the upload storage (a volume in the compose files), else ./backups."""
    configured = os.getenv("BACKUP_DIR")
    if configured:
        return os.path.abspath(configured)
    storage = os.getenv("STORAGE_PATH")
    if storage:
        return os.path.join(os.path.dirname(os.path.abspath(storage)), "backups")
    return os.path.join(os.getcwd(), "backups")


def _is_postgres(db: Any) -> bool:
    return str(getattr(db, "database_url", "")).startswith("postgres")


def _require_tools(*tools: str) -> Dict[str, str]:
    found = {tool: shutil.which(tool) for tool in tools}
    missing = [tool for tool, path in found.items() if not path]
    if missing:
        raise HTTPException(
            status_code=501,
            detail=(
                f"PostgreSQL backup/restore is not available on this server: {', '.join(missing)} not installed "
                "(package postgresql-client). Nothing was changed."
            ),
        )
    return found


def _pg_connection(database_url: str) -> Tuple[str, Dict[str, str]]:
    """(URL without the password, environment carrying it) so it never appears in the process list."""
    parts = urlsplit(database_url)
    env = os.environ.copy()
    netloc = parts.netloc
    query = parse_qsl(parts.query, keep_blank_values=True)
    if parts.password is not None:
        env["PGPASSWORD"] = unquote(parts.password)
        userinfo, hostinfo = netloc.rsplit("@", 1)
        netloc = f"{userinfo.split(':', 1)[0]}@{hostinfo}"
    for key, value in query:
        if key == "password":
            env["PGPASSWORD"] = value
    query = [(k, v) for k, v in query if k != "password"]
    scheme = "postgresql" if parts.scheme.startswith("postgres") else parts.scheme
    return urlunsplit((scheme, netloc, parts.path, urlencode(query, quote_via=quote), "")), env


def _run_tool(args: List[str], env: Dict[str, str], what: str) -> None:
    try:
        subprocess.run(args, env=env, check=True, capture_output=True, timeout=_timeout())
    except subprocess.TimeoutExpired:
        raise HTTPException(status_code=500, detail=f"{what} timed out after {_timeout()} seconds")
    except subprocess.CalledProcessError as exc:
        stderr = (exc.stderr or b"").decode(errors="replace").strip()
        logger.error(f"{what} failed (exit {exc.returncode}): {stderr[-4000:]}")
        first = next((line for line in stderr.splitlines() if "ERROR" in line or "error:" in line), "")
        raise HTTPException(status_code=500, detail=f"{what} failed: {first[:300] or 'see server logs'}")


def _sha256(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _sqlite_check(path: str) -> None:
    """Raise 400 unless the file is an intact SQLite database of this application."""
    try:
        uri = f"file:{quote(os.path.abspath(path))}?mode=ro"
        with closing(sqlite3.connect(uri, uri=True)) as conn:
            result = conn.execute("PRAGMA integrity_check").fetchone()
            users = conn.execute("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'users'").fetchone()
    except sqlite3.Error as exc:
        raise HTTPException(status_code=400, detail=f"Backup file is not a readable SQLite database: {exc}")
    if not result or result[0] != "ok":
        raise HTTPException(status_code=400, detail="Backup file failed the SQLite integrity check")
    if not users:
        raise HTTPException(status_code=400, detail="Backup file does not contain this application's tables")


def _sqlite_copy(source_path: str, target_path: str) -> None:
    """Consistent copy through the online backup API; writing the target is one SQLite transaction."""
    with closing(sqlite3.connect(source_path, timeout=30)) as source, closing(sqlite3.connect(target_path, timeout=30)) as target:
        source.backup(target)


def _pg_check(path: str) -> None:
    """A plain-format dump that was written to the end."""
    with open(path, "rb") as handle:
        head = handle.read(4096)
        handle.seek(max(0, os.path.getsize(path) - 4096))
        tail = handle.read()
    if _PG_HEADER not in head or _PG_FOOTER not in tail:
        raise HTTPException(status_code=400, detail="Backup file is not a complete PostgreSQL plain-format dump")


def _pg_prepare(path: str, target: str) -> None:
    with open(path, "rb") as source, open(target, "wb") as out:
        for number, line in enumerate(source):
            if number < _PG_PREAMBLE_LINES and line.startswith(_PG_PREAMBLE_DROP):
                continue
            out.write(line)


def _pg_restore(db_url: str, tools: Dict[str, str], path: str) -> None:
    url, env = _pg_connection(db_url)
    with tempfile.TemporaryDirectory(dir=os.path.dirname(path)) as work:
        script = os.path.join(work, "restore.sql")
        _pg_prepare(path, script)
        _run_tool(
            [tools["psql"], url, "-X", "-q", "-v", "ON_ERROR_STOP=1", "--single-transaction",
             "-c", "SET lock_timeout = '30s'", "-f", script],
            env, "PostgreSQL restore (rolled back, the database is unchanged)",
        )


def _write_backup(db: Any) -> Dict[str, Any]:
    """Create the backup file and its checksum. Blocking; run in a thread."""
    postgres = _is_postgres(db)
    tools = _require_tools("pg_dump") if postgres else {}
    sqlite_path = None if postgres else getattr(db, "db_path", None)
    if not postgres and (not sqlite_path or not os.path.exists(sqlite_path)):
        raise HTTPException(status_code=500, detail="Database file not found")

    backup_id = f"backup_{int(time.time())}_{uuid.uuid4().hex[:6]}"
    directory = _backup_dir()
    os.makedirs(directory, mode=0o700, exist_ok=True)
    filename = f"{backup_id}.{'sql' if postgres else 'db'}"
    path = os.path.join(directory, filename)
    partial = path + ".partial"
    try:
        # Created owner-only before any data is written: a dump holds password hashes.
        os.close(os.open(partial, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
        if postgres:
            url, env = _pg_connection(db.database_url)
            _run_tool([tools["pg_dump"], url, "-f", partial, "--clean", "--if-exists"], env, "PostgreSQL backup")
            _pg_check(partial)
        else:
            _sqlite_copy(sqlite_path, partial)
        os.replace(partial, path)
        with open(path + ".sha256", "w", encoding="ascii") as handle:
            handle.write(_sha256(path))
    finally:
        if os.path.exists(partial):
            os.remove(partial)
    return {"backup_id": backup_id, "filename": filename, "path": path,
            "size": os.path.getsize(path), "created_at": time.time()}


async def _record_backup(db: Any, record: Dict[str, Any]) -> None:
    await db.execute(
        """
        INSERT INTO backups (backup_id, filename, path, size, created_at)
        VALUES (?, ?, ?, ?, ?)
        ON CONFLICT(backup_id) DO NOTHING
        """,
        (record["backup_id"], record["filename"], record["path"], record["size"], record["created_at"]),
    )


async def _load_backup(db: Any, backup_id: str) -> Dict[str, Any]:
    backup = await db.fetchone("SELECT * FROM backups WHERE backup_id = ?", (backup_id,))
    if not backup:
        raise HTTPException(status_code=404, detail="Backup not found")
    path = os.path.realpath(str(backup.get("path") or ""))
    # Only files inside a backup directory are ever served or executed, whatever the row says.
    roots = [os.path.realpath(d) for d in (_backup_dir(), os.path.join(os.getcwd(), "backups"))]
    if not any(path.startswith(root + os.sep) for root in roots) or not os.path.isfile(path):
        raise HTTPException(status_code=404, detail="Backup file not found")
    return {**backup, "path": path}


def _validate_for_restore(path: str, postgres: bool) -> None:
    expected = ".sql" if postgres else ".db"
    if not path.endswith(expected):
        raise HTTPException(status_code=400, detail=f"This database can only be restored from a {expected} backup")
    checksum = path + ".sha256"
    if os.path.isfile(checksum):
        with open(checksum, "r", encoding="ascii") as handle:
            if handle.read().strip() != _sha256(path):
                raise HTTPException(status_code=400, detail="Backup file does not match its recorded checksum")
    elif postgres:
        raise HTTPException(status_code=400, detail="Backup file has no checksum, so it will not be executed")
    if postgres:
        _pg_check(path)
    else:
        _sqlite_check(path)


@router.post("/create", status_code=201)
async def create_backup(
    current_user: Dict = Depends(require_permission(Permission.SETTINGS_UPDATE))
):
    """
    Create a database backup.

    Returns:
        Backup information
    """
    try:
        db = shared_database()
        async with _lock:
            record = await asyncio.to_thread(_write_backup, db)
            await _record_backup(db, record)
        return BackupResponse(**{k: record[k] for k in ("backup_id", "filename", "size", "created_at")})
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to create backup: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to create backup. Please check logs.")


@router.get("/list", status_code=200)
async def list_backups(
    current_user: Dict = Depends(require_permission(Permission.SETTINGS_READ))
):
    """
    List all backups.

    Returns:
        List of backups
    """
    try:
        db = shared_database()

        backups = await db.fetchall(
            "SELECT * FROM backups ORDER BY created_at DESC"
        )

        result = []
        for backup in backups:
            result.append({
                "backup_id": backup.get("backup_id"),
                "filename": backup.get("filename"),
                "size": backup.get("size", 0),
                "created_at": backup.get("created_at", 0)
            })

        return result

    except Exception as e:
        logger.error(f"Failed to list backups: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to list backups. Please check logs.")


@router.post("/restore", status_code=200)
async def restore_backup(
    backup_id: str = Body(..., embed=True),
    current_user: Dict = Depends(require_permission(Permission.SETTINGS_UPDATE))
):
    """
    Restore database from backup.

    The file is validated, a safety backup of the live database is taken, and the
    restore is applied in one transaction (all or nothing).

    Args:
        backup_id: Backup ID to restore

    Returns:
        Success message and the id of the safety backup
    """
    try:
        db = shared_database()
        async with _lock:
            backup = await _load_backup(db, backup_id)
            path = backup["path"]
            postgres = _is_postgres(db)
            tools = _require_tools("psql", "pg_dump") if postgres else {}
            await asyncio.to_thread(_validate_for_restore, path, postgres)

            safety = await asyncio.to_thread(_write_backup, db)
            await _record_backup(db, safety)

            if postgres:
                await asyncio.to_thread(_pg_restore, db.database_url, tools, path)
            else:
                try:
                    await asyncio.to_thread(_sqlite_copy, path, db.db_path)
                except sqlite3.Error as exc:
                    raise HTTPException(status_code=500, detail=f"SQLite restore failed, the database is unchanged: {exc}")

            message = (
                f"Database restored from backup {backup_id}. The previous state was saved as {safety['backup_id']}. "
                "Restart the API so that pending schema migrations run."
            )
            # The restored data may predate these two backups; keep them listed.
            try:
                await _record_backup(db, {**backup, "backup_id": backup_id})
                await _record_backup(db, safety)
                await db.add_audit(str(current_user.get("user_id") or "system"), "backup.restore",
                                   {"backup_id": backup_id, "safety_backup_id": safety["backup_id"]})
            except Exception as exc:  # noqa: BLE001 - the restore itself already succeeded
                logger.error(f"Restore succeeded but could not be recorded: {exc}", exc_info=True)
                message += f" It could not be recorded in the restored database; the safety file is {safety['filename']}."

        return {"message": message, "safety_backup_id": safety["backup_id"]}

    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to restore backup: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to restore backup. Please check logs.")


@router.get("/{backup_id}/download")
async def download_backup(
    backup_id: str,
    current_user: Dict = Depends(require_permission(Permission.SETTINGS_READ))
):
    """
    Download a backup file.

    Args:
        backup_id: Backup ID

    Returns:
        Backup file download
    """
    try:
        db = shared_database()
        backup = await _load_backup(db, backup_id)
        backup_path = backup["path"]

        def generate():
            with open(backup_path, "rb") as f:
                while True:
                    chunk = f.read(8192)
                    if not chunk:
                        break
                    yield chunk

        return StreamingResponse(
            generate(),
            media_type="application/octet-stream",
            headers={
                "Content-Disposition": f"attachment; filename={os.path.basename(backup_path)}"
            }
        )

    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to download backup: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to download backup. Please check logs.")
