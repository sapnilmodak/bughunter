"""
Database - SQLite interface

Provides SQLite database interface, schema management, query interface,
and migration support.
"""

from typing import Optional, Dict, Any, List, Union
from contextlib import asynccontextmanager, nullcontext
import sqlite3
import json
import asyncio
import time
from siorf.storage.exec_result import ExecuteResult
from siorf.utils.logger import Logger


class AsyncRLock:
    """Async Reentrant Lock to allow recursive locks in the same task."""
    def __init__(self):
        self._lock = asyncio.Lock()
        self._owner = None
        self._count = 0

    async def acquire(self):
        me = asyncio.current_task()
        if self._owner is me:
            self._count += 1
            return
        await self._lock.acquire()
        self._owner = me
        self._count = 1

    def release(self):
        me = asyncio.current_task()
        if self._owner is not me:
            raise RuntimeError("Cannot release un-acquired lock")
        self._count -= 1
        if self._count == 0:
            self._owner = None
            self._lock.release()

    async def __aenter__(self):
        await self.acquire()
        return self

    async def __aexit__(self, exc_type, exc, tb):
        self.release()
        

class Database:
    """
    Database interface for SIORF.

    SQLite-based storage with efficient querying.
    """

    def __init__(self, db_path: str = "siorf.db"):
        """Initialize database."""
        self.db_path = db_path
        self.logger = Logger.get_logger(__name__)
        self._conn: Optional[sqlite3.Connection] = None
        self._lock = AsyncRLock()
        self._transaction_depth: int = 0

    async def connect(self) -> None:
        """Connect to database and initialize schema."""
        if self._conn:
            return

        def _connect():
            if self.db_path != ":memory:":
                import os
                os.makedirs(os.path.dirname(self.db_path) or ".", exist_ok=True)
            conn = sqlite3.connect(self.db_path, check_same_thread=False)
            conn.row_factory = sqlite3.Row
            return conn

        self._conn = await asyncio.to_thread(_connect)
        await self._init_schema()
        
        # Run migrations
        try:
            from .migrations.migration_manager import MigrationManager
            migration_manager = MigrationManager(self)
            await migration_manager.migrate()
        except ImportError as e:
            # Suppress import errors (e.g., missing storage.utils) - not critical
            self.logger.debug(f"Migration import issue (non-critical): {e}")
        except Exception as e:
            self.logger.warning(f"Migration execution failed: {e}")
            # Continue anyway - schema may already be up to date

    async def close(self) -> None:
        """Close database connection, after any query or transaction that is using it has finished."""
        # closing a sqlite3 connection while a worker thread is inside it crashes the interpreter (segmentation fault)
        async with self._lock:
            if self._conn:
                await asyncio.to_thread(self._conn.close)
                self._conn = None

    async def execute(self, query: str, params: tuple = ()) -> ExecuteResult:
        """Execute a write query with retry logic."""
        await self._ensure_connected()
        return await self._execute_with_retry(query, params)

    async def _execute_with_retry(self, query: str, params: tuple, max_retries: int = 3) -> ExecuteResult:
        """Execute query with retry on transient errors."""
        last_exception = None
        for attempt in range(max_retries):
            try:
                async with self._lock:
                    return ExecuteResult(await asyncio.to_thread(self._execute, query, params))
            except sqlite3.OperationalError as e:
                # Check if it's a locked database error
                if "locked" in str(e).lower() or "database is locked" in str(e):
                    last_exception = e
                    if attempt < max_retries - 1:
                        wait_time = 2 ** attempt
                        self.logger.warning(
                            f"Database locked on attempt {attempt + 1}/{max_retries}, "
                            f"retrying in {wait_time}s"
                        )
                        await asyncio.sleep(wait_time)
                    else:
                        raise
                else:
                    # Non-lock errors - don't retry
                    raise
            except Exception as e:
                # Other errors - don't retry
                raise
        
        if last_exception:
            raise last_exception

    async def fetchone(self, query: str, params: tuple = ()) -> Optional[Dict[str, Any]]:
        """Fetch a single row with retry logic."""
        await self._ensure_connected()
        return await self._fetchone_with_retry(query, params)
    
    async def _fetchone_with_retry(self, query: str, params: tuple, max_retries: int = 3) -> Optional[Dict[str, Any]]:
        """Fetch one row with retry on transient errors."""
        last_exception = None
        for attempt in range(max_retries):
            try:
                async with self._lock:
                    row = await asyncio.to_thread(self._fetchone, query, params)
                    return dict(row) if row else None
            except sqlite3.OperationalError as e:
                if "locked" in str(e).lower() or "database is locked" in str(e):
                    last_exception = e
                    if attempt < max_retries - 1:
                        wait_time = 2 ** attempt
                        await asyncio.sleep(wait_time)
                    else:
                        raise
                else:
                    raise
            except Exception as e:
                raise
        
        if last_exception:
            raise last_exception
        return None

    async def fetchall(self, query: str, params: tuple = ()) -> List[Dict[str, Any]]:
        """Fetch all rows with retry logic."""
        await self._ensure_connected()
        return await self._fetchall_with_retry(query, params)
    
    async def _fetchall_with_retry(self, query: str, params: tuple, max_retries: int = 3) -> List[Dict[str, Any]]:
        """Fetch all rows with retry on transient errors."""
        last_exception = None
        for attempt in range(max_retries):
            try:
                async with self._lock:
                    rows = await asyncio.to_thread(self._fetchall, query, params)
                    return [dict(r) for r in rows]
            except sqlite3.OperationalError as e:
                if "locked" in str(e).lower() or "database is locked" in str(e):
                    last_exception = e
                    if attempt < max_retries - 1:
                        wait_time = 2 ** attempt
                        await asyncio.sleep(wait_time)
                    else:
                        raise
                else:
                    raise
            except Exception as e:
                raise
        
        if last_exception:
            raise last_exception
        return []

    async def upsert_job(self, job: Dict[str, Any]) -> None:
        """Insert or update a scan job record."""
        cfg = job.get("config") if isinstance(job.get("config"), dict) else {}
        workspace_id = job.get("workspace_id") or (cfg or {}).get("_workspace_id")
        await self.execute(
            """
            INSERT INTO scan_jobs (
                job_id, target, state, config, progress, stats, findings, report, created_at, updated_at, workspace_id
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(job_id) DO UPDATE SET
                target=excluded.target,
                state=excluded.state,
                config=excluded.config,
                progress=excluded.progress,
                stats=excluded.stats,
                findings=excluded.findings,
                report=excluded.report,
                updated_at=excluded.updated_at,
                workspace_id=COALESCE(excluded.workspace_id, scan_jobs.workspace_id)
            """,
            (
                job["job_id"],
                job.get("target", ""),
                job.get("state", ""),
                json.dumps(job.get("config", {})),
                json.dumps(job.get("progress", {})),
                json.dumps(job.get("stats", {})),
                json.dumps(job.get("findings", [])),
                json.dumps(job.get("report")),
                job.get("created_at", time.time()),
                job.get("updated_at", time.time()),
                workspace_id,
            )
        )

    async def get_job(self, job_id: str) -> Optional[Dict[str, Any]]:
        """Get a scan job record."""
        row = await self.fetchone("SELECT * FROM scan_jobs WHERE job_id = ?", (job_id,))
        if not row:
            return None
        return self._decode_job(row)

    async def delete_job(self, job_id: str) -> bool:
        """Permanently delete a scan job record. Returns True if a row was removed."""
        row = await self.fetchone("SELECT job_id FROM scan_jobs WHERE job_id = ?", (job_id,))
        if not row:
            return False
        await self.execute("DELETE FROM scan_jobs WHERE job_id = ?", (job_id,))
        return True

    def _scan_job_where_sql(
        self,
        states: Optional[List[str]],
        target_contains: Optional[str],
        created_after: Optional[float],
        created_before: Optional[float],
    ) -> tuple[str, List[Any]]:
        """Build WHERE clause and params for scan_jobs filters (SQLite ? placeholders)."""
        conditions: List[str] = []
        params: List[Any] = []
        if states:
            if len(states) == 1:
                conditions.append("state = ?")
                params.append(states[0])
            else:
                placeholders = ",".join("?" * len(states))
                conditions.append(f"state IN ({placeholders})")
                params.extend(states)
        if target_contains:
            safe = target_contains.strip()[:200].replace("%", "")
            if safe:
                like = f"%{safe.lower()}%"
                conditions.append("(LOWER(target) LIKE ? OR LOWER(job_id) LIKE ?)")
                params.append(like)
                params.append(like)
        if created_after is not None:
            conditions.append("created_at >= ?")
            params.append(created_after)
        if created_before is not None:
            conditions.append("created_at <= ?")
            params.append(created_before)
        where = (" WHERE " + " AND ".join(conditions)) if conditions else ""
        return where, params

    async def list_jobs(
        self,
        states: Optional[List[str]] = None,
        limit: Optional[int] = None,
        offset: Optional[int] = None,
        target_contains: Optional[str] = None,
        created_after: Optional[float] = None,
        created_before: Optional[float] = None,
    ) -> List[Dict[str, Any]]:
        """List scan jobs with optional filters and pagination."""
        where, params = self._scan_job_where_sql(states, target_contains, created_after, created_before)
        query = "SELECT * FROM scan_jobs" + where + " ORDER BY updated_at DESC"
        qparams: List[Any] = list(params)
        if limit is not None:
            query += " LIMIT ?"
            qparams.append(limit)
            if offset is not None:
                query += " OFFSET ?"
                qparams.append(offset)
        rows = await self.fetchall(query, tuple(qparams))
        return [self._decode_job(r) for r in rows]

    async def count_jobs(
        self,
        states: Optional[List[str]] = None,
        target_contains: Optional[str] = None,
        created_after: Optional[float] = None,
        created_before: Optional[float] = None,
    ) -> int:
        """Count scan jobs matching the same filters as list_jobs (excluding pagination)."""
        where, params = self._scan_job_where_sql(states, target_contains, created_after, created_before)
        query = "SELECT COUNT(*) as c FROM scan_jobs" + where
        row = await self.fetchone(query, tuple(params))
        if not row:
            return 0
        return int(row.get("c") or row[0] or 0)

    async def count_active_jobs_for_target(self, target: str) -> int:
        """
        Count non-terminal jobs for the same normalized target string.
        Active = pending, running, paused.
        """
        t = (target or "").strip()
        if not t:
            return 0
        row = await self.fetchone(
            """
            SELECT COUNT(*) as c FROM scan_jobs
            WHERE state IN ('pending', 'running', 'paused')
            AND LOWER(TRIM(target)) = LOWER(TRIM(?))
            """,
            (t,),
        )
        if not row:
            return 0
        return int(row.get("c") or row[0] or 0)

    async def get_one_active_job_id_for_target(self, target: str) -> Optional[str]:
        """
        Return job_id of the newest active (pending/running/paused) scan for this exact target.
        """
        t = (target or "").strip()
        if not t:
            return None
        row = await self.fetchone(
            """
            SELECT job_id FROM scan_jobs
            WHERE state IN ('pending', 'running', 'paused')
            AND LOWER(TRIM(target)) = LOWER(TRIM(?))
            ORDER BY updated_at DESC
            LIMIT 1
            """,
            (t,),
        )
        if not row:
            return None
        return str(row.get("job_id") or row[0] or "")

    async def save_checkpoint(self, job_id: str, checkpoint: Dict[str, Any]) -> None:
        """Save checkpoint for a job."""
        payload = (job_id, json.dumps(checkpoint), time.time())
        await self.execute(
            """
            INSERT INTO checkpoints (job_id, checkpoint, updated_at)
            VALUES (?, ?, ?)
            ON CONFLICT(job_id) DO UPDATE SET
                checkpoint=excluded.checkpoint,
                updated_at=excluded.updated_at
            """,
            payload
        )

    async def load_checkpoint(self, job_id: str) -> Optional[Dict[str, Any]]:
        """Load checkpoint for a job."""
        row = await self.fetchone("SELECT checkpoint FROM checkpoints WHERE job_id = ?", (job_id,))
        if not row or not row.get("checkpoint"):
            return None
        return json.loads(row["checkpoint"])

    async def add_event(self, job_id: str, level: str, message: str) -> None:
        """Add a job event."""
        await self.execute(
            "INSERT INTO events (job_id, level, message, created_at) VALUES (?, ?, ?, ?)",
            (job_id, level, message, time.time())
        )

    async def list_events(
        self,
        job_id: str,
        limit: Optional[int] = None,
        offset: int = 0
    ) -> List[Dict[str, Any]]:
        """Get audit/event timeline entries for a job."""
        query = "SELECT job_id, level, message, created_at FROM events WHERE job_id = ? ORDER BY created_at DESC"
        params: List[Any] = [job_id]

        if limit is not None:
            query += " LIMIT ? OFFSET ?"
            params.extend([limit, offset])

        rows = await self.fetchall(query, tuple(params))
        return [
            {
                "job_id": row.get("job_id"),
                "level": row.get("level", "info"),
                "message": row.get("message", ""),
                "created_at": row.get("created_at", 0),
            }
            for row in rows
        ]

    async def add_finding(self, job_id: str, finding: Dict[str, Any]) -> None:
        """Persist a finding."""
        await self.execute(
            "INSERT INTO findings (job_id, finding, created_at) VALUES (?, ?, ?)",
            (job_id, json.dumps(finding), time.time())
        )
    
    async def list_findings(self, job_id: str, limit: Optional[int] = None, offset: Optional[int] = None) -> List[Dict[str, Any]]:
        """Get findings for a job."""
        query = "SELECT finding FROM findings WHERE job_id = ? ORDER BY created_at DESC"
        params = [job_id]
        
        if limit is not None:
            query += " LIMIT ?"
            params.append(limit)
            if offset is not None:
                query += " OFFSET ?"
                params.append(offset)
        
        rows = await self.fetchall(query, tuple(params))
        findings = []
        for row in rows:
            try:
                finding = json.loads(row["finding"])
                findings.append(finding)
            except (json.JSONDecodeError, KeyError) as e:
                self.logger.warning(f"Failed to parse finding: {e}")
                continue
        return findings

    async def save_session(self, session: Dict[str, Any]) -> None:
        """Persist a session record."""
        payload = (
            session["session_id"],
            session.get("target", ""),
            json.dumps(session.get("cookies", {})),
            json.dumps(session.get("headers", {})),
            json.dumps(session.get("auth_state")),
            json.dumps(session.get("metadata", {})),
            session.get("created_at", time.time()),
            session.get("updated_at", time.time()),
        )
        await self.execute(
            """
            INSERT INTO sessions (
                session_id, target, cookies, headers, auth_state, metadata, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(session_id) DO UPDATE SET
                target=excluded.target,
                cookies=excluded.cookies,
                headers=excluded.headers,
                auth_state=excluded.auth_state,
                metadata=excluded.metadata,
                updated_at=excluded.updated_at
            """,
            payload
        )

    async def load_session(self, session_id: str) -> Optional[Dict[str, Any]]:
        """Load session by id."""
        row = await self.fetchone("SELECT * FROM sessions WHERE session_id = ?", (session_id,))
        if not row:
            return None
        return {
            "session_id": row["session_id"],
            "target": row["target"],
            "cookies": json.loads(row["cookies"] or "{}"),
            "headers": json.loads(row["headers"] or "{}"),
            "auth_state": json.loads(row["auth_state"]) if row["auth_state"] else None,
            "metadata": json.loads(row["metadata"] or "{}"),
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    async def get_settings(self) -> Dict[str, Any]:
        """Load global settings."""
        row = await self.fetchone("SELECT data FROM settings WHERE id = 1")
        if not row or not row.get("data"):
            return {}
        return json.loads(row["data"])

    async def update_settings(self, settings: Dict[str, Any]) -> Dict[str, Any]:
        """Update global settings."""
        payload = (1, json.dumps(settings), time.time())
        await self.execute(
            """
            INSERT INTO settings (id, data, updated_at) VALUES (?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET data=excluded.data, updated_at=excluded.updated_at
            """,
            payload
        )
        return settings

    async def list_users(self, limit: Optional[int] = None, offset: Optional[int] = None) -> List[Dict[str, Any]]:
        """List users with optional pagination."""
        query = "SELECT * FROM users ORDER BY updated_at DESC"
        params = []
        
        if limit is not None:
            query += " LIMIT ?"
            params.append(limit)
            if offset is not None:
                query += " OFFSET ?"
                params.append(offset)
        
        rows = await self.fetchall(query, tuple(params))
        return [self._decode_user(row) for row in rows]

    async def get_user(self, user_id: str) -> Optional[Dict[str, Any]]:
        """Get user by id."""
        row = await self.fetchone("SELECT * FROM users WHERE user_id = ?", (user_id,))
        return self._decode_user(row) if row else None

    async def upsert_user(self, user: Dict[str, Any]) -> Dict[str, Any]:
        """Insert or update user."""
        payload = (
            user["user_id"],
            user.get("username", ""),
            user.get("password_hash"),  # Include password_hash if provided
            user.get("role", "viewer"),
            1 if user.get("active", True) else 0,
            json.dumps(user.get("metadata", {})),
            user.get("created_at", time.time()),
            user.get("updated_at", time.time())
        )
        await self.execute(
            """
            INSERT INTO users (user_id, username, password_hash, role, active, metadata, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(user_id) DO UPDATE SET
                username=excluded.username,
                password_hash=COALESCE(excluded.password_hash, users.password_hash),
                role=excluded.role,
                active=excluded.active,
                metadata=excluded.metadata,
                updated_at=excluded.updated_at
            """,
            payload
        )
        return user

    async def delete_user(self, user_id: str) -> bool:
        """Delete a user."""
        await self.execute("DELETE FROM users WHERE user_id = ?", (user_id,))
        return True

    async def add_audit(self, actor: str, action: str, detail: Dict[str, Any]) -> None:
        """
        Add an audit event, hash-chained to the previous entry (see
        siorf/utils/audit_chain.py). Chained purely at the application
        layer - a direct SQL UPDATE/DELETE against this table can still
        alter history; verify_chain() is what detects that after the fact.
        """
        async with self._lock:
            transaction = nullcontext() if self._transaction_depth else self.transaction(immediate=True)
            async with transaction:
                await self._append_audit(actor, action, detail)

    async def _append_audit(self, actor: str, action: str, detail: Dict[str, Any]) -> None:
        from siorf.utils.audit_chain import compute_entry_hash

        previous_row = await self.fetchone("SELECT entry_hash FROM audits ORDER BY id DESC LIMIT 1")
        previous_hash = previous_row["entry_hash"] if previous_row else None
        created_at = time.time()
        entry_hash = compute_entry_hash(actor, action, detail, created_at, previous_hash)
        await self.execute(
            "INSERT INTO audits (actor, action, detail, created_at, entry_hash, previous_hash) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (actor, action, json.dumps(detail), created_at, entry_hash, previous_hash),
        )

    async def get_all_audits_for_verification(self) -> List[Dict[str, Any]]:
        """All audit rows in ascending id order (oldest first), for verify_chain()."""
        rows = await self.fetchall("SELECT * FROM audits ORDER BY id ASC")
        return [self._decode_audit(row) for row in rows]

    async def list_audits(
        self,
        limit: int = 100,
        offset: int = 0,
        actor: Optional[str] = None,
        action: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        """List audit events."""
        where = []
        params: List[Any] = []
        if actor:
            where.append("actor = ?")
            params.append(actor)
        if action:
            where.append("action = ?")
            params.append(action)
        where_clause = f"WHERE {' AND '.join(where)}" if where else ""
        params.extend([limit, offset])
        rows = await self.fetchall(
            f"SELECT * FROM audits {where_clause} ORDER BY created_at DESC LIMIT ? OFFSET ?",
            tuple(params)
        )
        return [self._decode_audit(row) for row in rows]

    async def _ensure_connected(self) -> None:
        """Ensure database is connected with retry logic."""
        if not self._conn:
            await self._connect_with_retry()
    
    async def _connect_with_retry(self, max_retries: int = 3) -> None:
        """Connect to database with exponential backoff retry."""
        last_exception = None
        for attempt in range(max_retries):
            try:
                await self.connect()
                return
            except (sqlite3.OperationalError, sqlite3.DatabaseError) as e:
                last_exception = e
                if attempt < max_retries - 1:
                    wait_time = 2 ** attempt  # Exponential backoff: 1s, 2s, 4s
                    self.logger.warning(
                        f"Database connection failed on attempt {attempt + 1}/{max_retries}, "
                        f"retrying in {wait_time}s: {e}"
                    )
                    await asyncio.sleep(wait_time)
                else:
                    self.logger.error(f"Failed to connect to database after {max_retries} retries: {e}")
                    raise
        
        if last_exception:
            raise last_exception
    
    @asynccontextmanager
    async def transaction(self, *, immediate: bool = False):
        """
        Context manager for database transactions.
        
        Usage:
            async with db.transaction():
                await db.execute(...)
                await db.execute(...)
        """
        await self._ensure_connected()
        
        async with self._lock:
            def _begin():
                self._conn.execute("BEGIN IMMEDIATE" if immediate else "BEGIN TRANSACTION")
            
            def _commit():
                self._conn.commit()
            
            def _rollback():
                self._conn.rollback()
            
            await asyncio.to_thread(_begin)
            self._transaction_depth += 1
            try:
                yield self
                await asyncio.to_thread(_commit)
            except Exception as e:
                await asyncio.to_thread(_rollback)
                self.logger.error(f"Transaction rolled back due to error: {e}")
                raise
            finally:
                self._transaction_depth -= 1

    def _execute(self, query: str, params: tuple) -> int:
        cur = self._conn.cursor()
        cur.execute(query, params)
        rowcount = cur.rowcount
        if self._transaction_depth <= 0:
            self._conn.commit()
        cur.close()
        return rowcount

    def _fetchone(self, query: str, params: tuple):
        cur = self._conn.cursor()
        cur.execute(query, params)
        row = cur.fetchone()
        cur.close()
        return row

    def _fetchall(self, query: str, params: tuple):
        cur = self._conn.cursor()
        cur.execute(query, params)
        rows = cur.fetchall()
        cur.close()
        return rows

    async def _init_schema(self) -> None:
        # Enable foreign keys for SQLite
        await self.execute("PRAGMA foreign_keys = ON")
        
        await self.execute(
            """
            CREATE TABLE IF NOT EXISTS scan_jobs (
                job_id TEXT PRIMARY KEY,
                target TEXT,
                state TEXT,
                config TEXT,
                progress TEXT,
                stats TEXT,
                findings TEXT,
                report TEXT,
                created_at REAL,
                updated_at REAL,
                workspace_id TEXT
            )
            """
        )
        await self.execute(
            """
            CREATE TABLE IF NOT EXISTS refresh_tokens (
                token TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                expires_at REAL NOT NULL,
                created_at REAL NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users(user_id) ON DELETE CASCADE
            )
            """
        )
        await self.execute(
            """
            CREATE TABLE IF NOT EXISTS checkpoints (
                job_id TEXT PRIMARY KEY,
                checkpoint TEXT,
                updated_at REAL
            )
            """
        )
        await self.execute(
            """
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                job_id TEXT,
                level TEXT,
                message TEXT,
                created_at REAL
            )
            """
        )
        await self.execute(
            """
            CREATE TABLE IF NOT EXISTS findings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                job_id TEXT,
                finding TEXT,
                created_at REAL,
                workspace_id TEXT
            )
            """
        )
        await self.execute(
            """
            CREATE TABLE IF NOT EXISTS workbench_runs (
                run_id TEXT PRIMARY KEY,
                scan_id TEXT NOT NULL,
                user_id TEXT,
                created_at REAL NOT NULL,
                stages_json TEXT NOT NULL,
                summary_json TEXT,
                bundle_json TEXT,
                report_available INTEGER DEFAULT 0,
                report_format TEXT,
                report_error TEXT,
                elapsed_seconds REAL
            )
            """
        )
        await self.execute(
            "CREATE INDEX IF NOT EXISTS idx_workbench_runs_scan ON workbench_runs(scan_id)"
        )
        await self.execute(
            """
            CREATE TABLE IF NOT EXISTS sessions (
                session_id TEXT PRIMARY KEY,
                target TEXT,
                cookies TEXT,
                headers TEXT,
                auth_state TEXT,
                metadata TEXT,
                created_at REAL,
                updated_at REAL
            )
            """
        )
        await self.execute(
            """
            CREATE TABLE IF NOT EXISTS settings (
                id INTEGER PRIMARY KEY,
                data TEXT,
                updated_at REAL
            )
            """
        )
        await self.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                user_id TEXT PRIMARY KEY,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT,
                role TEXT DEFAULT 'viewer',
                active INTEGER DEFAULT 1,
                metadata TEXT,
                created_at REAL,
                updated_at REAL
            )
            """
        )
        await self.execute(
            """
            CREATE TABLE IF NOT EXISTS audits (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                actor TEXT,
                action TEXT,
                detail TEXT,
                created_at REAL
            )
            """
        )
        
        await self.execute(
            """
            CREATE TABLE IF NOT EXISTS workspaces (
                workspace_id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                description TEXT,
                purpose TEXT,
                created_by TEXT,
                created_at REAL NOT NULL
            )
            """
        )

        await self.execute(
            """
            CREATE TABLE IF NOT EXISTS workspace_members (
                workspace_id TEXT,
                user_id TEXT,
                role TEXT NOT NULL,
                joined_at REAL NOT NULL,
                PRIMARY KEY (workspace_id, user_id)
            )
            """
        )
        
        await self.execute(
            """
            CREATE TABLE IF NOT EXISTS shared_items (
                item_id TEXT PRIMARY KEY,
                item_type TEXT NOT NULL,
                item_reference TEXT NOT NULL,
                shared_by_user_id TEXT NOT NULL,
                shared_with_user_id TEXT,
                workspace_id TEXT,
                shared_at REAL NOT NULL
            )
            """
        )

        await self.execute(
            """
            CREATE TABLE IF NOT EXISTS workspace_quotas (
                workspace_id TEXT PRIMARY KEY,
                max_scans INTEGER,
                max_users INTEGER,
                updated_at REAL
            )
            """
        )

        await self.execute(
            """
            CREATE TABLE IF NOT EXISTS subscriptions (
                workspace_id TEXT PRIMARY KEY,
                stripe_customer_id TEXT,
                stripe_subscription_id TEXT,
                stripe_session_id TEXT,
                status TEXT NOT NULL DEFAULT 'inactive',
                module_packs_json TEXT,
                created_at REAL NOT NULL,
                updated_at REAL NOT NULL
            )
            """
        )

        # Best-effort column adds for databases created before workspace_id existed.
        for table, col, definition in (
            ("scan_jobs", "workspace_id", "TEXT"),
            ("findings", "workspace_id", "TEXT"),
            ("custom_payloads", "workspace_id", "TEXT"),
        ):
            try:
                cols = await self.fetchall(f"PRAGMA table_info({table})")
                names = {r["name"] if isinstance(r, dict) else r[1] for r in (cols or [])}
                if col not in names:
                    await self.execute(f"ALTER TABLE {table} ADD COLUMN {col} {definition}")
            except Exception:
                pass
        
        await self.execute(
            """
            CREATE TABLE IF NOT EXISTS notifications (
                notification_id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                type TEXT NOT NULL,
                title TEXT,
                message TEXT,
                metadata TEXT,
                created_at REAL NOT NULL,
                read INTEGER DEFAULT 0
            )
            """
        )
        
        await self.execute(
            """
            CREATE TABLE IF NOT EXISTS notification_preferences (
                user_id TEXT PRIMARY KEY,
                preferences TEXT,
                updated_at REAL NOT NULL
            )
            """
        )
        
        await self.execute(
            """
            CREATE TABLE IF NOT EXISTS custom_payloads (
                payload_id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                workspace_id TEXT,
                category TEXT NOT NULL,
                payload TEXT NOT NULL,
                description TEXT,
                created_at REAL NOT NULL,
                updated_at REAL NOT NULL
            )
            """
        )

        # Create indexes for custom_payloads
        try:
            await self.execute(
                """
                CREATE INDEX IF NOT EXISTS ix_custom_payloads_user_id
                ON custom_payloads(user_id)
                """
            )
            await self.execute(
                """
                CREATE INDEX IF NOT EXISTS ix_custom_payloads_workspace_id
                ON custom_payloads(workspace_id)
                """
            )
            await self.execute(
                """
                CREATE INDEX IF NOT EXISTS ix_custom_payloads_category
                ON custom_payloads(category)
                """
            )
        except Exception:
            # Indexes might already exist
            pass

        # Retention / Archive: created by alembic migration 004 for PostgreSQL
        # deployments; SQLite does not run alembic, so create them here too.
        await self.execute(
            """
            CREATE TABLE IF NOT EXISTS retention_policies (
                policy_id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                retention_days INTEGER NOT NULL,
                scan_type TEXT,
                archive_before_delete INTEGER NOT NULL DEFAULT 0,
                active INTEGER NOT NULL DEFAULT 1,
                created_at REAL NOT NULL,
                updated_at REAL NOT NULL
            )
            """
        )
        await self.execute(
            """
            CREATE TABLE IF NOT EXISTS archives (
                archive_id TEXT PRIMARY KEY,
                scan_id TEXT NOT NULL,
                archive_path TEXT NOT NULL,
                created_at REAL NOT NULL
            )
            """
        )
        try:
            await self.execute(
                "CREATE INDEX IF NOT EXISTS ix_archives_scan_id ON archives(scan_id)"
            )
        except Exception:
            pass

        await self.execute(
            """
            CREATE TABLE IF NOT EXISTS files (
                file_id TEXT PRIMARY KEY,
                original_filename TEXT NOT NULL,
                stored_path TEXT NOT NULL,
                content_type TEXT,
                size INTEGER,
                uploaded_by TEXT,
                created_at REAL,
                updated_at REAL
            )
            """
        )

        await self.execute(
            """
            CREATE TABLE IF NOT EXISTS file_versions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                file_id TEXT NOT NULL,
                version INTEGER NOT NULL,
                content_hash TEXT NOT NULL,
                created_at REAL NOT NULL
            )
            """
        )

        await self.execute(
            """
            CREATE TABLE IF NOT EXISTS file_shares (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                file_id TEXT NOT NULL,
                shared_with_user_id TEXT,
                share_token TEXT,
                permission TEXT NOT NULL DEFAULT 'read',
                expires_at REAL,
                created_at REAL NOT NULL
            )
            """
        )
        
        # Binary Analysis Tables
        await self.execute(
            """
            CREATE TABLE IF NOT EXISTS binary_analyses (
                analysis_id TEXT PRIMARY KEY,
                file_path TEXT NOT NULL,
                file_hash TEXT NOT NULL,
                analysis_type TEXT NOT NULL,
                status TEXT NOT NULL,
                results TEXT,
                progress TEXT,
                statistics TEXT,
                created_at REAL NOT NULL,
                updated_at REAL NOT NULL
            )
            """
        )
        
        await self.execute(
            """
            CREATE TABLE IF NOT EXISTS binary_exploits (
                exploit_id TEXT PRIMARY KEY,
                analysis_id TEXT NOT NULL,
                exploit_data TEXT NOT NULL,
                created_at REAL NOT NULL,
                updated_at REAL NOT NULL,
                FOREIGN KEY (analysis_id) REFERENCES binary_analyses(analysis_id) ON DELETE CASCADE
            )
            """
        )

        # Code Audit Tables
        await self.execute(
            """
            CREATE TABLE IF NOT EXISTS code_audits (
                audit_id TEXT PRIMARY KEY,
                file_path TEXT NOT NULL,
                file_hash TEXT NOT NULL,
                status TEXT NOT NULL,
                results TEXT,
                progress TEXT,
                statistics TEXT,
                created_at REAL NOT NULL,
                updated_at REAL NOT NULL
            )
            """
        )

        # Recon Scans Table
        await self.execute(
            """
            CREATE TABLE IF NOT EXISTS recon_scans (
                scan_id TEXT PRIMARY KEY,
                target TEXT NOT NULL,
                status TEXT NOT NULL,
                results TEXT,
                progress TEXT,
                statistics TEXT,
                created_by TEXT,
                created_at REAL NOT NULL,
                updated_at REAL NOT NULL
            )
            """
        )

        # ASM Tables (normalized external attack-surface inventory)
        await self.execute(
            """
            CREATE TABLE IF NOT EXISTS asm_assets (
                asset_id TEXT PRIMARY KEY,
                asset_key TEXT NOT NULL UNIQUE,
                root_target TEXT NOT NULL,
                asset_type TEXT NOT NULL,
                value TEXT NOT NULL,
                status TEXT NOT NULL,
                severity TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                evidence TEXT,
                metadata TEXT,
                source_scan_id TEXT,
                first_seen REAL NOT NULL,
                last_seen REAL NOT NULL,
                updated_at REAL NOT NULL
            )
            """
        )

        await self.execute(
            """
            CREATE TABLE IF NOT EXISTS asm_snapshots (
                snapshot_id TEXT PRIMARY KEY,
                root_target TEXT NOT NULL,
                recon_scan_id TEXT,
                summary TEXT,
                diff TEXT,
                created_by TEXT,
                created_at REAL NOT NULL
            )
            """
        )

        await self.execute(
            """
            CREATE TABLE IF NOT EXISTS asm_alerts (
                alert_id TEXT PRIMARY KEY,
                asset_id TEXT,
                root_target TEXT NOT NULL,
                alert_type TEXT NOT NULL,
                severity TEXT NOT NULL,
                title TEXT NOT NULL,
                detail TEXT,
                status TEXT NOT NULL,
                created_at REAL NOT NULL,
                updated_at REAL NOT NULL
            )
            """
        )

        # SCA Scans Table (dependency manifest CVE scans via OSV.dev)
        await self.execute(
            """
            CREATE TABLE IF NOT EXISTS sca_scans (
                scan_id TEXT PRIMARY KEY,
                file_path TEXT NOT NULL,
                file_hash TEXT NOT NULL,
                status TEXT NOT NULL,
                results TEXT,
                progress TEXT,
                statistics TEXT,
                created_at REAL NOT NULL,
                updated_at REAL NOT NULL
            )
            """
        )

        # Container Scans Table (Dockerfile lint / image CVE / K8s manifest misconfig)
        await self.execute(
            """
            CREATE TABLE IF NOT EXISTS container_scans (
                scan_id TEXT PRIMARY KEY,
                scan_mode TEXT NOT NULL,
                file_path TEXT NOT NULL,
                file_hash TEXT NOT NULL,
                status TEXT NOT NULL,
                results TEXT,
                progress TEXT,
                statistics TEXT,
                created_at REAL NOT NULL,
                updated_at REAL NOT NULL
            )
            """
        )

        # SAST Scans Table (static vulnerability-pattern scans of uploaded source zips)
        await self.execute(
            """
            CREATE TABLE IF NOT EXISTS sast_scans (
                scan_id TEXT PRIMARY KEY,
                file_path TEXT NOT NULL,
                file_hash TEXT NOT NULL,
                status TEXT NOT NULL,
                results TEXT,
                progress TEXT,
                statistics TEXT,
                created_at REAL NOT NULL,
                updated_at REAL NOT NULL
            )
            """
        )

        # Scan Diff Cache Table (diff-aware regression scanning - cached
        # comparisons between two scans of the same type, so a CI/CD gate
        # consumer gets a stable diff_id link rather than always recomputing)
        await self.execute(
            """
            CREATE TABLE IF NOT EXISTS scan_diff_cache (
                diff_id TEXT PRIMARY KEY,
                scan_type TEXT NOT NULL,
                baseline_scan_id TEXT NOT NULL,
                current_scan_id TEXT NOT NULL,
                result TEXT,
                created_at REAL NOT NULL
            )
            """
        )

        # Audit Anomalies Table (siorf/detection/audit_anomaly_detector.py's
        # findings, persisted so the frontend can list/acknowledge them
        # rather than only surfacing them transiently on each detection run)
        await self.execute(
            """
            CREATE TABLE IF NOT EXISTS audit_anomalies (
                anomaly_id TEXT PRIMARY KEY,
                anomaly_type TEXT NOT NULL,
                severity TEXT NOT NULL,
                actor TEXT,
                entries_involved TEXT,
                description TEXT,
                detected_at REAL NOT NULL,
                acknowledged INTEGER DEFAULT 0
            )
            """
        )

        # Secrets Scans Table (working-tree + git-history secrets scans)
        await self.execute(
            """
            CREATE TABLE IF NOT EXISTS secrets_scans (
                scan_id TEXT PRIMARY KEY,
                file_path TEXT NOT NULL,
                file_hash TEXT NOT NULL,
                status TEXT NOT NULL,
                results TEXT,
                progress TEXT,
                statistics TEXT,
                created_at REAL NOT NULL,
                updated_at REAL NOT NULL
            )
            """
        )

        # CSPM Scans Table (Terraform / CloudFormation / Helm misconfig scans)
        await self.execute(
            """
            CREATE TABLE IF NOT EXISTS cspm_scans (
                scan_id TEXT PRIMARY KEY,
                scan_mode TEXT NOT NULL,
                file_path TEXT NOT NULL,
                file_hash TEXT NOT NULL,
                status TEXT NOT NULL,
                results TEXT,
                progress TEXT,
                statistics TEXT,
                created_at REAL NOT NULL,
                updated_at REAL NOT NULL
            )
            """
        )

        # Mobile Scans Table (Android APK / iOS IPA static analysis)
        await self.execute(
            """
            CREATE TABLE IF NOT EXISTS mobile_scans (
                scan_id TEXT PRIMARY KEY,
                platform TEXT NOT NULL,
                file_path TEXT NOT NULL,
                file_hash TEXT NOT NULL,
                status TEXT NOT NULL,
                results TEXT,
                progress TEXT,
                statistics TEXT,
                created_at REAL NOT NULL,
                updated_at REAL NOT NULL,
                owner_id TEXT
            )
            """
        )
        try:
            await self.execute("ALTER TABLE mobile_scans ADD COLUMN owner_id TEXT")
        except Exception:
            pass  # column already exists

        # Integration Tables
        await self.execute(
            """
            CREATE TABLE IF NOT EXISTS integrations (
                integration_id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                type TEXT NOT NULL,
                config TEXT,
                enabled INTEGER DEFAULT 1,
                created_at REAL NOT NULL,
                updated_at REAL NOT NULL,
                workspace_id TEXT
            )
            """
        )

        # Best-effort column add for integrations tables created before workspace_id
        # existed (fresh databases already get the column from the CREATE TABLE above;
        # Alembic-managed databases get it from migration 051).
        try:
            cols = await self.fetchall("PRAGMA table_info(integrations)")
            names = {r["name"] if isinstance(r, dict) else r[1] for r in (cols or [])}
            if "workspace_id" not in names:
                await self.execute("ALTER TABLE integrations ADD COLUMN workspace_id TEXT")
        except Exception:
            pass

        await self.execute(
            """
            CREATE TABLE IF NOT EXISTS integration_logs (
                log_id TEXT PRIMARY KEY,
                integration_id TEXT NOT NULL,
                level TEXT NOT NULL,
                message TEXT,
                created_at REAL NOT NULL,
                FOREIGN KEY (integration_id) REFERENCES integrations(integration_id) ON DELETE CASCADE
            )
            """
        )
        
        await self.execute(
            """
            CREATE TABLE IF NOT EXISTS jira_issues (
                issue_key TEXT PRIMARY KEY,
                issue_id TEXT,
                summary TEXT,
                status TEXT,
                scan_id TEXT,
                finding_id TEXT,
                created_at REAL NOT NULL
            )
            """
        )
        try:
            # Same best-effort add as integrations.workspace_id above, for a pre-existing SQLite file from
            # before migration 052 (which adds this column on Postgres). See that migration's docstring.
            cols = await self.fetchall("PRAGMA table_info(jira_issues)")
            names = {r["name"] if isinstance(r, dict) else r[1] for r in (cols or [])}
            if "workspace_id" not in names:
                await self.execute("ALTER TABLE jira_issues ADD COLUMN workspace_id TEXT")
        except Exception:
            pass

        await self.execute(
            """
            CREATE TABLE IF NOT EXISTS integration_links (
                link_id TEXT PRIMARY KEY,
                integration_id TEXT,
                provider TEXT NOT NULL,
                finding_fingerprint TEXT,
                scan_id TEXT,
                finding_index INTEGER,
                external_id TEXT NOT NULL,
                external_url TEXT,
                external_status TEXT,
                sync_direction TEXT NOT NULL DEFAULT 'outbound',
                last_synced_at REAL,
                metadata_json TEXT,
                created_at REAL NOT NULL,
                updated_at REAL NOT NULL
            )
            """
        )
        await self.execute(
            "CREATE INDEX IF NOT EXISTS ix_integration_links_provider_ext ON integration_links(provider, external_id)"
        )
        await self.execute(
            "CREATE INDEX IF NOT EXISTS ix_integration_links_fingerprint ON integration_links(finding_fingerprint)"
        )
        
        # Report Tables
        await self.execute(
            """
            CREATE TABLE IF NOT EXISTS report_templates (
                template_id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                description TEXT,
                format TEXT NOT NULL,
                template_config TEXT,
                created_at REAL NOT NULL,
                updated_at REAL NOT NULL
            )
            """
        )
        
        await self.execute(
            """
            CREATE TABLE IF NOT EXISTS report_schedules (
                schedule_id TEXT PRIMARY KEY,
                scan_id TEXT,
                template_id TEXT,
                schedule TEXT NOT NULL,
                format TEXT NOT NULL,
                recipients TEXT,
                enabled INTEGER DEFAULT 1,
                created_at REAL NOT NULL,
                updated_at REAL NOT NULL
            )
            """
        )
        
        # Finding Management Tables
        await self.execute(
            """
            CREATE TABLE IF NOT EXISTS finding_links (
                link_id TEXT PRIMARY KEY,
                finding_id TEXT NOT NULL,
                related_finding_id TEXT NOT NULL,
                created_at REAL NOT NULL,
                UNIQUE(finding_id, related_finding_id)
            )
            """
        )
        
        await self.execute(
            """
            CREATE TABLE IF NOT EXISTS finding_remediations (
                remediation_id TEXT PRIMARY KEY,
                finding_id TEXT NOT NULL,
                description TEXT,
                steps TEXT,
                created_by TEXT,
                created_at REAL NOT NULL,
                updated_at REAL NOT NULL
            )
            """
        )
        
        await self.execute(
            """
            CREATE TABLE IF NOT EXISTS finding_assignments (
                assignment_id TEXT PRIMARY KEY,
                finding_id TEXT NOT NULL UNIQUE,
                assigned_to TEXT NOT NULL,
                assigned_by TEXT,
                created_at REAL NOT NULL
            )
            """
        )
        
        await self.execute(
            """
            CREATE TABLE IF NOT EXISTS finding_assignment_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                finding_id TEXT NOT NULL,
                assigned_to TEXT NOT NULL,
                assigned_by TEXT,
                comment TEXT,
                changed_at REAL NOT NULL
            )
            """
        )

        await self.execute(
            """
            CREATE TABLE IF NOT EXISTS comments (
                comment_id TEXT PRIMARY KEY,
                finding_id TEXT NOT NULL,
                user_id TEXT NOT NULL,
                content TEXT NOT NULL,
                parent_comment_id TEXT,
                mentions TEXT,
                created_at REAL NOT NULL,
                updated_at REAL NOT NULL
            )
            """
        )
        await self.execute(
            "CREATE INDEX IF NOT EXISTS idx_comments_finding_id ON comments(finding_id)"
        )
        await self.execute(
            "CREATE INDEX IF NOT EXISTS idx_comments_user_id ON comments(user_id)"
        )

        await self.execute(
            """
            CREATE TABLE IF NOT EXISTS activity_feed (
                activity_id TEXT PRIMARY KEY,
                user_id TEXT,
                type TEXT NOT NULL,
                action TEXT NOT NULL,
                entity_type TEXT NOT NULL,
                entity_id TEXT NOT NULL,
                metadata TEXT,
                created_at REAL NOT NULL
            )
            """
        )
        await self.execute(
            "CREATE INDEX IF NOT EXISTS idx_activity_feed_user_id ON activity_feed(user_id)"
        )
        await self.execute(
            "CREATE INDEX IF NOT EXISTS idx_activity_feed_created_at ON activity_feed(created_at)"
        )
        
        # Dashboard Tables
        await self.execute(
            """
            CREATE TABLE IF NOT EXISTS dashboard_widgets (
                widget_id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                widget_type TEXT NOT NULL,
                title TEXT NOT NULL,
                config TEXT,
                position_x INTEGER DEFAULT 0,
                position_y INTEGER DEFAULT 0,
                width INTEGER DEFAULT 4,
                height INTEGER DEFAULT 3,
                enabled INTEGER DEFAULT 1,
                created_at REAL NOT NULL
            )
            """
        )
        
        await self.execute(
            """
            CREATE TABLE IF NOT EXISTS dashboard_layouts (
                user_id TEXT PRIMARY KEY,
                layout TEXT,
                updated_at REAL NOT NULL
            )
            """
        )
        
        # Search Tables
        await self.execute(
            """
            CREATE TABLE IF NOT EXISTS saved_searches (
                search_id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                name TEXT NOT NULL,
                query TEXT,
                filters TEXT,
                entity_types TEXT,
                created_at REAL NOT NULL
            )
            """
        )
        
        # Real-time Tables
        await self.execute(
            """
            CREATE TABLE IF NOT EXISTS realtime_subscriptions (
                subscription_id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                channel TEXT NOT NULL,
                filters TEXT,
                active INTEGER DEFAULT 1,
                created_at REAL NOT NULL
            )
            """
        )
        
        # Workspace Tables
        await self.execute(
            """
            CREATE TABLE IF NOT EXISTS workspaces (
                workspace_id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                description TEXT,
                purpose TEXT,
                created_by TEXT,
                created_at REAL NOT NULL
            )
            """
        )

        await self.execute(
            """
            CREATE TABLE IF NOT EXISTS workspace_members (
                workspace_id TEXT NOT NULL,
                user_id TEXT NOT NULL,
                role TEXT NOT NULL,
                joined_at REAL NOT NULL,
                PRIMARY KEY (workspace_id, user_id)
            )
            """
        )
        
        await self.execute(
            """
            CREATE TABLE IF NOT EXISTS shared_items (
                item_id TEXT PRIMARY KEY,
                item_type TEXT NOT NULL,
                item_reference TEXT NOT NULL,
                shared_by_user_id TEXT NOT NULL,
                shared_with_user_id TEXT NOT NULL,
                workspace_id TEXT,
                shared_at REAL NOT NULL
            )
            """
        )
        
        # Alert Tables
        await self.execute(
            """
            CREATE TABLE IF NOT EXISTS alerts (
                alert_id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                alert_type TEXT NOT NULL,
                severity TEXT NOT NULL,
                message TEXT NOT NULL,
                read INTEGER DEFAULT 0,
                created_at REAL NOT NULL
            )
            """
        )
        
        await self.execute(
            """
            CREATE TABLE IF NOT EXISTS alert_rules (
                rule_id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                name TEXT NOT NULL,
                condition TEXT NOT NULL,
                action TEXT NOT NULL,
                enabled INTEGER DEFAULT 1,
                created_at REAL NOT NULL
            )
            """
        )
        
        # Export Tables
        await self.execute(
            """
            CREATE TABLE IF NOT EXISTS export_jobs (
                export_id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                entity_type TEXT NOT NULL,
                format TEXT NOT NULL,
                filters TEXT,
                status TEXT NOT NULL,
                progress REAL DEFAULT 0,
                created_at REAL NOT NULL,
                completed_at REAL
            )
            """
        )
        
        # UI Preferences Tables
        await self.execute(
            """
            CREATE TABLE IF NOT EXISTS ui_preferences (
                user_id TEXT PRIMARY KEY,
                preferences TEXT,
                updated_at REAL NOT NULL
            )
            """
        )
        
        # Filter Presets Table
        await self.execute(
            """
            CREATE TABLE IF NOT EXISTS filter_presets (
                preset_id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                name TEXT NOT NULL,
                filters TEXT NOT NULL,
                entity_type TEXT NOT NULL,
                created_at REAL NOT NULL
            )
            """
        )
        
        # Binary Analysis UI Tables
        await self.execute(
            """
            CREATE TABLE IF NOT EXISTS binary_analysis_comments (
                comment_id TEXT PRIMARY KEY,
                analysis_id TEXT NOT NULL,
                address INTEGER NOT NULL,
                comment TEXT NOT NULL,
                user_id TEXT NOT NULL,
                created_at REAL NOT NULL
            )
            """
        )
        
        await self.execute(
            """
            CREATE TABLE IF NOT EXISTS binary_analysis_bookmarks (
                bookmark_id TEXT PRIMARY KEY,
                analysis_id TEXT NOT NULL,
                address INTEGER NOT NULL,
                label TEXT,
                user_id TEXT NOT NULL,
                created_at REAL NOT NULL,
                UNIQUE(analysis_id, address, user_id)
            )
            """
        )
        
        await self.execute(
            """
            CREATE TABLE IF NOT EXISTS binary_analysis_annotations (
                annotation_id TEXT PRIMARY KEY,
                analysis_id TEXT NOT NULL,
                address INTEGER NOT NULL,
                annotation TEXT NOT NULL,
                annotation_type TEXT NOT NULL,
                user_id TEXT NOT NULL,
                created_at REAL NOT NULL
            )
            """
        )

        # Exploit-DB sync (metadata + script content from the local mirror only)
        await self.execute(
            """
            CREATE TABLE IF NOT EXISTS exploitdb_entries (
                edb_id TEXT PRIMARY KEY,
                cve_ids TEXT,
                title TEXT NOT NULL,
                description TEXT,
                type TEXT,
                platform TEXT,
                author TEXT,
                published_date REAL,
                verified INTEGER DEFAULT 0,
                script_content TEXT,
                script_language TEXT,
                source_checksum TEXT,
                synced_at REAL NOT NULL
            )
            """
        )
        await self.execute(
            """
            CREATE TABLE IF NOT EXISTS exploitdb_cve_map (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                cve_id TEXT NOT NULL,
                edb_id TEXT NOT NULL,
                FOREIGN KEY (edb_id) REFERENCES exploitdb_entries(edb_id) ON DELETE CASCADE,
                UNIQUE(cve_id, edb_id)
            )
            """
        )
        await self.execute(
            """CREATE TABLE IF NOT EXISTS custom_exploit_entries (
                exploit_id TEXT PRIMARY KEY, cve_ids TEXT, title TEXT NOT NULL,
                description TEXT, type TEXT, platform TEXT, author TEXT,
                script_content TEXT NOT NULL, script_language TEXT NOT NULL,
                created_by TEXT NOT NULL, created_at REAL NOT NULL, updated_at REAL NOT NULL
            )"""
        )

        # Authorized targets — the allow-list gating all PoC execution.
        await self.execute(
            """
            CREATE TABLE IF NOT EXISTS authorized_targets (
                target_id TEXT PRIMARY KEY,
                target TEXT NOT NULL,
                engagement_name TEXT NOT NULL,
                added_by TEXT NOT NULL,
                added_at REAL NOT NULL,
                expires_at REAL,
                revoked INTEGER DEFAULT 0,
                revoked_at REAL,
                revoked_by TEXT,
                notes TEXT,
                name TEXT,
                asset_owner TEXT,
                ownership_verified INTEGER DEFAULT 0,
                ownership_reference TEXT,
                environment TEXT,
                authorization_reference TEXT,
                approved_scope TEXT,
                approved_categories TEXT,
                approval_status TEXT,
                approved_by TEXT,
                approved_at REAL,
                authorized_from REAL,
                rejected_reason TEXT,
                updated_at REAL,
                workspace_id TEXT,
                maintenance_windows TEXT
            )
            """
        )

        # Governance audit trail for authorized_targets (see migration 073):
        # one append-only row per register/approve/reject/modify/revoke.
        await self.execute(
            """
            CREATE TABLE IF NOT EXISTS authorized_target_audit (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                target_id TEXT NOT NULL,
                event TEXT NOT NULL,
                actor TEXT NOT NULL,
                at REAL NOT NULL,
                detail TEXT
            )
            """
        )

        # PoC execution audit trail — one row per attempt/run, success or failure.
        await self.execute(
            """
            CREATE TABLE IF NOT EXISTS poc_execution_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                edb_id TEXT,
                finding_id TEXT,
                target TEXT NOT NULL,
                authorized_target_id TEXT,
                executed_by TEXT NOT NULL,
                executed_at REAL NOT NULL,
                command TEXT,
                exit_code INTEGER,
                stdout TEXT,
                stderr TEXT,
                duration_ms INTEGER
            )
            """
        )

        # Create indexes for performance
        await self._create_indexes()
    
    async def _create_indexes(self) -> None:
        """Create database indexes for performance."""
        indexes = [
            "CREATE INDEX IF NOT EXISTS idx_scan_jobs_state ON scan_jobs(state)",
            "CREATE INDEX IF NOT EXISTS idx_scan_jobs_created_at ON scan_jobs(created_at)",
            "CREATE INDEX IF NOT EXISTS idx_users_username ON users(username)",
            "CREATE INDEX IF NOT EXISTS idx_findings_job_id ON findings(job_id)",
            "CREATE INDEX IF NOT EXISTS idx_events_job_id ON events(job_id)",
            "CREATE INDEX IF NOT EXISTS idx_sessions_session_id ON sessions(session_id)",
            "CREATE INDEX IF NOT EXISTS idx_refresh_tokens_user_id ON refresh_tokens(user_id)",
            "CREATE INDEX IF NOT EXISTS idx_refresh_tokens_expires_at ON refresh_tokens(expires_at)",
            "CREATE INDEX IF NOT EXISTS idx_files_uploaded_by ON files(uploaded_by)",
            "CREATE INDEX IF NOT EXISTS idx_files_created_at ON files(created_at)",
            "CREATE INDEX IF NOT EXISTS idx_file_versions_file_id ON file_versions(file_id)",
            "CREATE INDEX IF NOT EXISTS idx_file_shares_file_id ON file_shares(file_id)",
            "CREATE INDEX IF NOT EXISTS idx_file_shares_share_token ON file_shares(share_token)",
            "CREATE INDEX IF NOT EXISTS idx_binary_analyses_status ON binary_analyses(status)",
            "CREATE INDEX IF NOT EXISTS idx_binary_analyses_type ON binary_analyses(analysis_type)",
            "CREATE INDEX IF NOT EXISTS idx_binary_exploits_analysis_id ON binary_exploits(analysis_id)",
            "CREATE INDEX IF NOT EXISTS idx_code_audits_status ON code_audits(status)",
            "CREATE INDEX IF NOT EXISTS idx_recon_scans_status ON recon_scans(status)",
            "CREATE INDEX IF NOT EXISTS idx_recon_scans_target ON recon_scans(target)",
            "CREATE INDEX IF NOT EXISTS idx_asm_assets_root_target ON asm_assets(root_target)",
            "CREATE INDEX IF NOT EXISTS idx_asm_assets_type ON asm_assets(asset_type)",
            "CREATE INDEX IF NOT EXISTS idx_asm_assets_status ON asm_assets(status)",
            "CREATE INDEX IF NOT EXISTS idx_asm_assets_severity ON asm_assets(severity)",
            "CREATE INDEX IF NOT EXISTS idx_asm_snapshots_root_target ON asm_snapshots(root_target)",
            "CREATE INDEX IF NOT EXISTS idx_asm_alerts_root_target ON asm_alerts(root_target)",
            "CREATE INDEX IF NOT EXISTS idx_asm_alerts_status ON asm_alerts(status)",
            "CREATE INDEX IF NOT EXISTS idx_sca_scans_status ON sca_scans(status)",
            "CREATE INDEX IF NOT EXISTS idx_container_scans_status ON container_scans(status)",
            "CREATE INDEX IF NOT EXISTS idx_container_scans_mode ON container_scans(scan_mode)",
            "CREATE INDEX IF NOT EXISTS idx_sast_scans_status ON sast_scans(status)",
            "CREATE INDEX IF NOT EXISTS idx_scan_diff_cache_scan_type ON scan_diff_cache(scan_type)",
            "CREATE INDEX IF NOT EXISTS idx_scan_diff_cache_baseline ON scan_diff_cache(baseline_scan_id)",
            "CREATE INDEX IF NOT EXISTS idx_scan_diff_cache_current ON scan_diff_cache(current_scan_id)",
            "CREATE INDEX IF NOT EXISTS idx_audit_anomalies_detected_at ON audit_anomalies(detected_at)",
            "CREATE INDEX IF NOT EXISTS idx_audit_anomalies_acknowledged ON audit_anomalies(acknowledged)",
            "CREATE INDEX IF NOT EXISTS idx_secrets_scans_status ON secrets_scans(status)",
            "CREATE INDEX IF NOT EXISTS idx_cspm_scans_status ON cspm_scans(status)",
            "CREATE INDEX IF NOT EXISTS idx_cspm_scans_mode ON cspm_scans(scan_mode)",
            "CREATE INDEX IF NOT EXISTS idx_mobile_scans_status ON mobile_scans(status)",
            "CREATE INDEX IF NOT EXISTS idx_mobile_scans_platform ON mobile_scans(platform)",
            "CREATE INDEX IF NOT EXISTS idx_integrations_type ON integrations(type)",
            "CREATE INDEX IF NOT EXISTS idx_integrations_enabled ON integrations(enabled)",
            "CREATE INDEX IF NOT EXISTS idx_integration_logs_integration_id ON integration_logs(integration_id)",
            "CREATE INDEX IF NOT EXISTS idx_report_templates_format ON report_templates(format)",
            "CREATE INDEX IF NOT EXISTS idx_report_schedules_enabled ON report_schedules(enabled)",
            "CREATE INDEX IF NOT EXISTS idx_finding_links_finding_id ON finding_links(finding_id)",
            "CREATE INDEX IF NOT EXISTS idx_finding_remediations_finding_id ON finding_remediations(finding_id)",
            "CREATE INDEX IF NOT EXISTS idx_finding_assignments_finding_id ON finding_assignments(finding_id)",
            "CREATE INDEX IF NOT EXISTS idx_finding_assignment_history_finding_id ON finding_assignment_history(finding_id)",
            "CREATE INDEX IF NOT EXISTS idx_dashboard_widgets_user_id ON dashboard_widgets(user_id)",
            "CREATE INDEX IF NOT EXISTS idx_saved_searches_user_id ON saved_searches(user_id)",
            "CREATE INDEX IF NOT EXISTS idx_realtime_subscriptions_user_id ON realtime_subscriptions(user_id)",
            "CREATE INDEX IF NOT EXISTS idx_workspace_members_workspace_id ON workspace_members(workspace_id)",
            "CREATE INDEX IF NOT EXISTS idx_workspace_members_user_id ON workspace_members(user_id)",
            "CREATE INDEX IF NOT EXISTS idx_shared_items_user_id ON shared_items(shared_with_user_id)",
            "CREATE INDEX IF NOT EXISTS idx_alerts_user_id ON alerts(user_id)",
            "CREATE INDEX IF NOT EXISTS idx_alert_rules_user_id ON alert_rules(user_id)",
            "CREATE INDEX IF NOT EXISTS idx_export_jobs_user_id ON export_jobs(user_id)",
            "CREATE INDEX IF NOT EXISTS idx_filter_presets_user_id ON filter_presets(user_id)",
            "CREATE INDEX IF NOT EXISTS idx_binary_analysis_comments_analysis_id ON binary_analysis_comments(analysis_id)",
            "CREATE INDEX IF NOT EXISTS idx_binary_analysis_bookmarks_analysis_id ON binary_analysis_bookmarks(analysis_id)",
            "CREATE INDEX IF NOT EXISTS idx_exploitdb_entries_platform ON exploitdb_entries(platform)",
            "CREATE INDEX IF NOT EXISTS idx_exploitdb_entries_type ON exploitdb_entries(type)",
            "CREATE INDEX IF NOT EXISTS idx_exploitdb_cve_map_cve_id ON exploitdb_cve_map(cve_id)",
            "CREATE INDEX IF NOT EXISTS idx_authorized_targets_target ON authorized_targets(target)",
            "CREATE INDEX IF NOT EXISTS ix_authorized_targets_workspace_id ON authorized_targets(workspace_id)",
            "CREATE INDEX IF NOT EXISTS idx_poc_execution_log_target ON poc_execution_log(target)",
            "CREATE INDEX IF NOT EXISTS idx_poc_execution_log_executed_by ON poc_execution_log(executed_by)",
        ]
        
        for index_sql in indexes:
            try:
                await self.execute(index_sql)
            except Exception as e:
                self.logger.warning(f"Failed to create index (may already exist): {e}")

    def _decode_job(self, row: Dict[str, Any]) -> Dict[str, Any]:
        decoded = {
            "job_id": row["job_id"],
            "target": row["target"],
            "state": row["state"],
            "config": json.loads(row["config"] or "{}"),
            "progress": json.loads(row["progress"] or "{}"),
            "stats": json.loads(row["stats"] or "{}"),
            "findings": json.loads(row["findings"] or "[]"),
            "report": json.loads(row["report"]) if row["report"] else None,
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }
        ws = None
        try:
            ws = row["workspace_id"]
        except (KeyError, IndexError, TypeError):
            ws = None
        if ws:
            decoded["workspace_id"] = ws
            if isinstance(decoded["config"], dict) and "_workspace_id" not in decoded["config"]:
                decoded["config"]["_workspace_id"] = ws
        return decoded

    def _decode_user(self, row: Dict[str, Any]) -> Dict[str, Any]:
        return {
            "user_id": row["user_id"],
            "username": row["username"],
            "role": row["role"],
            "active": bool(row["active"]),
            "metadata": json.loads(row["metadata"] or "{}"),
            "created_at": row["created_at"],
            "updated_at": row["updated_at"]
        }

    def _decode_audit(self, row: Dict[str, Any]) -> Dict[str, Any]:
        return {
            "id": row["id"],
            "actor": row["actor"],
            "action": row["action"],
            "detail": json.loads(row["detail"] or "{}"),
            "created_at": row["created_at"],
            "entry_hash": row["entry_hash"] if "entry_hash" in row.keys() else None,
            "previous_hash": row["previous_hash"] if "previous_hash" in row.keys() else None,
        }
    
    async def save_file_metadata(
        self,
        file_id: str,
        original_filename: str,
        stored_path: str,
        content_type: Optional[str],
        size: int,
        uploaded_by: str
    ) -> None:
        """Save file metadata."""
        await self.execute(
            """
            INSERT INTO files (file_id, original_filename, stored_path, content_type, size, uploaded_by, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (file_id, original_filename, stored_path, content_type, size, uploaded_by, time.time(), time.time())
        )
    
    async def get_file_metadata(self, file_id: str) -> Optional[Dict[str, Any]]:
        """Get file metadata by ID."""
        row = await self.fetchone("SELECT * FROM files WHERE file_id = ?", (file_id,))
        if not row:
            return None
        return {
            "file_id": row["file_id"],
            "original_filename": row["original_filename"],
            "stored_path": row["stored_path"],
            "content_type": row["content_type"],
            "size": row["size"],
            "uploaded_by": row["uploaded_by"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"]
        }
    
    async def delete_file_metadata(self, file_id: str) -> None:
        """Delete file metadata."""
        await self.execute("DELETE FROM files WHERE file_id = ?", (file_id,))
    
    async def list_files(
        self,
        uploaded_by: Optional[str] = None,
        limit: int = 100,
        offset: int = 0
    ) -> List[Dict[str, Any]]:
        """List files with optional filtering."""
        if uploaded_by:
            rows = await self.fetchall(
                "SELECT * FROM files WHERE uploaded_by = ? ORDER BY created_at DESC LIMIT ? OFFSET ?",
                (uploaded_by, limit, offset)
            )
        else:
            rows = await self.fetchall(
                "SELECT * FROM files ORDER BY created_at DESC LIMIT ? OFFSET ?",
                (limit, offset)
            )
        return [
            {
                "file_id": row["file_id"],
                "original_filename": row["original_filename"],
                "stored_path": row["stored_path"],
                "content_type": row["content_type"],
                "size": row["size"],
                "uploaded_by": row["uploaded_by"],
                "created_at": row["created_at"],
                "updated_at": row["updated_at"]
            }
            for row in rows
        ]
