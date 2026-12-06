"""
PostgreSQL Database Interface

Provides async PostgreSQL database interface with connection pooling,
retry logic, and transaction safety.
"""

from typing import Optional, Dict, Any, List
import json
import asyncio
import time
import os
from contextlib import asynccontextmanager
import asyncpg
from asyncpg.pool import Pool

from siorf.storage.exec_result import ExecuteResult
from siorf.utils.logger import Logger


class PostgreSQLDatabase:
    """
    PostgreSQL database interface for SIORF.
    
    Provides async PostgreSQL access with connection pooling,
    retry logic, and transaction safety.
    """
    
    def __init__(self, database_url: str, min_pool_size: int = 5, max_pool_size: int = 20):
        """
        Initialize PostgreSQL database.
        
        Args:
            database_url: PostgreSQL connection URL
            min_pool_size: Minimum pool size
            max_pool_size: Maximum pool size
        """
        self.database_url = database_url
        self.min_pool_size = min_pool_size
        self.max_pool_size = max_pool_size
        self.logger = Logger.get_logger(__name__)
        self._pool: Optional[Pool] = None
        self._lock = asyncio.Lock()
    
    async def connect(self) -> None:
        """Connect to database and create connection pool."""
        if self._pool:
            return
        
        async with self._lock:
            if self._pool:
                return
            
            try:
                # Get command timeout from environment (default: 30s for faster failure)
                command_timeout = float(os.getenv("DATABASE_COMMAND_TIMEOUT", "30.0"))
                # Retry connection with exponential backoff for recovery mode
                max_retries = 5
                for attempt in range(max_retries):
                    try:
                        self._pool = await asyncpg.create_pool(
                            self.database_url,
                            min_size=self.min_pool_size,
                            max_size=self.max_pool_size,
                            command_timeout=command_timeout,
                            timeout=10.0,  # Connection timeout
                            max_queries=50000,  # Max queries per connection before recycle
                            max_inactive_connection_lifetime=300.0,  # 5 minutes
                        )
                        self.logger.info("PostgreSQL connection pool created")
                        # Set statement timeout on all connections to prevent long queries
                        try:
                            async with self._pool.acquire() as conn:
                                await conn.execute("SET statement_timeout = '30s'")
                                await conn.execute("SET lock_timeout = '10s'")
                        except Exception as e:
                            self.logger.warning(f"Failed to set statement timeout: {e}")
                        await self._init_schema()
                        break
                    except asyncpg.exceptions.CannotConnectNowError as e:
                        if "recovery mode" in str(e).lower() and attempt < max_retries - 1:
                            wait_time = min(2 ** attempt, 10)  # Max 10 seconds
                            self.logger.warning(
                                f"Database in recovery mode, waiting {wait_time}s before retry "
                                f"({attempt + 1}/{max_retries})"
                            )
                            await asyncio.sleep(wait_time)
                            continue
                        raise
                if not self._pool:
                    raise RuntimeError("Failed to create connection pool after retries")
                
                # Run migrations
                try:
                    from .migrations.migration_manager import MigrationManager
                    migration_manager = MigrationManager(self)
                    await migration_manager.migrate()
                except Exception as e:
                    self.logger.warning(f"Migration execution failed: {e}")
                    # Continue anyway - schema may already be up to date
            except Exception as e:
                self.logger.error(f"Failed to create PostgreSQL pool: {e}")
                raise
    
    async def close(self) -> None:
        """Close database connection pool."""
        if self._pool:
            await self._pool.close()
            self._pool = None
            self.logger.info("PostgreSQL connection pool closed")
    
    async def _ensure_connected(self) -> None:
        """Ensure database is connected with recovery mode handling."""
        if not self._pool or self._pool.is_closing():
            # Pool is closed or closing - recreate it
            if self._pool:
                try:
                    await self.close()
                except:
                    pass
            await self.connect()
    
    def _convert_query(self, query: str) -> str:
        """
        Convert SQLite-style placeholders (?) to PostgreSQL-style ($1, $2, etc.).
        
        Args:
            query: SQL query with SQLite-style placeholders
            
        Returns:
            SQL query with PostgreSQL-style placeholders
        """
        if '?' not in query:
            return query  # Already PostgreSQL-style or no placeholders
        
        # Count the number of ? placeholders
        param_count = query.count('?')
        
        # Replace ? with $1, $2, etc.
        converted = query
        for i in range(1, param_count + 1):
            converted = converted.replace('?', f'${i}', 1)
        
        return converted
    
    def _retry_on_transient_error(max_retries: int = 3):
        """
        Decorator to retry database operations on transient errors.
        
        Args:
            max_retries: Maximum number of retries
        """
        def decorator(func):
            async def wrapper(self, *args, **kwargs):
                last_exception = None
                for attempt in range(max_retries):
                    try:
                        return await func(self, *args, **kwargs)
                    except (asyncpg.PostgresConnectionError, asyncpg.InterfaceError) as e:
                        last_exception = e
                        if attempt < max_retries - 1:
                            wait_time = 2 ** attempt  # Exponential backoff: 1s, 2s, 4s
                            self.logger.warning(
                                f"Transient error on attempt {attempt + 1}/{max_retries}, "
                                f"retrying in {wait_time}s: {e}"
                            )
                            await asyncio.sleep(wait_time)
                            # Reconnect
                            try:
                                await self.close()
                            except:
                                pass
                            await self.connect()
                        else:
                            self.logger.error(f"Failed after {max_retries} retries: {e}")
                            raise
                    except Exception as e:
                        # Non-transient errors - don't retry
                        raise
                
                if last_exception:
                    raise last_exception
            
            return wrapper
        return decorator
    
    async def execute(self, query: str, params: tuple = ()) -> ExecuteResult:
        """Execute a write query."""
        await self._ensure_connected()
        
        # Convert SQLite-style placeholders to PostgreSQL-style
        query = self._convert_query(query)
        
        last_exception = None
        for attempt in range(3):
            try:
                async with self._pool.acquire() as conn:
                    return ExecuteResult.from_status(await conn.execute(query, *params))
            except asyncio.CancelledError:
                # Re-raise cancellation to allow proper cleanup
                raise
            except (asyncpg.PostgresConnectionError, asyncpg.InterfaceError, asyncpg.exceptions.CannotConnectNowError) as e:
                last_exception = e
                error_str = str(e).lower()
                is_recovery = "recovery mode" in error_str
                is_pool_closed = "pool is closed" in error_str or isinstance(e, asyncpg.exceptions.InterfaceError)
                
                if attempt < 2:
                    # Longer wait for recovery mode
                    if is_recovery:
                        wait_time = min(5 * (attempt + 1), 15)  # 5s, 10s, max 15s
                    else:
                        wait_time = 2 ** attempt
                    
                    self.logger.warning(f"Transient error, retrying in {wait_time}s: {e}")
                    await asyncio.sleep(wait_time)
                    
                    # Close and recreate pool
                    try:
                        await self.close()
                    except:
                        pass
                    await self.connect()
                else:
                    raise
        
        if last_exception:
            raise last_exception
    
    async def fetchone(self, query: str, params: tuple = ()) -> Optional[Dict[str, Any]]:
        """Fetch a single row."""
        await self._ensure_connected()
        
        # Convert SQLite-style placeholders to PostgreSQL-style
        query = self._convert_query(query)
        
        last_exception = None
        for attempt in range(3):
            try:
                async with self._pool.acquire() as conn:
                    row = await conn.fetchrow(query, *params)
                    if row:
                        return dict(row)
                    return None
            except asyncio.CancelledError:
                # Re-raise cancellation to allow proper cleanup
                raise
            except (asyncpg.PostgresConnectionError, asyncpg.InterfaceError, asyncpg.exceptions.CannotConnectNowError) as e:
                last_exception = e
                error_str = str(e).lower()
                is_recovery = "recovery mode" in error_str
                is_pool_closed = "pool is closed" in error_str or isinstance(e, asyncpg.exceptions.InterfaceError)
                
                if attempt < 2:
                    # Longer wait for recovery mode
                    if is_recovery:
                        wait_time = min(5 * (attempt + 1), 15)  # 5s, 10s, max 15s
                    else:
                        wait_time = 2 ** attempt
                    
                    self.logger.warning(f"Transient error, retrying in {wait_time}s: {e}")
                    await asyncio.sleep(wait_time)
                    
                    # Close and recreate pool
                    try:
                        await self.close()
                    except:
                        pass
                    await self.connect()
                else:
                    raise
        
        if last_exception:
            raise last_exception
        return None
    
    async def fetchall(self, query: str, params: tuple = ()) -> List[Dict[str, Any]]:
        """Fetch all rows."""
        await self._ensure_connected()
        
        # Convert SQLite-style placeholders to PostgreSQL-style
        query = self._convert_query(query)
        
        last_exception = None
        for attempt in range(3):
            try:
                async with self._pool.acquire() as conn:
                    rows = await conn.fetch(query, *params)
                    return [dict(row) for row in rows]
            except asyncio.CancelledError:
                # Re-raise cancellation to allow proper cleanup
                raise
            except (asyncpg.PostgresConnectionError, asyncpg.InterfaceError, asyncpg.exceptions.CannotConnectNowError) as e:
                last_exception = e
                error_str = str(e).lower()
                is_recovery = "recovery mode" in error_str
                is_pool_closed = "pool is closed" in error_str or isinstance(e, asyncpg.exceptions.InterfaceError)
                
                if attempt < 2:
                    # Longer wait for recovery mode
                    if is_recovery:
                        wait_time = min(5 * (attempt + 1), 15)  # 5s, 10s, max 15s
                    else:
                        wait_time = 2 ** attempt
                    
                    self.logger.warning(f"Transient error, retrying in {wait_time}s: {e}")
                    await asyncio.sleep(wait_time)
                    
                    # Close and recreate pool
                    try:
                        await self.close()
                    except:
                        pass
                    await self.connect()
                else:
                    raise
        
        if last_exception:
            raise last_exception
        return []
    
    @asynccontextmanager
    async def transaction(self):
        """
        Context manager for database transactions.
        
        Usage:
            async with db.transaction():
                await db.execute(...)
                await db.execute(...)
        """
        await self._ensure_connected()
        
        async with self._pool.acquire() as conn:
            async with conn.transaction():
                yield conn
    
    async def upsert_job(self, job: Dict[str, Any]) -> None:
        """Insert or update a scan job record."""
        cfg = job.get("config") if isinstance(job.get("config"), dict) else {}
        workspace_id = job.get("workspace_id") or (cfg or {}).get("_workspace_id")
        query = """
            INSERT INTO scan_jobs (
                job_id, target, state, config, progress, stats, findings, report, created_at, updated_at, workspace_id
            ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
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
        """
        
        await self.execute(
            query,
            (
                job["job_id"],
                job.get("target", ""),
                job.get("state", ""),
                json.dumps(job.get("config", {})),
                json.dumps(job.get("progress", {})),
                json.dumps(job.get("stats", {})),
                json.dumps(job.get("findings", [])),
                json.dumps(job.get("report")) if job.get("report") else None,
                job.get("created_at", time.time()),
                job.get("updated_at", time.time()),
                workspace_id,
            )
        )
    
    async def get_job(self, job_id: str) -> Optional[Dict[str, Any]]:
        """Get a scan job record."""
        row = await self.fetchone("SELECT * FROM scan_jobs WHERE job_id = $1", (job_id,))
        if not row:
            return None
        return self._decode_job(row)

    async def delete_job(self, job_id: str) -> bool:
        """Permanently delete a scan job record. Returns True if a row was removed."""
        row = await self.fetchone("SELECT job_id FROM scan_jobs WHERE job_id = $1", (job_id,))
        if not row:
            return False
        await self.execute("DELETE FROM scan_jobs WHERE job_id = $1", (job_id,))
        return True
    
    def _pg_scan_job_filters(
        self,
        states: Optional[List[str]],
        target_contains: Optional[str],
        created_after: Optional[float],
        created_before: Optional[float],
    ) -> tuple[str, List[Any], int]:
        """Build WHERE clause for scan_jobs; returns (where_sql, params, next_param_index)."""
        conditions: List[str] = []
        params: List[Any] = []
        idx = 1
        if states:
            if len(states) == 1:
                conditions.append(f"state = ${idx}")
                params.append(states[0])
                idx += 1
            else:
                parts = [f"${idx + i}" for i in range(len(states))]
                conditions.append(f"state IN ({', '.join(parts)})")
                params.extend(states)
                idx += len(states)
        if target_contains:
            safe = target_contains.strip()[:200].replace("%", "")
            if safe:
                like = f"%{safe.lower()}%"
                conditions.append(
                    f"(LOWER(target) LIKE ${idx} OR LOWER(job_id) LIKE ${idx + 1})"
                )
                params.append(like)
                params.append(like)
                idx += 2
        if created_after is not None:
            conditions.append(f"created_at >= ${idx}")
            params.append(created_after)
            idx += 1
        if created_before is not None:
            conditions.append(f"created_at <= ${idx}")
            params.append(created_before)
            idx += 1
        where = (" WHERE " + " AND ".join(conditions)) if conditions else ""
        return where, params, idx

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
        where, params, idx = self._pg_scan_job_filters(
            states, target_contains, created_after, created_before
        )
        query_parts = [f"SELECT * FROM scan_jobs{where}", "ORDER BY updated_at DESC"]
        if limit is not None:
            query_parts.append(f"LIMIT ${idx}")
            params.append(limit)
            idx += 1
            if offset is not None:
                query_parts.append(f"OFFSET ${idx}")
                params.append(offset)
        query = " ".join(query_parts)
        rows = await self.fetchall(query, tuple(params))
        return [self._decode_job(r) for r in rows]

    async def count_jobs(
        self,
        states: Optional[List[str]] = None,
        target_contains: Optional[str] = None,
        created_after: Optional[float] = None,
        created_before: Optional[float] = None,
    ) -> int:
        where, params, _ = self._pg_scan_job_filters(
            states, target_contains, created_after, created_before
        )
        query = f"SELECT COUNT(*) AS c FROM scan_jobs{where}"
        row = await self.fetchone(query, tuple(params))
        if not row:
            return 0
        return int(row.get("c") or 0)

    async def count_active_jobs_for_target(self, target: str) -> int:
        t = (target or "").strip()
        if not t:
            return 0
        row = await self.fetchone(
            """
            SELECT COUNT(*) AS c FROM scan_jobs
            WHERE state IN ('pending', 'running', 'paused')
            AND LOWER(TRIM(target)) = LOWER(TRIM($1))
            """,
            (t,),
        )
        if not row:
            return 0
        return int(row.get("c") or 0)

    async def get_one_active_job_id_for_target(self, target: str) -> Optional[str]:
        """Newest active job_id for this exact target (pending/running/paused)."""
        t = (target or "").strip()
        if not t:
            return None
        row = await self.fetchone(
            """
            SELECT job_id FROM scan_jobs
            WHERE state IN ('pending', 'running', 'paused')
            AND LOWER(TRIM(target)) = LOWER(TRIM($1))
            ORDER BY updated_at DESC
            LIMIT 1
            """,
            (t,),
        )
        if not row:
            return None
        return str(row.get("job_id") or "")

    async def save_checkpoint(self, job_id: str, checkpoint: Dict[str, Any]) -> None:
        """Save checkpoint for a job."""
        query = """
            INSERT INTO checkpoints (job_id, checkpoint, updated_at)
            VALUES ($1, $2, $3)
            ON CONFLICT(job_id) DO UPDATE SET
                checkpoint=excluded.checkpoint,
                updated_at=excluded.updated_at
        """
        await self.execute(query, (job_id, json.dumps(checkpoint), time.time()))

    async def load_checkpoint(self, job_id: str) -> Optional[Dict[str, Any]]:
        """Load checkpoint for a job."""
        row = await self.fetchone("SELECT checkpoint FROM checkpoints WHERE job_id = $1", (job_id,))
        if not row or not row.get("checkpoint"):
            return None
        return json.loads(row["checkpoint"])
    
    async def add_event(self, job_id: str, level: str, message: str) -> None:
        """Add a job event."""
        await self.execute(
            "INSERT INTO events (job_id, level, message, created_at) VALUES ($1, $2, $3, $4)",
            (job_id, level, message, time.time())
        )

    async def list_events(
        self,
        job_id: str,
        limit: Optional[int] = None,
        offset: int = 0
    ) -> List[Dict[str, Any]]:
        """Get audit/event timeline entries for a job."""
        query = "SELECT job_id, level, message, created_at FROM events WHERE job_id = $1 ORDER BY created_at DESC"
        params: List[Any] = [job_id]

        if limit is not None:
            query += " LIMIT $2 OFFSET $3"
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
            "INSERT INTO findings (job_id, finding, created_at) VALUES ($1, $2, $3)",
            (job_id, json.dumps(finding), time.time())
        )
    
    async def list_findings(self, job_id: str, limit: Optional[int] = None, offset: Optional[int] = None) -> List[Dict[str, Any]]:
        """Get findings for a job."""
        query = "SELECT finding FROM findings WHERE job_id = $1 ORDER BY created_at DESC"
        params = [job_id]
        
        param_count = 1
        if limit is not None:
            param_count += 1
            query += f" LIMIT ${param_count}"
            params.append(limit)
            if offset is not None:
                param_count += 1
                query += f" OFFSET ${param_count}"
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
        query = """
            INSERT INTO sessions (
                session_id, target, cookies, headers, auth_state, metadata, created_at, updated_at
            ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
            ON CONFLICT(session_id) DO UPDATE SET
                target=excluded.target,
                cookies=excluded.cookies,
                headers=excluded.headers,
                auth_state=excluded.auth_state,
                metadata=excluded.metadata,
                updated_at=excluded.updated_at
        """
        await self.execute(
            query,
            (
                session["session_id"],
                session.get("target", ""),
                json.dumps(session.get("cookies", {})),
                json.dumps(session.get("headers", {})),
                json.dumps(session.get("auth_state")) if session.get("auth_state") else None,
                json.dumps(session.get("metadata", {})),
                session.get("created_at", time.time()),
                session.get("updated_at", time.time()),
            )
        )
    
    async def load_session(self, session_id: str) -> Optional[Dict[str, Any]]:
        """Load session by id."""
        row = await self.fetchone("SELECT * FROM sessions WHERE session_id = $1", (session_id,))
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
        await self.execute(
            """
            INSERT INTO settings (id, data, updated_at) VALUES ($1, $2, $3)
            ON CONFLICT(id) DO UPDATE SET data=excluded.data, updated_at=excluded.updated_at
            """,
            (1, json.dumps(settings), time.time())
        )
        return settings
    
    async def list_users(self, limit: Optional[int] = None, offset: Optional[int] = None) -> List[Dict[str, Any]]:
        """List users with optional pagination."""
        query_parts = ["SELECT * FROM users ORDER BY updated_at DESC"]
        params = []
        param_count = 0
        
        if limit is not None:
            param_count += 1
            query_parts.append(f"LIMIT ${param_count}")
            params.append(limit)
            if offset is not None:
                param_count += 1
                query_parts.append(f"OFFSET ${param_count}")
                params.append(offset)
        
        query = " ".join(query_parts)
        rows = await self.fetchall(query, tuple(params))
        return [self._decode_user(row) for row in rows]
    
    async def get_user(self, user_id: str) -> Optional[Dict[str, Any]]:
        """Get user by id."""
        row = await self.fetchone("SELECT * FROM users WHERE user_id = $1", (user_id,))
        return self._decode_user(row) if row else None
    
    async def upsert_user(self, user: Dict[str, Any]) -> Dict[str, Any]:
        """Insert or update user."""
        query = """
            INSERT INTO users (user_id, username, password_hash, role, active, metadata, created_at, updated_at)
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
            ON CONFLICT(user_id) DO UPDATE SET
                username=excluded.username,
                password_hash=COALESCE(excluded.password_hash, users.password_hash),
                role=excluded.role,
                active=excluded.active,
                metadata=excluded.metadata,
                updated_at=excluded.updated_at
        """
        await self.execute(
            query,
            (
                user["user_id"],
                user.get("username", ""),
                user.get("password_hash"),  # Can be None for updates
                user.get("role", "viewer"),
                1 if user.get("active", True) else 0,
                json.dumps(user.get("metadata", {})),
                user.get("created_at", time.time()),
                user.get("updated_at", time.time())
            )
        )
        return user
    
    async def delete_user(self, user_id: str) -> bool:
        """Delete a user."""
        await self.execute("DELETE FROM users WHERE user_id = $1", (user_id,))
        return True
    
    async def add_audit(self, actor: str, action: str, detail: Dict[str, Any]) -> None:
        """
        Add an audit event, hash-chained to the previous entry (see
        siorf/utils/audit_chain.py). Chained purely at the application
        layer - a direct SQL UPDATE/DELETE against this table can still
        alter history; verify_chain() is what detects that after the fact.
        """
        from siorf.utils.audit_chain import compute_entry_hash

        async with self.transaction() as conn:
            await conn.execute("LOCK TABLE audits IN SHARE ROW EXCLUSIVE MODE")
            previous_row = await conn.fetchrow("SELECT entry_hash FROM audits ORDER BY id DESC LIMIT 1")
            previous_hash = previous_row["entry_hash"] if previous_row else None
            created_at = time.time()
            entry_hash = compute_entry_hash(actor, action, detail, created_at, previous_hash)
            await conn.execute(
                "INSERT INTO audits (actor, action, detail, created_at, entry_hash, previous_hash) "
                "VALUES ($1, $2, $3, $4, $5, $6)",
                actor, action, json.dumps(detail), created_at, entry_hash, previous_hash,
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
        param_count = 0
        
        if actor:
            param_count += 1
            where.append(f"actor = ${param_count}")
            params.append(actor)
        if action:
            param_count += 1
            where.append(f"action = ${param_count}")
            params.append(action)
        
        where_clause = f"WHERE {' AND '.join(where)}" if where else ""
        
        # Add limit and offset parameters
        param_count += 1
        limit_param = param_count
        param_count += 1
        offset_param = param_count
        params.extend([limit, offset])
        
        query = f"""
            SELECT * FROM audits {where_clause}
            ORDER BY created_at DESC
            LIMIT ${limit_param} OFFSET ${offset_param}
        """
        
        rows = await self.fetchall(query, tuple(params))
        return [self._decode_audit(row) for row in rows]
    
    async def _init_schema(self) -> None:
        """Initialize database schema."""
        # Create tables (same as SQLite schema but with PostgreSQL syntax)
        await self.execute("""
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
        """)
        
        await self.execute("""
            CREATE TABLE IF NOT EXISTS checkpoints (
                job_id TEXT PRIMARY KEY,
                checkpoint TEXT,
                updated_at REAL
            )
        """)
        
        await self.execute("""
            CREATE TABLE IF NOT EXISTS events (
                id SERIAL PRIMARY KEY,
                job_id TEXT,
                level TEXT,
                message TEXT,
                created_at REAL
            )
        """)
        
        await self.execute("""
            CREATE TABLE IF NOT EXISTS findings (
                id SERIAL PRIMARY KEY,
                job_id TEXT,
                finding TEXT,
                created_at REAL,
                workspace_id TEXT
            )
        """)
        
        await self.execute("""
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
        """)
        await self.execute("""
            CREATE INDEX IF NOT EXISTS idx_workbench_runs_scan ON workbench_runs(scan_id)
        """)
        
        await self.execute("""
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
        """)
        
        await self.execute("""
            CREATE TABLE IF NOT EXISTS settings (
                id INTEGER PRIMARY KEY,
                data TEXT,
                updated_at REAL
            )
        """)
        
        await self.execute("""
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
        """)
        
        await self.execute("""
            CREATE TABLE IF NOT EXISTS audits (
                id SERIAL PRIMARY KEY,
                actor TEXT,
                action TEXT,
                detail TEXT,
                created_at DOUBLE PRECISION
            )
        """)
        
        await self.execute("""
            CREATE TABLE IF NOT EXISTS workspaces (
                workspace_id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                description TEXT,
                purpose TEXT,
                created_by TEXT,
                created_at REAL NOT NULL
            )
        """)
        
        await self.execute("""
            CREATE TABLE IF NOT EXISTS workspace_members (
                workspace_id TEXT,
                user_id TEXT,
                role TEXT NOT NULL,
                joined_at REAL NOT NULL,
                PRIMARY KEY (workspace_id, user_id)
            )
        """)
        
        await self.execute("""
            CREATE TABLE IF NOT EXISTS shared_items (
                item_id TEXT PRIMARY KEY,
                item_type TEXT NOT NULL,
                item_reference TEXT NOT NULL,
                shared_by_user_id TEXT NOT NULL,
                shared_with_user_id TEXT,
                workspace_id TEXT,
                shared_at REAL NOT NULL
            )
        """)

        await self.execute("""
            CREATE TABLE IF NOT EXISTS workspace_quotas (
                workspace_id TEXT PRIMARY KEY,
                max_scans INTEGER,
                max_users INTEGER,
                updated_at REAL
            )
        """)

        await self.execute("""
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
        """)

        # Best-effort column adds for databases created before workspace_id existed.
        for table in ("scan_jobs", "findings", "custom_payloads"):
            try:
                await self.execute(
                    f"ALTER TABLE {table} ADD COLUMN IF NOT EXISTS workspace_id TEXT"
                )
            except Exception:
                pass
        
        await self.execute("""
            CREATE TABLE IF NOT EXISTS notifications (
                notification_id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                type TEXT NOT NULL,
                title TEXT,
                message TEXT,
                metadata TEXT,
                created_at REAL NOT NULL,
                read BOOLEAN DEFAULT FALSE
            )
        """)
        
        await self.execute("""
            CREATE TABLE IF NOT EXISTS notification_preferences (
                user_id TEXT PRIMARY KEY,
                preferences TEXT,
                updated_at REAL NOT NULL
            )
        """)
        
        await self.execute("""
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
        """)

        # Create indexes for custom_payloads
        try:
            await self.execute("""
                CREATE INDEX IF NOT EXISTS ix_custom_payloads_user_id
                ON custom_payloads(user_id)
            """)
            await self.execute("""
                CREATE INDEX IF NOT EXISTS ix_custom_payloads_workspace_id
                ON custom_payloads(workspace_id)
            """)
            await self.execute("""
                CREATE INDEX IF NOT EXISTS ix_custom_payloads_category
                ON custom_payloads(category)
            """)
        except Exception:
            # Indexes might already exist
            pass

        # Retention / Archive: also created by alembic migration 004; kept
        # here too so a PostgreSQL deployment that skipped that migration
        # still has them.
        await self.execute("""
            CREATE TABLE IF NOT EXISTS retention_policies (
                policy_id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                retention_days INTEGER NOT NULL,
                scan_type TEXT,
                archive_before_delete BOOLEAN NOT NULL DEFAULT FALSE,
                active BOOLEAN NOT NULL DEFAULT TRUE,
                created_at REAL NOT NULL,
                updated_at REAL NOT NULL
            )
        """)
        await self.execute("""
            CREATE TABLE IF NOT EXISTS archives (
                archive_id TEXT PRIMARY KEY,
                scan_id TEXT NOT NULL,
                archive_path TEXT NOT NULL,
                created_at REAL NOT NULL
            )
        """)
        try:
            await self.execute("CREATE INDEX IF NOT EXISTS ix_archives_scan_id ON archives(scan_id)")
        except Exception:
            pass

        await self.execute("""
            CREATE TABLE IF NOT EXISTS refresh_tokens (
                token TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                expires_at DOUBLE PRECISION NOT NULL,
                created_at DOUBLE PRECISION NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users(user_id) ON DELETE CASCADE
            )
        """)
        
        await self.execute("""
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
        """)

        await self.execute("""
            CREATE TABLE IF NOT EXISTS file_versions (
                id SERIAL PRIMARY KEY,
                file_id TEXT NOT NULL,
                version INTEGER NOT NULL,
                content_hash TEXT NOT NULL,
                created_at REAL NOT NULL
            )
        """)

        await self.execute("""
            CREATE TABLE IF NOT EXISTS file_shares (
                id SERIAL PRIMARY KEY,
                file_id TEXT NOT NULL,
                shared_with_user_id TEXT,
                share_token TEXT,
                permission TEXT NOT NULL DEFAULT 'read',
                expires_at DOUBLE PRECISION,
                created_at DOUBLE PRECISION NOT NULL
            )
        """)

        await self.execute("""
            CREATE TABLE IF NOT EXISTS binary_analyses (
                analysis_id TEXT PRIMARY KEY,
                file_path TEXT NOT NULL,
                file_hash TEXT NOT NULL,
                analysis_type TEXT NOT NULL,
                status TEXT NOT NULL,
                results TEXT,
                progress TEXT,
                statistics TEXT,
                created_at DOUBLE PRECISION NOT NULL,
                updated_at DOUBLE PRECISION NOT NULL
            )
        """)

        await self.execute("""
            CREATE TABLE IF NOT EXISTS binary_exploits (
                exploit_id TEXT PRIMARY KEY,
                analysis_id TEXT NOT NULL,
                exploit_data TEXT NOT NULL,
                created_at REAL NOT NULL,
                updated_at REAL NOT NULL,
                FOREIGN KEY (analysis_id) REFERENCES binary_analyses(analysis_id) ON DELETE CASCADE
            )
        """)

        await self.execute("""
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
        """)

        await self.execute("""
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
        """)

        await self.execute("""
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
        """)

        await self.execute("""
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
        """)

        await self.execute("""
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
        """)

        await self.execute("""
            CREATE TABLE IF NOT EXISTS scan_diff_cache (
                diff_id TEXT PRIMARY KEY,
                scan_type TEXT NOT NULL,
                baseline_scan_id TEXT NOT NULL,
                current_scan_id TEXT NOT NULL,
                result TEXT,
                created_at REAL NOT NULL
            )
        """)

        await self.execute("""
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
        """)

        await self.execute("""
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
        """)

        await self.execute("""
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
        """)

        # Mobile Scans Table (Android APK / iOS IPA static analysis)
        await self.execute("""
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
        """)
        await self.execute("ALTER TABLE mobile_scans ADD COLUMN IF NOT EXISTS owner_id TEXT")

        # Search Tables
        await self.execute("""
            CREATE TABLE IF NOT EXISTS saved_searches (
                search_id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                name TEXT NOT NULL,
                query TEXT,
                filters TEXT,
                entity_types TEXT,
                created_at REAL NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users(user_id) ON DELETE CASCADE
            )
        """)
        
        # Report, finding-link, remediation and export tables. These existed
        # only in the SQLite schema, so their endpoints failed on PostgreSQL.
        await self.execute("""
            CREATE TABLE IF NOT EXISTS report_templates (
                template_id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                description TEXT,
                format TEXT NOT NULL,
                template_config TEXT,
                created_at DOUBLE PRECISION NOT NULL,
                updated_at DOUBLE PRECISION NOT NULL
            )
        """)
        await self.execute("""
            CREATE TABLE IF NOT EXISTS report_schedules (
                schedule_id TEXT PRIMARY KEY,
                scan_id TEXT,
                template_id TEXT,
                schedule TEXT NOT NULL,
                format TEXT NOT NULL,
                recipients TEXT,
                enabled INTEGER DEFAULT 1,
                created_at DOUBLE PRECISION NOT NULL,
                updated_at DOUBLE PRECISION NOT NULL
            )
        """)
        await self.execute("""
            CREATE TABLE IF NOT EXISTS finding_links (
                link_id TEXT PRIMARY KEY,
                finding_id TEXT NOT NULL,
                related_finding_id TEXT NOT NULL,
                created_at DOUBLE PRECISION NOT NULL,
                UNIQUE(finding_id, related_finding_id)
            )
        """)
        await self.execute("""
            CREATE TABLE IF NOT EXISTS finding_remediations (
                remediation_id TEXT PRIMARY KEY,
                finding_id TEXT NOT NULL,
                description TEXT,
                steps TEXT,
                created_by TEXT,
                created_at DOUBLE PRECISION NOT NULL,
                updated_at DOUBLE PRECISION NOT NULL
            )
        """)
        await self.execute("""
            CREATE TABLE IF NOT EXISTS export_jobs (
                export_id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                entity_type TEXT NOT NULL,
                format TEXT NOT NULL,
                filters TEXT,
                status TEXT NOT NULL,
                progress DOUBLE PRECISION DEFAULT 0,
                created_at DOUBLE PRECISION NOT NULL,
                completed_at DOUBLE PRECISION
            )
        """)
        await self.execute("CREATE INDEX IF NOT EXISTS idx_finding_links_finding_id ON finding_links(finding_id)")
        await self.execute("CREATE INDEX IF NOT EXISTS idx_finding_remediations_finding_id ON finding_remediations(finding_id)")
        await self.execute("CREATE INDEX IF NOT EXISTS idx_export_jobs_user_id ON export_jobs(user_id)")

        # Alert Tables (mirrors database.py)
        await self.execute("""
            CREATE TABLE IF NOT EXISTS alerts (
                alert_id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                alert_type TEXT NOT NULL,
                severity TEXT NOT NULL,
                message TEXT NOT NULL,
                read INTEGER DEFAULT 0,
                created_at DOUBLE PRECISION NOT NULL
            )
        """)
        await self.execute("""
            CREATE TABLE IF NOT EXISTS alert_rules (
                rule_id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                name TEXT NOT NULL,
                condition TEXT NOT NULL,
                action TEXT NOT NULL,
                enabled INTEGER DEFAULT 1,
                created_at DOUBLE PRECISION NOT NULL
            )
        """)
        await self.execute("CREATE INDEX IF NOT EXISTS idx_alerts_user_id ON alerts(user_id)")
        await self.execute("CREATE INDEX IF NOT EXISTS idx_alert_rules_user_id ON alert_rules(user_id)")

        # Real-time Tables
        await self.execute("""
            CREATE TABLE IF NOT EXISTS realtime_subscriptions (
                subscription_id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                channel TEXT NOT NULL,
                filters TEXT,
                active INTEGER DEFAULT 1,
                created_at REAL NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users(user_id) ON DELETE CASCADE
            )
        """)

        await self.execute("""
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
                last_synced_at DOUBLE PRECISION,
                metadata_json TEXT,
                created_at DOUBLE PRECISION NOT NULL,
                updated_at DOUBLE PRECISION NOT NULL
            )
        """)
        await self.execute(
            "CREATE INDEX IF NOT EXISTS ix_integration_links_provider_ext ON integration_links(provider, external_id)"
        )
        await self.execute(
            "CREATE INDEX IF NOT EXISTS ix_integration_links_fingerprint ON integration_links(finding_fingerprint)"
        )

        # Exploit-DB sync (metadata + script content from the local mirror only)
        await self.execute("""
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
        """)
        await self.execute("""
            CREATE TABLE IF NOT EXISTS exploitdb_cve_map (
                id SERIAL PRIMARY KEY,
                cve_id TEXT NOT NULL,
                edb_id TEXT NOT NULL,
                FOREIGN KEY (edb_id) REFERENCES exploitdb_entries(edb_id) ON DELETE CASCADE,
                UNIQUE(cve_id, edb_id)
            )
        """)
        await self.execute("""
            CREATE TABLE IF NOT EXISTS custom_exploit_entries (
                exploit_id TEXT PRIMARY KEY, cve_ids TEXT, title TEXT NOT NULL,
                description TEXT, type TEXT, platform TEXT, author TEXT,
                script_content TEXT NOT NULL, script_language TEXT NOT NULL,
                created_by TEXT NOT NULL, created_at REAL NOT NULL, updated_at REAL NOT NULL
            )
        """)

        # Authorized targets — the allow-list gating all PoC execution.
        await self.execute("""
            CREATE TABLE IF NOT EXISTS authorized_targets (
                target_id TEXT PRIMARY KEY,
                target TEXT NOT NULL,
                engagement_name TEXT NOT NULL,
                added_by TEXT NOT NULL,
                added_at DOUBLE PRECISION NOT NULL,
                expires_at DOUBLE PRECISION,
                revoked INTEGER DEFAULT 0,
                revoked_at DOUBLE PRECISION,
                revoked_by TEXT,
                notes TEXT
            )
        """)

        # PoC execution audit trail — one row per attempt/run, success or failure.
        await self.execute("""
            CREATE TABLE IF NOT EXISTS poc_execution_log (
                id SERIAL PRIMARY KEY,
                edb_id TEXT,
                finding_id TEXT,
                target TEXT NOT NULL,
                authorized_target_id TEXT,
                executed_by TEXT NOT NULL,
                executed_at DOUBLE PRECISION NOT NULL,
                command TEXT,
                exit_code INTEGER,
                stdout TEXT,
                stderr TEXT,
                duration_ms INTEGER
            )
        """)

        # Dashboard customization and per-user UI preferences (mirrors database.py).
        # Timestamps are DOUBLE PRECISION: PostgreSQL REAL is float4 and loses minutes on epoch values.
        await self.execute("""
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
                created_at DOUBLE PRECISION NOT NULL
            )
        """)
        await self.execute("""
            CREATE TABLE IF NOT EXISTS dashboard_layouts (
                user_id TEXT PRIMARY KEY,
                layout TEXT,
                updated_at DOUBLE PRECISION NOT NULL
            )
        """)
        await self.execute("""
            CREATE TABLE IF NOT EXISTS ui_preferences (
                user_id TEXT PRIMARY KEY,
                preferences TEXT,
                updated_at DOUBLE PRECISION NOT NULL
            )
        """)
        await self.execute(
            "CREATE INDEX IF NOT EXISTS idx_dashboard_widgets_user_id ON dashboard_widgets(user_id)"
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
            # Indexes for audits table to improve query performance
            "CREATE INDEX IF NOT EXISTS idx_audits_created_at ON audits(created_at DESC)",
            "CREATE INDEX IF NOT EXISTS idx_audits_actor ON audits(actor)",
            "CREATE INDEX IF NOT EXISTS idx_audits_action ON audits(action)",
            "CREATE INDEX IF NOT EXISTS idx_audits_actor_action ON audits(actor, action)",
            # Index for saved_searches table
            "CREATE INDEX IF NOT EXISTS idx_saved_searches_user_id ON saved_searches(user_id)",
            "CREATE INDEX IF NOT EXISTS idx_exploitdb_entries_platform ON exploitdb_entries(platform)",
            "CREATE INDEX IF NOT EXISTS idx_exploitdb_entries_type ON exploitdb_entries(type)",
            "CREATE INDEX IF NOT EXISTS idx_exploitdb_cve_map_cve_id ON exploitdb_cve_map(cve_id)",
            "CREATE INDEX IF NOT EXISTS idx_authorized_targets_target ON authorized_targets(target)",
            "CREATE INDEX IF NOT EXISTS idx_poc_execution_log_target ON poc_execution_log(target)",
            "CREATE INDEX IF NOT EXISTS idx_poc_execution_log_executed_by ON poc_execution_log(executed_by)",
        ]
        
        for index_sql in indexes:
            try:
                await self.execute(index_sql)
            except Exception as e:
                self.logger.warning(f"Failed to create index (may already exist): {e}")
    
    def _decode_job(self, row: Dict[str, Any]) -> Dict[str, Any]:
        """Decode job row from database."""
        decoded = {
            "job_id": row["job_id"],
            "target": row["target"],
            "state": row["state"],
            "config": json.loads(row["config"] or "{}"),
            "progress": json.loads(row["progress"] or "{}"),
            "stats": json.loads(row["stats"] or "{}"),
            "findings": json.loads(row["findings"] or "[]"),
            "report": json.loads(row["report"]) if row.get("report") else None,
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }
        ws = row.get("workspace_id")
        if ws:
            decoded["workspace_id"] = ws
            if isinstance(decoded["config"], dict) and "_workspace_id" not in decoded["config"]:
                decoded["config"]["_workspace_id"] = ws
        return decoded
    
    def _decode_user(self, row: Dict[str, Any]) -> Dict[str, Any]:
        """Decode user row from database."""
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
        """Decode audit row from database."""
        return {
            "id": row["id"],
            "actor": row["actor"],
            "action": row["action"],
            "detail": json.loads(row["detail"] or "{}"),
            "created_at": row["created_at"],
            "entry_hash": row.get("entry_hash"),
            "previous_hash": row.get("previous_hash"),
            # Set by migration 063 on rows stored while created_at was single precision.
            "time_precision_lost": bool(row.get("time_precision_lost")),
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
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
            """,
            (file_id, original_filename, stored_path, content_type, size, uploaded_by, time.time(), time.time())
        )
    
    async def get_file_metadata(self, file_id: str) -> Optional[Dict[str, Any]]:
        """Get file metadata by ID."""
        row = await self.fetchone("SELECT * FROM files WHERE file_id = $1", (file_id,))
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
        await self.execute("DELETE FROM files WHERE file_id = $1", (file_id,))
    
    async def list_files(
        self,
        uploaded_by: Optional[str] = None,
        limit: int = 100,
        offset: int = 0
    ) -> List[Dict[str, Any]]:
        """List files with optional filtering."""
        if uploaded_by:
            rows = await self.fetchall(
                "SELECT * FROM files WHERE uploaded_by = $1 ORDER BY created_at DESC LIMIT $2 OFFSET $3",
                (uploaded_by, limit, offset)
            )
        else:
            rows = await self.fetchall(
                "SELECT * FROM files ORDER BY created_at DESC LIMIT $1 OFFSET $2",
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
