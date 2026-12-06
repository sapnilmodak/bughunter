"""
Queue storage.

PostgreSQL claims use FOR UPDATE SKIP LOCKED, so any number of workers can
claim concurrently. SQLite (single node) relies on its single-writer lock:
the claim is one conditional UPDATE. Every state change made by a worker is
conditional on it still owning the lease.

Delivery is at-least-once for replay-safe jobs: one whose lease expires is run
again from the start, up to max_attempts. A job that is not replay-safe (it sends
active test traffic, or repeating it is not harmless) is never run again on its
own: it is closed as "interrupted".
"""

import json
import time
import uuid
from typing import Any, Dict, List, Optional, Sequence, Tuple

from siorf.storage.postgres import PostgreSQLDatabase

from .schema import columns_070, ddl, ddl_070, ddl_071

ACTIVE = ("queued", "leased", "paused")
_COLUMNS = (
    "queue_id, kind, ref_id, payload, status, control, priority, attempts, max_attempts, "
    "lease_owner, lease_expires_at, available_at, created_at, updated_at, error, replay_safe, owner_id"
)


class DurableQueue:
    def __init__(self, db: Any, lease_seconds: float = 120.0, max_attempts: int = 2):
        self.db = db
        self.lease_seconds = float(lease_seconds)
        self.max_attempts = max(1, int(max_attempts))
        self.postgres = isinstance(db, PostgreSQLDatabase)

    async def ensure_schema(self) -> None:
        """Create the tables if alembic has not (SQLite installs without migrations)."""
        if self.postgres:
            # The last object revision 070 creates: nothing to do for 070 when it is there.
            row = await self.db.fetchone("SELECT to_regclass(?) AS t", ("bulk_export_jobs",))
            if not (row and row.get("t")):
                for statement in ddl(self.postgres):
                    await self.db.execute(statement)
                for name, definition in columns_070():
                    await self.db.execute(
                        f"ALTER TABLE scan_queue_jobs ADD COLUMN IF NOT EXISTS {name} {definition}")
                for statement in ddl_070(self.postgres):
                    await self.db.execute(statement)
            # 071 (poc_confirmations) can postdate an already-migrated 070, so check it separately.
            row = await self.db.fetchone("SELECT to_regclass(?) AS t", ("poc_confirmations",))
            if not (row and row.get("t")):
                for statement in ddl_071(self.postgres):
                    await self.db.execute(statement)
            return
        for statement in ddl(self.postgres):
            await self.db.execute(statement)
        for name, definition in columns_070():
            if name not in {r["name"] for r in await self.db.fetchall("PRAGMA table_info(scan_queue_jobs)")}:
                await self.db.execute(f"ALTER TABLE scan_queue_jobs ADD COLUMN {name} {definition}")
        for statement in ddl_070(self.postgres):
            await self.db.execute(statement)
        for statement in ddl_071(self.postgres):
            await self.db.execute(statement)

    async def enqueue(
        self, kind: str, ref_id: str, payload: Optional[Dict[str, Any]] = None,
        blob: Optional[bytes] = None, priority: int = 5,
        replay_safe: bool = True, owner_id: Optional[str] = None,
    ) -> str:
        """Add a job; returns the existing id if (kind, ref_id) is already active."""
        existing = await self.active(kind, ref_id)
        if existing:
            return existing["queue_id"]
        queue_id, now = uuid.uuid4().hex, time.time()
        try:
            await self.db.execute(
                "INSERT INTO scan_queue_jobs (queue_id, kind, ref_id, payload, payload_blob, status, "
                "priority, attempts, max_attempts, available_at, created_at, updated_at, "
                "replay_safe, owner_id) VALUES (?, ?, ?, ?, ?, 'queued', ?, 0, ?, ?, ?, ?, ?, ?)",
                (queue_id, kind, ref_id, json.dumps(payload or {}, default=str), blob, priority,
                 self.max_attempts if replay_safe else 1, now, now, now,
                 1 if replay_safe else 0, owner_id),
            )
        except Exception:
            existing = await self.active(kind, ref_id)  # lost an enqueue race
            if existing:
                return existing["queue_id"]
            raise
        return queue_id

    async def active(self, kind: str, ref_id: str) -> Optional[Dict[str, Any]]:
        return await self.db.fetchone(
            f"SELECT {_COLUMNS} FROM scan_queue_jobs WHERE kind = ? AND ref_id = ? "
            "AND status IN ('queued', 'leased', 'paused')",
            (kind, ref_id),
        )

    async def get(self, queue_id: str) -> Optional[Dict[str, Any]]:
        return await self.db.fetchone(
            f"SELECT {_COLUMNS} FROM scan_queue_jobs WHERE queue_id = ?", (queue_id,)
        )

    async def latest(self, kind: str, ref_id: str) -> Optional[Dict[str, Any]]:
        """The newest job for this record, whatever its state."""
        return await self.db.fetchone(
            f"SELECT {_COLUMNS} FROM scan_queue_jobs WHERE kind = ? AND ref_id = ? "
            "ORDER BY created_at DESC LIMIT 1",
            (kind, ref_id),
        )

    async def active_refs(self) -> List[Dict[str, Any]]:
        return await self.db.fetchall(
            "SELECT kind, ref_id FROM scan_queue_jobs WHERE status IN ('queued', 'leased')", ()
        )

    async def claim(self, worker_id: str, kinds: Sequence[str]) -> Optional[Dict[str, Any]]:
        """Lease the next runnable job, including its payload_blob."""
        if not kinds:
            return None
        owner, now = f"{worker_id}:{uuid.uuid4().hex}", time.time()
        marks = ", ".join("?" * len(kinds))
        lock = " FOR UPDATE SKIP LOCKED" if self.postgres else ""
        result = await self.db.execute(
            "UPDATE scan_queue_jobs SET status = 'leased', lease_owner = ?, lease_expires_at = ?, "
            "attempts = attempts + 1, updated_at = ? WHERE status = 'queued' AND queue_id = ("
            "SELECT queue_id FROM scan_queue_jobs WHERE status = 'queued' AND available_at <= ? "
            f"AND kind IN ({marks}) ORDER BY priority, created_at LIMIT 1{lock})",
            (owner, now + self.lease_seconds, now, now, *kinds),
        )
        if result.rowcount == 0:
            return None
        return await self.db.fetchone(
            f"SELECT {_COLUMNS}, payload_blob FROM scan_queue_jobs WHERE lease_owner = ?", (owner,)
        )

    async def heartbeat(self, queue_id: str, owner: str) -> str:
        """Extend the lease. Returns "ok", "cancel", "pause" or "lost"."""
        now = time.time()
        result = await self.db.execute(
            "UPDATE scan_queue_jobs SET lease_expires_at = ?, updated_at = ? "
            "WHERE queue_id = ? AND lease_owner = ? AND status = 'leased'",
            (now + self.lease_seconds, now, queue_id, owner),
        )
        if result.rowcount == 0:
            return "lost"
        row = await self.get(queue_id)
        return (row or {}).get("control") or "ok"

    async def finish(self, queue_id: str, owner: str, status: str, error: Optional[str] = None) -> bool:
        """Terminal state for a job this worker still owns; drops the payload."""
        result = await self.db.execute(
            "UPDATE scan_queue_jobs SET status = ?, error = ?, payload = '{}', payload_blob = NULL, "
            "control = NULL, "
            "lease_owner = NULL, lease_expires_at = NULL, updated_at = ? "
            "WHERE queue_id = ? AND lease_owner = ? AND status = 'leased'",
            (status, error, time.time(), queue_id, owner),
        )
        return result.rowcount != 0

    async def finish_paused(self, queue_id: str, owner: str) -> bool:
        """Park a paused job; False when it was resumed in the meantime."""
        result = await self.db.execute(
            "UPDATE scan_queue_jobs SET status = 'paused', control = NULL, lease_owner = NULL, "
            "lease_expires_at = NULL, updated_at = ? "
            "WHERE queue_id = ? AND lease_owner = ? AND status = 'leased' AND control = 'pause'",
            (time.time(), queue_id, owner),
        )
        return result.rowcount != 0

    async def release(
        self, queue_id: str, owner: str, delay: float = 0.0,
        refund_attempt: bool = False, error: Optional[str] = None,
    ) -> bool:
        """Give a leased job back to the queue."""
        now = time.time()
        result = await self.db.execute(
            "UPDATE scan_queue_jobs SET status = 'queued', lease_owner = NULL, lease_expires_at = NULL, "
            "attempts = attempts - ?, available_at = ?, updated_at = ?, error = ? "
            "WHERE queue_id = ? AND lease_owner = ? AND status = 'leased'",
            (1 if refund_attempt else 0, now + delay, now, error, queue_id, owner),
        )
        return result.rowcount != 0

    # -- control flags, set by any process ------------------------------------

    async def cancel(self, kind: str, ref_id: str) -> bool:
        now = time.time()
        waiting = await self.db.execute(
            "UPDATE scan_queue_jobs SET status = 'cancelled', payload = '{}', payload_blob = NULL, "
            "updated_at = ? "
            "WHERE kind = ? AND ref_id = ? AND status IN ('queued', 'paused')",
            (now, kind, ref_id),
        )
        running = await self.db.execute(
            "UPDATE scan_queue_jobs SET control = 'cancel', updated_at = ? "
            "WHERE kind = ? AND ref_id = ? AND status = 'leased'",
            (now, kind, ref_id),
        )
        return waiting.rowcount > 0 or running.rowcount > 0

    async def pause(self, kind: str, ref_id: str) -> bool:
        now = time.time()
        waiting = await self.db.execute(
            "UPDATE scan_queue_jobs SET status = 'paused', updated_at = ? "
            "WHERE kind = ? AND ref_id = ? AND status = 'queued'",
            (now, kind, ref_id),
        )
        running = await self.db.execute(
            "UPDATE scan_queue_jobs SET control = 'pause', updated_at = ? "
            "WHERE kind = ? AND ref_id = ? AND status = 'leased' "
            "AND (control IS NULL OR control <> 'cancel')",
            (now, kind, ref_id),
        )
        return waiting.rowcount > 0 or running.rowcount > 0

    async def resume(self, kind: str, ref_id: str) -> bool:
        now = time.time()
        parked = await self.db.execute(
            "UPDATE scan_queue_jobs SET status = 'queued', control = NULL, attempts = 0, "
            "available_at = ?, updated_at = ? WHERE kind = ? AND ref_id = ? AND status = 'paused'",
            (now, now, kind, ref_id),
        )
        running = await self.db.execute(
            "UPDATE scan_queue_jobs SET control = NULL, updated_at = ? "
            "WHERE kind = ? AND ref_id = ? AND status = 'leased' AND control = 'pause'",
            (now, kind, ref_id),
        )
        return parked.rowcount > 0 or running.rowcount > 0

    # -- recovery -------------------------------------------------------------

    async def reap_expired(self) -> List[Tuple[Dict[str, Any], str]]:
        """Requeue (or close) jobs whose lease ran out. Returns (row, new_status)."""
        now = time.time()
        rows = await self.db.fetchall(
            f"SELECT {_COLUMNS} FROM scan_queue_jobs WHERE status = 'leased' AND lease_expires_at < ?",
            (now,),
        )
        moved = []
        for row in rows:
            if row.get("control") == "cancel":
                status = "cancelled"
            elif row.get("control") == "pause":
                status = "paused"
            elif not row["replay_safe"]:
                status = "interrupted"
            elif row["attempts"] >= row["max_attempts"]:
                status = "failed"
            else:
                status = "queued"
            closed = status in ("cancelled", "failed", "interrupted")
            # The returned row still carries the payload for the handler hook.
            drop = ", payload = '{}', payload_blob = NULL" if closed else ""
            result = await self.db.execute(
                f"UPDATE scan_queue_jobs SET status = ?, control = NULL, lease_owner = NULL, "
                f"lease_expires_at = NULL, available_at = ?, updated_at = ?, error = ?{drop} "
                "WHERE queue_id = ? AND lease_owner = ? AND status = 'leased' AND lease_expires_at < ?",
                (status, now, now, "lease expired", row["queue_id"], row["lease_owner"], now),
            )
            if result.rowcount > 0:
                moved.append((row, status))
        return moved

    # -- leader lease ---------------------------------------------------------

    async def acquire_leader(self, name: str, owner: str, ttl: float) -> bool:
        """Take or renew the named lease. Exactly one owner holds it at a time."""
        now = time.time()
        await self.db.execute(
            "INSERT INTO scan_queue_leaders (name, owner, expires_at) VALUES (?, ?, ?) "
            "ON CONFLICT (name) DO UPDATE SET owner = excluded.owner, expires_at = excluded.expires_at "
            "WHERE scan_queue_leaders.owner = excluded.owner OR scan_queue_leaders.expires_at < ?",
            (name, owner, now + ttl, now),
        )
        row = await self.db.fetchone("SELECT owner FROM scan_queue_leaders WHERE name = ?", (name,))
        return bool(row) and row["owner"] == owner

    async def release_leader(self, name: str, owner: str) -> None:
        await self.db.execute(
            "DELETE FROM scan_queue_leaders WHERE name = ? AND owner = ?", (name, owner)
        )
