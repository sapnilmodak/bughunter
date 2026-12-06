"""Asynchronous identity tasks: collection, attack-path analysis, blast radius and what-if simulation run in the background with progress, idempotency,
per-workspace quota, timeout, bounded retries with backoff, cooperative cancellation at stage boundaries and dead-lettering.

Honest limits: the runner is in-process. A task that is *running* when its process dies is marked failed by `recover_tasks` once its heartbeat is stale (it is not
resumed; recovery runs whenever tasks are submitted or read),
and cancellation of a *running* task takes effect at the next stage boundary (the CPU-bound graph computation itself cannot be interrupted), at which point its
results are discarded and not persisted. A queued task is cancelled immediately."""
from __future__ import annotations

import asyncio
import json
import time
import uuid
from typing import Any, Dict, List, Optional

from siorf.intelligence.errors import IntelligenceError

KINDS = ("collect", "analyze", "blast", "simulate")
MAX_ACTIVE_PER_WORKSPACE = 3
TASK_TIMEOUT_S = 600
BACKOFF_S = (1.0, 3.0)
TERMINAL = ("completed", "failed", "cancelled", "dead")
HEARTBEAT_S = 10.0
STALE_HEARTBEAT_S = 90.0
_LIVE: set = set()                       # task ids executing in THIS process, never "recovered" from under it


class TaskCancelled(Exception):
    """Raised at a stage boundary when cancellation was requested."""


def _j(o: Any) -> str:
    return json.dumps(o, default=str)


def _l(s: Optional[str], d: Any = None) -> Any:
    return json.loads(s) if s else d


class TaskMixin:
    _bg: set

    def _spawn(self, task_id: str) -> None:
        if not hasattr(self, "_bg"):
            self._bg = set()
        t = asyncio.create_task(self._run_task(task_id))
        self._bg.add(t)                                   # keep a reference so the task is not garbage collected mid-run
        t.add_done_callback(self._bg.discard)

    async def wait_idle(self, timeout: float = 30.0) -> None:
        """Test/ops helper: wait for in-process tasks."""
        pending = list(getattr(self, "_bg", []))
        if pending:
            await asyncio.wait(pending, timeout=timeout)

    @staticmethod
    def _task_out(r: Dict[str, Any]) -> Dict[str, Any]:
        return {**{k: r[k] for k in ("task_id", "kind", "status", "attempts", "max_attempts", "cancel_requested", "created_by", "created_at", "started_at", "completed_at", "error")},
                "progress": _l(r["progress"], {}), "result": _l(r["result"]), "params": {k: v for k, v in (_l(r["params"], {}) or {}).items() if k != "payload"}}

    async def submit_task(self, ws: str, kind: str, params: Dict[str, Any], actor: str, idempotency_key: Optional[str] = None) -> Dict[str, Any]:
        await self.ensure_schema()
        allowed = getattr(self, "TASK_KINDS", KINDS)
        if kind not in allowed:
            raise IntelligenceError(f"kind must be one of {list(allowed)}", 422)
        if idempotency_key:
            prior = await self.db.fetchone("SELECT * FROM id_tasks WHERE workspace_id=? AND kind=? AND idempotency_key=?", (ws, kind, idempotency_key))
            if prior:
                return {**self._task_out(prior), "replayed": True}
        await self.recover_tasks()                        # a dead process's task must not keep occupying the quota
        active = (await self.db.fetchone("SELECT COUNT(*) AS c FROM id_tasks WHERE workspace_id=? AND status IN ('queued','running')", (ws,)))["c"]
        if active >= MAX_ACTIVE_PER_WORKSPACE:
            raise IntelligenceError(f"this workspace already has {active} active identity tasks (limit {MAX_ACTIVE_PER_WORKSPACE}); wait for one to finish or cancel it", 429)
        if kind == "collect":
            await self.get_connector(ws, params.get("connector_id", ""))          # 404 for another tenant's connector, before anything is queued
        tid = str(uuid.uuid4())
        await self.db.execute("INSERT INTO id_tasks (task_id,workspace_id,kind,status,params,progress,attempts,max_attempts,cancel_requested,idempotency_key,created_by,created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                              (tid, ws, kind, "queued", _j(params), _j({"stage": "queued"}), 0, len(BACKOFF_S) + 1, 0, idempotency_key, actor, time.time()))
        await self._audit(actor, "identity.task.submit", {"workspace_id": ws, "task_id": tid, "kind": kind})
        self._spawn(tid)
        return await self.get_task(ws, tid)

    async def get_task(self, ws: str, tid: str) -> Dict[str, Any]:
        await self.ensure_schema()
        await self.recover_tasks()
        r = await self.db.fetchone("SELECT * FROM id_tasks WHERE workspace_id=? AND task_id=?", (ws, tid))
        if not r:
            raise IntelligenceError("Task not found", 404)
        return self._task_out(r)

    async def list_tasks(self, ws: str, status: Optional[str] = None, limit: int = 25) -> List[Dict[str, Any]]:
        await self.ensure_schema()
        await self.recover_tasks()
        sql, p = "SELECT * FROM id_tasks WHERE workspace_id=?", [ws]
        if status:
            sql += " AND status=?"; p.append(status)
        return [self._task_out(r) for r in await self.db.fetchall(sql + " ORDER BY created_at DESC LIMIT ?", tuple(p) + (max(1, min(limit, 100)),))]

    async def cancel_task(self, ws: str, tid: str, actor: str) -> Dict[str, Any]:
        t = await self.get_task(ws, tid)
        if t["status"] in TERMINAL:
            raise IntelligenceError(f"task is already {t['status']}", 409)
        if t["status"] == "queued":
            await self.db.execute("UPDATE id_tasks SET status='cancelled', cancel_requested=1, completed_at=?, progress=? WHERE task_id=? AND status='queued'", (time.time(), _j({"stage": "cancelled before start"}), tid))
        else:
            await self.db.execute("UPDATE id_tasks SET cancel_requested=1 WHERE task_id=?", (tid,))
        await self._audit(actor, "identity.task.cancel", {"workspace_id": ws, "task_id": tid})
        return await self.get_task(ws, tid)

    async def recover_tasks(self) -> int:
        """A 'running' task whose heartbeat stopped (or, without one, long past its timeout) belongs to a dead process: mark it failed (never silently left running)."""
        now = time.time()
        dead = []
        for r in await self.db.fetchall("SELECT task_id, started_at, progress FROM id_tasks WHERE status='running'"):
            if r["task_id"] in _LIVE:
                continue
            beat = (_l(r["progress"], {}) or {}).get("heartbeat")
            if (now - beat > STALE_HEARTBEAT_S) if beat else (r["started_at"] or 0) < now - TASK_TIMEOUT_S - 60:
                dead.append(r["task_id"])
        for tid in dead:
            await self.db.execute("UPDATE id_tasks SET status='failed', error=?, completed_at=? WHERE task_id=? AND status='running'", ("interrupted: the process that was running this task is gone or it exceeded its timeout", now, tid))
        return len(dead)

    async def _heartbeat(self, tid: str) -> None:
        while True:
            await asyncio.sleep(HEARTBEAT_S)
            try:
                r = await self.db.fetchone("SELECT progress FROM id_tasks WHERE task_id=?", (tid,))
                await self.db.execute("UPDATE id_tasks SET progress=? WHERE task_id=? AND status='running'", (_j({**(_l(r and r["progress"], {}) or {}), "heartbeat": time.time()}), tid))
            except Exception:                              # a missed beat is retried; it must never fail the task
                continue

    async def _run_task(self, tid: str) -> None:
        _LIVE.add(tid)
        beat = asyncio.create_task(self._heartbeat(tid))
        try:
            await self._run_attempts(tid)
        finally:
            beat.cancel()
            _LIVE.discard(tid)

    async def _run_attempts(self, tid: str) -> None:
        async def cancelled() -> bool:
            r = await self.db.fetchone("SELECT cancel_requested FROM id_tasks WHERE task_id=?", (tid,))
            return bool(r and r["cancel_requested"])
        row = await self.db.fetchone("SELECT * FROM id_tasks WHERE task_id=?", (tid,))
        if not row or row["status"] != "queued":
            return
        params, ws, kind, actor = _l(row["params"], {}), row["workspace_id"], row["kind"], row["created_by"]
        for attempt in range(1, row["max_attempts"] + 1):
            if await cancelled():
                await self.db.execute("UPDATE id_tasks SET status='cancelled', completed_at=?, progress=? WHERE task_id=?", (time.time(), _j({"stage": "cancelled"}), tid))
                return
            await self.db.execute("UPDATE id_tasks SET status='running', attempts=?, started_at=COALESCE(started_at, ?), progress=? WHERE task_id=?", (attempt, time.time(), _j({"stage": "running", "attempt": attempt, "heartbeat": time.time()}), tid))
            try:
                result = await asyncio.wait_for(self._execute(kind, ws, params, actor, cancelled), TASK_TIMEOUT_S)
                await self.db.execute("UPDATE id_tasks SET status='completed', result=?, error=NULL, completed_at=?, progress=? WHERE task_id=?", (_j(result), time.time(), _j({"stage": "done"}), tid))
                return
            except TaskCancelled:
                await self.db.execute("UPDATE id_tasks SET status='cancelled', completed_at=?, progress=?, error='cancelled at a stage boundary; partial results were discarded' WHERE task_id=?", (time.time(), _j({"stage": "cancelled"}), tid))
                return
            except IntelligenceError as exc:
                if exc.status_code < 500:                  # a client/data error will not get better by retrying
                    await self.db.execute("UPDATE id_tasks SET status='failed', error=?, completed_at=?, progress=? WHERE task_id=?", (str(exc)[:500], time.time(), _j({"stage": "failed"}), tid))
                    return
                err = f"{type(exc).__name__}: {exc}"[:500]
            except Exception as exc:                        # includes timeout
                err = f"{type(exc).__name__}: {exc}"[:500] or "TimeoutError: task exceeded its time limit"
            if attempt >= row["max_attempts"]:
                await self.db.execute("UPDATE id_tasks SET status='dead', error=?, completed_at=?, progress=? WHERE task_id=?", (f"dead-lettered after {attempt} attempts: {err}", time.time(), _j({"stage": "dead"}), tid))
                await self._audit(actor, "identity.task.dead", {"workspace_id": ws, "task_id": tid, "kind": kind})
                return
            await self.db.execute("UPDATE id_tasks SET progress=?, error=? WHERE task_id=?", (_j({"stage": "retrying", "attempt": attempt, "heartbeat": time.time()}), err, tid))
            await asyncio.sleep(BACKOFF_S[min(attempt - 1, len(BACKOFF_S) - 1)])

    async def _execute(self, kind: str, ws: str, params: Dict[str, Any], actor: str, cancel) -> Dict[str, Any]:
        if kind == "collect":
            job = await self.collect(ws, params["connector_id"], params.get("payload"), actor, None, cancel=cancel)
            if job["status"] == "failed":
                raise IntelligenceError(job["error"] or "collection failed", 422)
            return {"job_id": job["job_id"], "status": job["status"], "counts": job["counts"], "warnings": job["warnings"][:20]}
        if kind == "analyze":
            return await self.analyze(ws, params.get("snapshot_id"), params.get("start"), actor, cancel=cancel)
        if kind == "blast":
            return await self.blast(ws, params["start"], params.get("snapshot_id"), actor, cancel=cancel)
        if kind == "simulate":
            return await self.simulate(ws, params.get("snapshot_id"), params["changes"], actor, cancel=cancel)
        raise IntelligenceError(f"unsupported task kind {kind}", 422)
