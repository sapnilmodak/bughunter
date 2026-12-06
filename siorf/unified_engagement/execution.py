"""Per-step execution REQUEST queue for the unified plan.

What this is: a governance + audit layer that lets an operator *request*
execution of one active step of a unified attack-path plan, and lets an admin
record the outcome after firing it. What this is NOT: it never fires anything.
There is deliberately no method here that generates shellcode, sends an
exploit, or calls an active-fire endpoint.

The division of duties (user-confirmed, owned by the target-authorization /
RBAC work in siorf/core/target_authorization.py + siorf/api/auth/rbac.py):

  * operator  -> may create a request (a non-firing draft/record of intent).
  * CISO      -> owns which targets are authorized at all
                 (Permission.AUTHORIZED_TARGETS_MANAGE); enforced in-endpoint.
  * admin     -> the only one who can actually fire, via the module's own
                 Permission.POC_EXECUTE endpoint (operators/CISO get 403), one
                 step at a time. After firing, the admin records the outcome
                 here (mark_executed), which also requires POC_EXECUTE so only a
                 real executor can close the loop.

No step is ever chained: each request is a single step. The canonical fire gate
is POC_EXECUTE on the module endpoint; this module adds no second gate and
bypasses none.
"""

from __future__ import annotations

import json
import time
import uuid
from typing import Any, Dict, List, Optional

from siorf.unified_engagement import gates
from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)

# Request lifecycle. Note there is no "firing" state owned here: the fire
# happens at the module's POC_EXECUTE endpoint, and its result is recorded as
# `executed` (success) or left as-is / `rejected`.
STATUS_REQUESTED = "requested"
STATUS_CANCELLED = "cancelled"
STATUS_REJECTED = "rejected"
STATUS_EXECUTED = "executed"
_OPEN = {STATUS_REQUESTED}


class ExecutionRequestError(Exception):
    def __init__(self, message: str, code: str = "execution_request_error") -> None:
        super().__init__(message)
        self.code = code


class ExecutionRequestService:
    def __init__(self, db: Any):
        self.db = db
        self.logger = logger

    async def _ensure_table_exists(self) -> None:
        if hasattr(self.db, "_conn") and getattr(self.db, "_conn") is None:
            await self.db.connect()
        elif hasattr(self.db, "_pool") and getattr(self.db, "_pool") is None:
            await self.db.connect()
        await self.db.execute(
            """
            CREATE TABLE IF NOT EXISTS ue_execution_requests (
                request_id TEXT PRIMARY KEY,
                engagement_id TEXT,
                step TEXT NOT NULL,
                target TEXT,
                operation TEXT,
                action TEXT,
                status TEXT NOT NULL,
                requested_by TEXT,
                requested_at DOUBLE PRECISION,
                decided_by TEXT,
                decided_at DOUBLE PRECISION,
                note TEXT,
                result_ref TEXT,
                workspace_id TEXT
            )
            """
        )

    @staticmethod
    def _row_to_dict(row: Dict[str, Any]) -> Dict[str, Any]:
        d = dict(row)
        for k in ("step", "result_ref"):
            if d.get(k):
                try:
                    d[k] = json.loads(d[k])
                except (ValueError, TypeError):
                    pass
        return d

    async def create_request(
        self,
        engagement_id: str,
        step: Dict[str, Any],
        *,
        requested_by: Optional[str],
        workspace_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Record an operator's request to execute ONE active step. Refuses a
        review-only step (nothing to fire). Fires nothing itself."""
        if not isinstance(step, dict):
            raise ExecutionRequestError("step must be an object", code="bad_step")

        gate = gates.classify_step(step)
        if gate.get("mode") != "operator_gated":
            # review-only / passive: there is no execution to request.
            raise ExecutionRequestError(
                "this step has no active capability to execute", code="not_executable"
            )

        target = str(step.get("endpoint") or "")
        request_id = f"uexec-{uuid.uuid4().hex[:16]}"
        now = time.time()
        await self._ensure_table_exists()
        await self.db.execute(
            """
            INSERT INTO ue_execution_requests
                (request_id, engagement_id, step, target, operation, action,
                 status, requested_by, requested_at, workspace_id)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                request_id, engagement_id, json.dumps(step), target,
                gate.get("operation"), gate.get("action"),
                STATUS_REQUESTED, requested_by, now, workspace_id,
            ),
        )
        rec = await self.get_request(request_id)
        assert rec is not None
        return rec

    async def get_request(self, request_id: str) -> Optional[Dict[str, Any]]:
        await self._ensure_table_exists()
        row = await self.db.fetchone(
            "SELECT * FROM ue_execution_requests WHERE request_id = ?", (request_id,)
        )
        if not row:
            return None
        rec = self._row_to_dict(row)
        rec["handoff"] = self._handoff(rec)
        return rec

    async def list_requests(
        self,
        *,
        engagement_id: Optional[str] = None,
        status: Optional[str] = None,
        workspace_id: Optional[str] = None,
        limit: int = 200,
    ) -> List[Dict[str, Any]]:
        await self._ensure_table_exists()
        clauses: List[str] = []
        params: List[Any] = []
        if engagement_id:
            clauses.append("engagement_id = ?"); params.append(engagement_id)
        if status:
            clauses.append("status = ?"); params.append(status)
        if workspace_id:
            clauses.append("workspace_id = ?"); params.append(workspace_id)
        query = "SELECT * FROM ue_execution_requests"
        if clauses:
            query += " WHERE " + " AND ".join(clauses)
        query += " ORDER BY requested_at DESC LIMIT ?"
        params.append(int(limit))
        rows = await self.db.fetchall(query, tuple(params))
        out = []
        for row in rows or []:
            rec = self._row_to_dict(row)
            rec["handoff"] = self._handoff(rec)
            out.append(rec)
        return out

    async def cancel_request(
        self, request_id: str, *, actor: Optional[str], is_admin: bool = False
    ) -> Dict[str, Any]:
        """Requester (or an admin) withdraws a still-open request."""
        rec = await self.get_request(request_id)
        if rec is None:
            raise ExecutionRequestError("request not found", code="not_found")
        if rec["status"] not in _OPEN:
            raise ExecutionRequestError(
                f"request is {rec['status']}, cannot cancel", code="bad_state"
            )
        if not is_admin and actor and rec.get("requested_by") and actor != rec["requested_by"]:
            raise ExecutionRequestError(
                "only the requester or an admin may cancel", code="forbidden"
            )
        return await self._decide(request_id, STATUS_CANCELLED, actor, None, None)

    async def reject_request(
        self, request_id: str, *, actor: Optional[str], note: Optional[str] = None
    ) -> Dict[str, Any]:
        """Admin declines a request (caller gating done in the router)."""
        rec = await self.get_request(request_id)
        if rec is None:
            raise ExecutionRequestError("request not found", code="not_found")
        if rec["status"] not in _OPEN:
            raise ExecutionRequestError(
                f"request is {rec['status']}, cannot reject", code="bad_state"
            )
        return await self._decide(request_id, STATUS_REJECTED, actor, note, None)

    async def mark_executed(
        self,
        request_id: str,
        *,
        actor: Optional[str],
        result_ref: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Record the outcome AFTER an admin fired the step at the module's own
        POC_EXECUTE endpoint. This does not fire anything; it is audit linkage.
        Separation of duties: the executor must not be the original requester."""
        rec = await self.get_request(request_id)
        if rec is None:
            raise ExecutionRequestError("request not found", code="not_found")
        if rec["status"] not in _OPEN:
            raise ExecutionRequestError(
                f"request is {rec['status']}, cannot mark executed", code="bad_state"
            )
        if actor and rec.get("requested_by") and actor == rec["requested_by"]:
            raise ExecutionRequestError(
                "the requester may not also be the executor (separation of duties)",
                code="sod_violation",
            )
        return await self._decide(request_id, STATUS_EXECUTED, actor, None, result_ref)

    async def _decide(
        self,
        request_id: str,
        status: str,
        actor: Optional[str],
        note: Optional[str],
        result_ref: Optional[Dict[str, Any]],
    ) -> Dict[str, Any]:
        await self.db.execute(
            """
            UPDATE ue_execution_requests
               SET status = ?, decided_by = ?, decided_at = ?, note = ?, result_ref = ?
             WHERE request_id = ?
            """,
            (
                status, actor, time.time(), note,
                json.dumps(result_ref) if result_ref is not None else None,
                request_id,
            ),
        )
        rec = await self.get_request(request_id)
        assert rec is not None
        return rec

    @staticmethod
    def _handoff(rec: Dict[str, Any]) -> Dict[str, Any]:
        """Tell the UI exactly how an admin fires this step - which gated
        endpoint, what it requires - without this service firing it."""
        step = rec.get("step") if isinstance(rec.get("step"), dict) else {}
        gate = gates.classify_step(step)
        return {
            "fires_from_here": False,
            "fire_endpoint": gate.get("endpoint"),
            "fire_permission": "poc:execute",
            "requires": gate.get("requires", []),
            "note": gate.get("note"),
        }
