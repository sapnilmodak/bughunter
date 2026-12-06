"""Status and cancellation of queued background jobs, from any API process.

Visible to the user who started the job and to administrators; anyone else gets the same
404 as for a job that does not exist. Web scans keep their own /scans routes.
"""

from typing import Any, Dict

from fastapi import APIRouter, Depends, HTTPException

from siorf.api.auth.dependencies import get_current_user_dependency
from siorf.durable_queue import runtime
from siorf.utils.logger import Logger

router = APIRouter(prefix="/api/v1/queue/jobs", tags=["queue-jobs"])
logger = Logger.get_logger(__name__)


async def _owned(kind: str, ref_id: str, user: Dict[str, Any]) -> Any:
    queue = runtime.get_queue()
    if queue is None:
        raise HTTPException(status_code=503, detail="The job queue is not enabled on this instance")
    row = await queue.latest(kind, ref_id)
    is_admin = str(user.get("role", "")).lower() == "admin"
    owner = (row or {}).get("owner_id")
    if not row or kind == "web_scan" or not (is_admin or (owner and owner == user.get("user_id"))):
        raise HTTPException(status_code=404, detail="Job not found")
    return queue, row


def _public(row: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "kind": row["kind"], "ref_id": row["ref_id"], "status": row["status"],
        "cancel_requested": row["control"] == "cancel", "attempts": row["attempts"],
        "rerun_after_crash": bool(row["replay_safe"]), "error": row["error"],
        "created_at": row["created_at"], "updated_at": row["updated_at"],
    }


@router.get("/{kind}/{ref_id}")
async def get_job(kind: str, ref_id: str, user: Dict[str, Any] = Depends(get_current_user_dependency)):
    _queue, row = await _owned(kind, ref_id, user)
    return _public(row)


@router.post("/{kind}/{ref_id}/cancel", status_code=202)
async def cancel_job(kind: str, ref_id: str, user: Dict[str, Any] = Depends(get_current_user_dependency)):
    """A waiting job is cancelled at once; a running one within one worker heartbeat."""
    queue, row = await _owned(kind, ref_id, user)
    if row["status"] not in ("queued", "leased", "paused") or not await queue.cancel(kind, ref_id):
        raise HTTPException(status_code=409, detail=f"The job is already {row['status']}")
    current = await queue.get(row["queue_id"])
    if current["status"] == "cancelled":  # no worker holds it, so close its record here
        from siorf.durable_queue.jobs import HANDLERS, Context
        from siorf.durable_queue.handlers import UPLOAD_KINDS, UploadScanHandler

        handler = (UploadScanHandler(kind) if kind in UPLOAD_KINDS
                   else HANDLERS[kind](Context(None)) if kind in HANDLERS else None)
        if handler is not None:
            try:
                await handler.on_stopped(row, "cancelled", "Cancelled before it started")
            except Exception as exc:  # noqa: BLE001
                logger.warning(f"Record of cancelled job {kind} {ref_id} not updated: {exc}")
    return _public(current)
