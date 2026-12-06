"""What a queued job does, per kind."""

import importlib
import json
import time
from typing import Any, Dict, NamedTuple

from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)


class Refused(Exception):
    """The job may not run (authorization revoked, kill switch, owner gone). Never retried."""


class Handler:
    """run() does the work; the other hooks keep the scan record truthful."""

    async def run(self, row: Dict[str, Any]) -> None:
        raise NotImplementedError

    async def on_stopped(self, row: Dict[str, Any], status: str, reason: str) -> None:
        """status is "cancelled", "paused", "failed", "interrupted" or "queued"."""

    def on_lost(self, row: Dict[str, Any]) -> None:
        """Another worker owns the job now: stop writing to its record."""

    def on_done(self, row: Dict[str, Any]) -> None:
        """Local cleanup after run() ends, however it ended."""

    async def touch(self, ref_id: str) -> None:
        """Mark a waiting or running record as alive."""

    async def exists(self, row: Dict[str, Any]) -> bool:
        """False once the record the job writes to has been deleted."""
        return True


def web_replay_safe(config: Any) -> bool:
    """Only the passive profile (observation, no attack traffic) may be repeated unattended."""
    from siorf.controller.scan_profiles import profile_name

    try:
        return profile_name(config) == "passive"
    except ValueError:
        return False


class WebScanHandler(Handler):
    def __init__(self, orchestrator: Any):
        self.orchestrator = orchestrator

    async def _job(self, job_id: str) -> Any:
        record = await self.orchestrator.storage.get_job(job_id)
        return self.orchestrator._record_to_job(record) if record else None

    async def _authorize(self, job: Any, rerun: bool) -> None:
        """The launch checks, applied again at execution time. A job with no owner was launched
        by the platform itself: its target is checked whenever it runs again."""
        from . import authz

        config = job.config if isinstance(job.config, dict) else {}
        owner = config.get("_owner_user_id")
        if not owner and not rerun:
            return
        await authz.recheck(
            self.orchestrator.storage,
            authz.actor(
                {"user_id": owner}, "scans:create" if owner else None,
                workspace_id=config.get("_workspace_id") if owner else None,
                campaign_id=config.get("campaign_id") if owner else None,
            ),
            targets=[job.target], engine="scan",
        )

    async def run(self, row: Dict[str, Any]) -> None:
        import asyncio

        from siorf.controller.models import ScanJob, ScanState

        orchestrator, job_id = self.orchestrator, row["ref_id"]
        job = await self._job(job_id)
        if job is None or job.state not in (ScanState.PENDING, ScanState.RUNNING):
            return  # deleted, or finished/cancelled/paused since it was queued
        orchestrator._fenced_jobs.discard(job_id)
        orchestrator.active_jobs.pop(job_id, None)  # a stale copy must not overwrite the record
        runs = int((job.stats or {}).get("queue_runs") or 0)
        await self._authorize(job, row["attempts"] > 1 or runs > 0 or bool(job.findings))
        if row["attempts"] > 1 or job.findings:
            # A re-run starts from the beginning; partial results are dropped.
            blank = ScanJob(job_id, job.target, job.state, job.config, job.created_at, job.updated_at)
            job.findings, job.progress, job.stats = [], blank.progress, blank.stats
        job.state = ScanState.RUNNING
        job.updated_at = time.time()
        job.stats["queue_runs"] = runs + 1
        job.stats["start_time"] = job.updated_at
        job.progress["phase"] = "running"
        orchestrator.active_jobs[job_id] = job
        orchestrator._execution_tasks[job_id] = asyncio.current_task()
        await orchestrator._persist_job(job)
        await orchestrator._record_event(job_id, "info", f"Worker started the scan (attempt {row['attempts']})")
        await orchestrator._execute_scan(job)

    async def on_stopped(self, row: Dict[str, Any], status: str, reason: str) -> None:
        from siorf.controller.models import ScanState

        job = await self._job(row["ref_id"])
        if job is None:
            return
        local = self.orchestrator.active_jobs.get(job.job_id)
        if local is not None:
            job.findings, job.progress, job.stats = local.findings, local.progress, local.stats
        if status == "cancelled":
            job.state = ScanState.CANCELLED
        elif status == "paused":
            job.state = ScanState.PAUSED
            reason = "Scan paused; resuming runs it again from the beginning and sends its traffic again"
        elif status == "interrupted":
            if job.state not in (ScanState.PENDING, ScanState.RUNNING):
                return
            job.state = ScanState.FAILED
            job.stats = {**job.stats, "interrupted": True, "error": reason}
        elif status == "failed":
            if job.state not in (ScanState.PENDING, ScanState.RUNNING):
                return
            job.state = ScanState.FAILED
            job.stats = {**job.stats, "error": reason}
        else:  # queued again
            if job.state not in (ScanState.PENDING, ScanState.RUNNING):
                return
            job.state = ScanState.RUNNING
        job.progress = {**job.progress, "phase": status}
        if status in ("failed", "interrupted"):
            job.progress["error"] = reason
        job.updated_at = time.time()
        self.orchestrator.active_jobs[job.job_id] = job
        await self.orchestrator._persist_job(job)
        await self.orchestrator._record_event(job.job_id, status, reason)

    def on_lost(self, row: Dict[str, Any]) -> None:
        self.orchestrator._fenced_jobs.add(row["ref_id"])

    def on_done(self, row: Dict[str, Any]) -> None:
        self.orchestrator._execution_tasks.pop(row["ref_id"], None)

    async def exists(self, row: Dict[str, Any]) -> bool:
        return bool(await self.orchestrator.storage.fetchone(
            "SELECT job_id FROM scan_jobs WHERE job_id = ?", (row["ref_id"],)))

    async def touch(self, ref_id: str) -> None:
        await self.orchestrator.storage.execute(
            "UPDATE scan_jobs SET updated_at = ? WHERE job_id = ? AND state IN ('pending', 'running')",
            (time.time(), ref_id),
        )


class UploadKind(NamedTuple):
    router: str
    service: str
    getter: str
    service_arg: str
    bytes_arg: str
    table: str


def _upload(name: str, bytes_arg: str) -> UploadKind:
    return UploadKind(
        f"siorf.api.routers.{name}", f"siorf.api.services.{name}_service",
        f"get_{name}_service", f"{name}_service", bytes_arg, f"{name}_scans",
    )


UPLOAD_KINDS: Dict[str, UploadKind] = {
    "sast": _upload("sast", "zip_bytes"),
    "sca": _upload("sca", "file_bytes"),
    "secrets": _upload("secrets", "zip_bytes"),
    "cspm": _upload("cspm", "data"),
}


class UploadScanHandler(Handler):
    """Calls a router's _run_scan_background with the stored upload."""

    def __init__(self, kind: str):
        self.spec = UPLOAD_KINDS[kind]

    async def _service(self) -> Any:
        return await getattr(importlib.import_module(self.spec.service), self.spec.getter)()

    async def run(self, row: Dict[str, Any]) -> None:
        service = await self._service()
        if not await service.get_scan(row["ref_id"]):
            return  # deleted while queued
        if row.get("payload_blob") is None:
            raise RuntimeError("queued upload is no longer available")
        kwargs = json.loads(row["payload"])
        kwargs[self.spec.bytes_arg] = bytes(row["payload_blob"])
        kwargs[self.spec.service_arg] = service
        await service.update_scan_status(row["ref_id"], "running", {"stage": "starting", "progress": 0.0})
        await importlib.import_module(self.spec.router)._run_scan_background(**kwargs)

    async def on_stopped(self, row: Dict[str, Any], status: str, reason: str) -> None:
        service = await self._service()
        record = await service.get_scan(row["ref_id"])
        if not record or record.get("status") != "running":
            return  # finished or deleted: nothing to correct
        state = "running" if status in ("queued", "paused") else "failed"
        await service.update_scan_status(row["ref_id"], state, {"stage": status, "error": reason})

    async def touch(self, ref_id: str) -> None:
        service = await self._service()
        await service._ensure_table_exists()
        await service.db.execute(
            f"UPDATE {self.spec.table} SET updated_at = ? WHERE scan_id = ? AND status = 'running'",
            (time.time(), ref_id),
        )
