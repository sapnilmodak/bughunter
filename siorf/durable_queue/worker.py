"""
Queue worker.

Standalone:  python -m siorf.durable_queue.worker
The API process runs the same class as its embedded worker.
"""

import asyncio
import signal
from typing import Any, Dict, Optional

from siorf.utils.logger import Logger

from .handlers import Refused

logger = Logger.get_logger(__name__)

INTERRUPTED = (
    "Interrupted: the worker running this job stopped before it finished. It was not run again "
    "because that would repeat its traffic or actions; start it again if you want to."
)


class QueueWorker:
    def __init__(
        self, queue: Any, handlers: Dict[str, Any], concurrency: int = 4,
        worker_id: str = "worker", poll_seconds: float = 1.0, heartbeat_seconds: float = 5.0,
    ):
        self.queue, self.handlers = queue, handlers
        self.concurrency = max(1, concurrency)
        self.worker_id = worker_id
        self.poll_seconds, self.heartbeat_seconds = poll_seconds, heartbeat_seconds
        self._running: Dict[str, asyncio.Task] = {}
        self._loop_task: Optional[asyncio.Task] = None
        self._maintenance_task: Optional[asyncio.Task] = None
        self._stopping = False

    def start(self) -> None:
        self._stopping = False
        self._loop_task = asyncio.create_task(self._loop())
        self._maintenance_task = asyncio.create_task(self._maintain())

    async def _loop(self) -> None:
        while not self._stopping:
            try:
                row = None
                if len(self._running) < self.concurrency:
                    row = await self.queue.claim(self.worker_id, list(self.handlers))
                if row:
                    task = asyncio.create_task(self._supervise(row))
                    self._running[row["queue_id"]] = task
                    task.add_done_callback(
                        lambda _t, key=row["queue_id"]: self._running.pop(key, None)
                    )
                    continue
            except Exception as exc:  # noqa: BLE001
                logger.warning(f"Queue claim failed: {exc}")
            await asyncio.sleep(self.poll_seconds)

    async def _maintain(self) -> None:
        """Requeue expired leases and keep waiting records marked alive."""
        interval = max(self.heartbeat_seconds, min(30.0, self.queue.lease_seconds / 4.0))
        while not self._stopping:
            try:
                await self.maintain_once()
            except Exception as exc:  # noqa: BLE001
                logger.warning(f"Queue maintenance failed: {exc}")
            await asyncio.sleep(interval)

    async def maintain_once(self) -> None:
        for row, status in await self.queue.reap_expired():
            handler = self.handlers.get(row["kind"])
            logger.warning(f"Lease expired for {row['kind']} {row['ref_id']}: now {status}")
            if handler:
                reason = {
                    "queued": "Worker stopped responding; queued to run again",
                    "failed": "Worker stopped responding and no attempts are left",
                    "interrupted": INTERRUPTED,
                }.get(status, f"Scan {status}")
                await self._hook(handler.on_stopped(row, status, reason))
        for item in await self.queue.active_refs():
            handler = self.handlers.get(item["kind"])
            if handler:
                await self._hook(handler.touch(item["ref_id"]))

    async def _hook(self, coroutine: Any) -> None:
        try:
            await coroutine
        except Exception as exc:  # noqa: BLE001
            logger.warning(f"Queue handler hook failed: {exc}")

    async def _supervise(self, row: Dict[str, Any]) -> None:
        """Run one job while renewing its lease and watching the control flag."""
        handler = self.handlers[row["kind"]]
        queue_id, owner = row["queue_id"], row["lease_owner"]
        job = asyncio.create_task(handler.run(row))
        loop = asyncio.get_running_loop()
        renewed = loop.time()
        try:
            while True:
                done, _ = await asyncio.wait({job}, timeout=self.heartbeat_seconds)
                if done:
                    break
                try:
                    control = await self.queue.heartbeat(queue_id, owner)
                    renewed = loop.time()
                    if control == "ok" and not await handler.exists(row):
                        control = "deleted"  # the record was deleted while the job ran
                    await self._hook(handler.touch(row["ref_id"]))
                except Exception as exc:  # noqa: BLE001
                    logger.warning(f"Heartbeat failed for {queue_id}: {exc}")
                    # Without a renewal the lease expires: stop before it does.
                    control = "lost" if loop.time() - renewed > self.queue.lease_seconds * 0.8 else "ok"
                if control == "lost":
                    handler.on_lost(row)
                    await self._abort(job)
                    return
                if control == "deleted":
                    await self._abort(job)
                    await self.queue.finish(queue_id, owner, "cancelled", "record deleted")
                    return
                if control in ("cancel", "pause"):
                    await self._abort(job)
                    await self._apply_control(handler, row, control)
                    return

            error = job.exception()
            control = await self.queue.heartbeat(queue_id, owner)
            if control == "lost":
                handler.on_lost(row)
            elif control == "cancel":
                await self._apply_control(handler, row, control)
            elif error is None:
                await self.queue.finish(queue_id, owner, "done")
            else:
                refused = isinstance(error, Refused)
                reason = str(error) if refused else f"{type(error).__name__}: {error}"
                logger.error(f"Queued {row['kind']} {row['ref_id']} failed: {reason}")
                if not refused and row["replay_safe"] and row["attempts"] < row["max_attempts"]:
                    await self._hook(handler.on_stopped(row, "queued", reason))
                    await self.queue.release(queue_id, owner, delay=5.0 * row["attempts"], error=reason)
                else:
                    await self._hook(handler.on_stopped(row, "failed", reason))
                    await self.queue.finish(queue_id, owner, "failed", reason)
        except asyncio.CancelledError:
            # Graceful shutdown: hand the job back without using up an attempt.
            await self._abort(job)
            if row["replay_safe"]:
                await self._hook(handler.on_stopped(row, "queued", "Worker shut down; queued to run again"))
                await self._hook(self.queue.release(queue_id, owner, refund_attempt=True))
            else:
                await self._hook(handler.on_stopped(row, "interrupted", INTERRUPTED))
                await self._hook(self.queue.finish(queue_id, owner, "interrupted", INTERRUPTED))
        finally:
            handler.on_done(row)

    async def _apply_control(self, handler: Any, row: Dict[str, Any], control: str) -> None:
        queue_id, owner = row["queue_id"], row["lease_owner"]
        if control == "cancel":
            await self._hook(handler.on_stopped(row, "cancelled", "Scan cancelled"))
            await self.queue.finish(queue_id, owner, "cancelled")
            return
        await self._hook(handler.on_stopped(row, "paused", "Scan paused"))
        if not await self.queue.finish_paused(queue_id, owner):
            # Resumed while stopping: run it again.
            await self._hook(handler.on_stopped(row, "queued", "Scan resumed; queued to run again"))
            await self.queue.release(queue_id, owner, refund_attempt=True)

    @staticmethod
    async def _abort(job: asyncio.Task) -> None:
        job.cancel()
        await asyncio.gather(job, return_exceptions=True)

    async def stop(self) -> None:
        self._stopping = True
        for task in (self._loop_task, self._maintenance_task):
            if task:
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)
        running = list(self._running.values())
        for task in running:
            task.cancel()
        await asyncio.gather(*running, return_exceptions=True)


async def _serve() -> None:
    from siorf.config import get_config
    from siorf.controller.orchestrator import Orchestrator
    from siorf.extensions.plugin_manager import PluginManager

    from . import runtime

    config = get_config()
    orchestrator = Orchestrator(config=config.config)
    orchestrator.plugin_manager = PluginManager(config=config.config.get("extensions", {}))
    queue = await runtime.attach(orchestrator)
    await orchestrator._ensure_storage()
    await runtime.start_worker_services(orchestrator, queue)
    if orchestrator.worker_pool:
        await orchestrator.worker_pool.start()
    worker = runtime.build_worker(orchestrator, queue, runtime.process_id())
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for signum in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(signum, stop.set)
        except NotImplementedError:  # Windows
            signal.signal(signum, lambda *_: loop.call_soon_threadsafe(stop.set))
    worker.start()
    logger.info(f"Scan worker {worker.worker_id} running (concurrency {worker.concurrency})")
    await stop.wait()
    logger.info("Scan worker stopping")
    await worker.stop()
    await runtime.shutdown()
    await orchestrator.shutdown()


def main() -> None:
    asyncio.run(_serve())


if __name__ == "__main__":
    main()
