"""
Process wiring: which queue this process uses and what it runs.

Environment:
  SIORF_QUEUE_ENABLED          default true; false restores in-process tasks
  SIORF_QUEUE_EMBEDDED_WORKER  default true; false when separate workers run
  SIORF_QUEUE_CONCURRENCY      jobs per process (default: max_concurrent, else 8)
  SIORF_QUEUE_LEASE_SECONDS    default 120
  SIORF_QUEUE_MAX_ATTEMPTS     default 2 (first run plus one re-run)
"""

import asyncio
import os
import socket
import uuid
from typing import Any, Awaitable, Callable, Dict, Optional

from siorf.utils.logger import Logger

from .handlers import UPLOAD_KINDS, UploadScanHandler, WebScanHandler
from .jobs import REPLAY_SAFE, build_handlers
from .leader import Singletons
from .store import DurableQueue

logger = Logger.get_logger(__name__)

_queue: Optional[DurableQueue] = None
_worker: Optional[Any] = None
_singletons: Optional[Singletons] = None
_services: list = []  # live-update relay and OOB status sharing (PostgreSQL)


def flag(name: str, default: bool = True) -> bool:
    return os.getenv(name, "true" if default else "false").strip().lower() not in ("0", "false", "no", "off")


def get_queue() -> Optional[DurableQueue]:
    return _queue


def process_id() -> str:
    return f"{socket.gethostname()}-{os.getpid()}-{uuid.uuid4().hex[:6]}"


async def attach(orchestrator: Any) -> DurableQueue:
    """Route this process' scan starts and controls through the queue."""
    global _queue
    queue = DurableQueue(
        orchestrator.storage,
        lease_seconds=float(os.getenv("SIORF_QUEUE_LEASE_SECONDS", "120")),
        max_attempts=int(os.getenv("SIORF_QUEUE_MAX_ATTEMPTS", "2")),
    )
    await orchestrator.storage.connect()
    await queue.ensure_schema()
    orchestrator.durable_queue = queue
    _queue = queue
    return queue


def build_worker(orchestrator: Any, queue: DurableQueue, worker_id: str) -> Any:
    from .worker import QueueWorker

    handlers: Dict[str, Any] = {"web_scan": WebScanHandler(orchestrator)}
    handlers.update({kind: UploadScanHandler(kind) for kind in UPLOAD_KINDS})
    handlers.update(build_handlers(orchestrator))
    configured = os.getenv("SIORF_QUEUE_CONCURRENCY")
    concurrency = int(configured) if configured else (orchestrator._max_concurrent_scans() or 8)
    heartbeat = min(5.0, queue.lease_seconds / 4.0)
    return QueueWorker(queue, handlers, concurrency=concurrency, worker_id=worker_id,
                       heartbeat_seconds=heartbeat)


async def start_worker_services(orchestrator: Any, queue: DurableQueue) -> None:
    """Share live WebSocket updates and the OOB listener state between processes."""
    if not queue.postgres:
        return  # SQLite is single node: one process, nothing to share
    from siorf.api.websocket.connection_manager import get_connection_manager

    from .live import LiveRelay, OOBStatusShare

    manager = getattr(orchestrator, "connection_manager", None) or get_connection_manager()
    for service in (LiveRelay(queue.db, manager, process_id()), OOBStatusShare(queue.db)):
        try:
            await service.start()
            _services.append(service)
        except Exception as exc:  # noqa: BLE001
            logger.error(f"{type(service).__name__} did not start: {exc}", exc_info=True)


async def start_for_api(orchestrator: Any) -> None:
    """API startup: attach the queue, start the embedded worker and leader lease."""
    global _worker, _singletons, _queue
    owner = process_id()
    if orchestrator is not None and flag("SIORF_QUEUE_ENABLED"):
        try:
            queue = await attach(orchestrator)
            await orchestrator._ensure_storage()  # recover dead jobs at startup
            await start_worker_services(orchestrator, queue)
            if flag("SIORF_QUEUE_EMBEDDED_WORKER"):
                _worker = build_worker(orchestrator, queue, owner)
                _worker.start()
                logger.info("Embedded scan worker started")
        except Exception as exc:  # noqa: BLE001
            logger.error(f"Durable queue unavailable, scans run in-process: {exc}", exc_info=True)
            orchestrator.durable_queue = None
            _queue = None
    _singletons = Singletons(_queue, owner)
    await _singletons.start()


async def run_once_per_cluster(name: str, start: Callable[[], Any], stop: Callable[[], Any]) -> None:
    """Start a maintenance loop only in the leader process."""
    if _singletons is None:
        result = start()
        if asyncio.iscoroutine(result):
            await result
        return
    await _singletons.add(name, start, stop)


async def shutdown() -> None:
    global _worker, _singletons, _queue
    if _worker is not None:
        await _worker.stop()
        _worker = None
    if _singletons is not None:
        await _singletons.shutdown()
        _singletons = None
    while _services:
        await _services.pop().stop()
    _queue = None


async def launch(
    kind: str, ref_id: str, local: Callable[[], Awaitable[None]], payload: Dict[str, Any], *,
    blob: Optional[bytes] = None, replay_safe: Optional[bool] = None, owner_id: Optional[str] = None,
    spawn: Callable[[Any], Any] = asyncio.create_task,
) -> Optional[Any]:
    """Queue a job (see durable_queue.jobs), or run ``local()`` in this process when there
    is no queue. Returns the in-process task, if one was started."""
    queue = get_queue()
    if queue is None:
        return spawn(local())
    await queue.enqueue(
        kind, ref_id, payload, blob,
        replay_safe=kind in REPLAY_SAFE if replay_safe is None else replay_safe, owner_id=owner_id)
    return None


async def launch_upload_scan(
    kind: str, runner: Callable[..., Awaitable[None]], kwargs: Dict[str, Any],
    spawn: Callable[[Any], Any] = asyncio.create_task,
) -> None:
    """Queue an upload scan, or run it as an in-process task when there is no queue."""
    queue = get_queue()
    if queue is None:
        spawn(runner(**kwargs))
        return
    spec = UPLOAD_KINDS[kind]
    payload = {k: v for k, v in kwargs.items() if k not in (spec.bytes_arg, spec.service_arg)}
    await queue.enqueue(kind, kwargs["scan_id"], payload, kwargs[spec.bytes_arg])
