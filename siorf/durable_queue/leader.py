"""Run maintenance loops in exactly one process, with failover."""

import asyncio
import inspect
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)


async def _call(function: Callable[[], Any]) -> None:
    result = function()
    if inspect.isawaitable(result):
        await result


class Singletons:
    """Registered (start, stop) pairs run only while this process holds the lease.

    Without a queue (None) there is nothing to coordinate with: everything
    starts immediately, as before.
    """

    def __init__(self, queue: Optional[Any], owner: str, ttl: float = 30.0, name: str = "maintenance"):
        self.queue, self.owner, self.ttl, self.name = queue, owner, float(ttl), name
        self.is_leader = queue is None
        self._items: Dict[str, Tuple[Callable[[], Any], Callable[[], Any]]] = {}
        self._running: List[str] = []
        self._task: Optional[asyncio.Task] = None
        self._renewed_at = 0.0

    async def start(self) -> None:
        if self.queue is not None:
            await self._tick()
            self._task = asyncio.create_task(self._loop())

    async def add(self, name: str, start: Callable[[], Any], stop: Callable[[], Any]) -> None:
        self._items[name] = (start, stop)
        if self.is_leader:
            await self._start(name)

    async def _start(self, name: str) -> None:
        if name in self._running:
            return
        try:
            await _call(self._items[name][0])
            self._running.append(name)
        except Exception as exc:  # noqa: BLE001
            logger.warning(f"{name} failed to start: {exc}")

    async def _stop_all(self) -> None:
        while self._running:
            name = self._running.pop()
            try:
                await _call(self._items[name][1])
            except Exception as exc:  # noqa: BLE001
                logger.debug(f"{name} stop error: {exc}")

    async def _tick(self) -> None:
        try:
            held = await self.queue.acquire_leader(self.name, self.owner, self.ttl)
            if held:
                self._renewed_at = time.monotonic()
        except Exception as exc:  # noqa: BLE001
            logger.warning(f"Leader lease renewal failed: {exc}")
            # Keep leading only while the lease we last wrote is certainly still ours.
            held = self.is_leader and time.monotonic() - self._renewed_at < self.ttl * 0.6
        if held and not self.is_leader:
            self.is_leader = True
            logger.info(f"{self.owner} is now the maintenance leader")
            for name in list(self._items):
                await self._start(name)
        elif not held and self.is_leader:
            self.is_leader = False
            logger.warning(f"{self.owner} lost the maintenance lease")
            await self._stop_all()

    async def _loop(self) -> None:
        while True:
            await asyncio.sleep(self.ttl / 3.0)
            await self._tick()

    async def shutdown(self) -> None:
        if self._task:
            self._task.cancel()
            await asyncio.gather(self._task, return_exceptions=True)
        await self._stop_all()
        if self.queue is not None and self.is_leader:
            try:
                await self.queue.release_leader(self.name, self.owner)
            except Exception as exc:  # noqa: BLE001
                logger.debug(f"Leader lease release failed: {exc}")
        self.is_leader = False
