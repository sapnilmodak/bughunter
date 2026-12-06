"""Optional periodic driver for GroupSyncManager.sync().

GroupSyncManager.sync() (siorf/threat_intel/group_sync.py) pulls the official
MITRE ATT&CK group -> technique set; it is pull-only and never touches a target.
By default the catalog is synced on demand only. This loop adds an explicitly
opt-in path for deployments that want the actor catalog to stay current
automatically. Off by default (config "enabled").

Same _task/_stopping/start()/stop() shape as ExploitDBSyncLoop
(siorf/exploitation/exploitdb_sync_loop.py) - the established pattern for
"call one existing operation on a fixed interval."
"""

from __future__ import annotations

import asyncio
import time
from typing import Any, Dict, Optional

from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)


class GroupSyncLoop:
    """Periodic loop that calls GroupSyncManager.sync() on an interval."""

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.enabled: bool = bool(self.config.get("enabled", False))
        self.interval_seconds: float = float(self.config.get("interval_seconds", 604800))  # weekly
        self._task: Optional[asyncio.Task] = None
        self._stopping = asyncio.Event()
        self._last_tick: Optional[float] = None
        self._last_result: Optional[Dict[str, Any]] = None

    def status(self) -> Dict[str, Any]:
        return {
            "enabled": self.enabled,
            "running": bool(self._task and not self._task.done()),
            "interval_seconds": self.interval_seconds,
            "last_tick": self._last_tick,
            "last_result": self._last_result,
        }

    async def _tick(self) -> None:
        try:
            from siorf.threat_intel.group_sync import GroupSyncManager

            result = await GroupSyncManager(config=self.config).sync()
            self._last_result = result
            logger.info(
                "Scheduled ATT&CK group sync: status=%s groups=%s",
                result.get("status"), result.get("group_count"),
            )
        except Exception as exc:  # noqa: BLE001
            self._last_result = {"error": str(exc)}
            logger.warning(f"Scheduled ATT&CK group sync failed: {exc}")
        finally:
            self._last_tick = time.time()

    async def _run(self) -> None:
        logger.info(f"ATT&CK group scheduled sync loop starting (interval={self.interval_seconds}s)")
        while not self._stopping.is_set():
            await self._tick()
            try:
                await asyncio.wait_for(self._stopping.wait(), timeout=self.interval_seconds)
            except asyncio.TimeoutError:
                pass
        logger.info("ATT&CK group scheduled sync loop stopped")

    def start(self) -> bool:
        if not self.enabled:
            return False
        if self._task and not self._task.done():
            return False
        self._stopping.clear()
        self._task = asyncio.create_task(self._run())
        return True

    async def stop(self) -> None:
        if not self._task:
            return
        self._stopping.set()
        try:
            await self._task
        finally:
            self._task = None


_loop: Optional[GroupSyncLoop] = None


def start_group_sync_loop(config: Optional[Dict[str, Any]] = None) -> Optional[GroupSyncLoop]:
    global _loop
    if _loop is not None and _loop._task and not _loop._task.done():
        return _loop
    _loop = GroupSyncLoop(config=config)
    if _loop.start():
        return _loop
    return None


async def stop_group_sync_loop() -> None:
    global _loop
    if _loop is not None:
        await _loop.stop()
        _loop = None
