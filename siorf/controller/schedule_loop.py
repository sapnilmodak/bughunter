"""
Schedule Execution Loop - periodic driver for ScheduleService.execute_due_schedules().

ScheduleService.execute_due_schedules() already exists and is fully
implemented (queries `schedules WHERE active=1 AND next_run<=now`, launches a
scan per due schedule) but nothing in the codebase calls it on a timer - it
is orphaned. This is a sibling loop to ContinuousScanLoop (same
_task/_stopping/start()/stop()/_run() shape) whose only job is to call that
method on a fixed interval. It does not scan targets itself - it delegates
entirely to ScheduleService, which in turn delegates to ScanService.
"""

import asyncio
from typing import Any, Dict, Optional

from siorf.utils.logger import Logger


class ScheduleExecutionLoop:
    """Periodic loop that calls ScheduleService.execute_due_schedules()."""

    def __init__(self, schedule_service: Any, config: Optional[Dict[str, Any]] = None):
        self.schedule_service = schedule_service
        self.config = config or {}
        self.logger = Logger.get_logger(__name__)

        self.enabled: bool = bool(self.config.get("enabled", False))
        self.interval_seconds: float = float(self.config.get("interval_seconds", 60))

        self._task: Optional[asyncio.Task] = None
        self._stopping = asyncio.Event()
        self._last_tick: Optional[float] = None
        self._last_executed_count: int = 0

    def status(self) -> Dict[str, Any]:
        return {
            "enabled": self.enabled,
            "running": bool(self._task and not self._task.done()),
            "interval_seconds": self.interval_seconds,
            "last_tick": self._last_tick,
            "last_executed_count": self._last_executed_count,
        }

    async def _tick(self) -> None:
        import time

        try:
            executed = await self.schedule_service.execute_due_schedules()
            self._last_executed_count = len(executed) if executed else 0
            if executed:
                self.logger.info(f"Schedule loop executed {len(executed)} due schedule(s)")
        except Exception as exc:  # noqa: BLE001
            self.logger.error(f"Schedule loop tick failed: {exc}")
        finally:
            self._last_tick = time.time()

    async def _run(self) -> None:
        self.logger.info(f"Schedule execution loop starting (interval={self.interval_seconds}s)")
        while not self._stopping.is_set():
            await self._tick()
            try:
                await asyncio.wait_for(self._stopping.wait(), timeout=self.interval_seconds)
            except asyncio.TimeoutError:
                pass
        self.logger.info("Schedule execution loop stopped")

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

    async def set_enabled(self, enabled: bool) -> Dict[str, Any]:
        self.enabled = enabled
        if enabled:
            self.start()
        else:
            await self.stop()
        return self.status()
