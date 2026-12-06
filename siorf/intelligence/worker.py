"""Background consumer for the Intelligence Core outbox. Delivers pending `ic_events` to the registered handlers (risk
recalculation today) every `interval` seconds. Handlers are idempotent (at-least-once delivery); failures back off and
dead-letter inside `dispatch_events`. Start/stop follow the pattern of the other loops in server.py lifespan."""
from __future__ import annotations

import asyncio
import time
from typing import Any, Dict, Optional

from siorf.intelligence.service import IntelligenceService
from siorf.intelligence.telemetry import TELEMETRY
from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)


def default_handlers(svc: IntelligenceService) -> Dict[str, Any]:
    return {"finding.created": svc.on_risk_event, "finding.updated": svc.on_risk_event, "asset.updated": svc.on_risk_event}


class IntelligenceEventLoop:
    def __init__(self, db: Any, config: Optional[Dict[str, Any]] = None):
        cfg = config or {}
        self.interval = max(1.0, float(cfg.get("interval_seconds", 15)))
        self.batch = max(1, min(int(cfg.get("batch_size", 200)), 1000))
        self.service = IntelligenceService(db)
        self._task: Optional[asyncio.Task] = None
        self.state: Dict[str, Any] = {"running": False, "last_run_at": None, "last_result": None, "last_error": None, "runs": 0}

    async def run_once(self) -> Dict[str, int]:
        with TELEMETRY.timed("events.dispatch"):
            res = await self.service.dispatch_events(default_handlers(self.service), limit=self.batch)
        for k, v in res.items():
            if v:
                TELEMETRY.incr(f"events.{k}", v)
        self.state.update(last_run_at=time.time(), last_result=res, last_error=None, runs=self.state["runs"] + 1)
        return res

    async def _loop(self) -> None:
        self.state["running"] = True
        while True:
            try:
                await self.run_once()
            except asyncio.CancelledError:
                raise
            except Exception as exc:                          # recorded and exposed on the operations endpoint, never silent
                self.state["last_error"] = f"{type(exc).__name__}: {exc}"[:300]
                TELEMETRY.incr("events.loop_errors")
                logger.warning("Intelligence event loop error: %s", exc)
            await asyncio.sleep(self.interval)

    def start(self) -> bool:
        if self._task and not self._task.done():
            return False
        self._task = asyncio.create_task(self._loop())
        return True

    async def stop(self) -> None:
        if self._task:
            self._task.cancel()
            try:
                await self._task
            except (asyncio.CancelledError, Exception):
                pass
        self.state["running"] = False


_loop: Optional[IntelligenceEventLoop] = None


def get_loop() -> Optional[IntelligenceEventLoop]:
    return _loop


async def start_event_loop(db: Any, config: Optional[Dict[str, Any]] = None) -> bool:
    global _loop
    if _loop is None:
        _loop = IntelligenceEventLoop(db, config)
    return _loop.start()


async def stop_event_loop() -> None:
    if _loop:
        await _loop.stop()
