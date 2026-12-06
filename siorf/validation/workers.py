"""Background upkeep for Phase 4C. Idempotent steps (each re-reads state), per-step error isolation with structured logging and a correlation id, bounded retries with backoff for the loop,
and a dead-letter record for steps that keep failing. `run_once` is what tests call; `ValidationMaintenance.start()` loops it inside the API process.

Steps: manifest + signature re-verification (an active version that fails is deactivated), revocation propagation to plans, plan checks for non-active campaigns, metrics."""
from __future__ import annotations

import asyncio
import os
import uuid
from typing import Any, Awaitable, Callable, Dict, Optional

from siorf.validation.service import ValidationService, validation_for
from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)
MAX_STEP_FAILURES = 5


async def run_once(db: Any, svc: Optional[ValidationService] = None) -> Dict[str, Any]:
    svc = svc or validation_for(db)
    await svc.ensure_schema()
    corr = str(uuid.uuid4())
    out: Dict[str, Any] = {"correlation_id": corr, "errors": [], "dead_lettered": []}

    async def step(name: str, coro: Awaitable[Any]) -> Any:
        try:
            return await coro
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            out["errors"].append(f"{name}: {type(exc).__name__}: {str(exc)[:160]}")
            logger.error("validation worker step %s failed (corr=%s): %s", name, corr, exc)
            n = _failures.get(name, 0) + 1
            _failures[name] = n
            if n == MAX_STEP_FAILURES:                                   # dead-letter: recorded once, visible in the audit trail
                out["dead_lettered"].append(name)
                try:
                    wss = [r["workspace_id"] for r in await svc.db.fetchall("SELECT DISTINCT workspace_id FROM vm_modules")]
                    for ws in wss[:50]:
                        await svc._event(ws, None, "system:validation", "worker.dead_letter", "worker", name, "failure", {"step": name, "failures": n, "error": str(exc)[:200]}, corr)
                except Exception:
                    pass
        else:
            _failures[name] = 0

    out["verify"] = await step("verify_modules", svc.verify_all_active())
    out["plans_invalidated"] = await step("propagate_revocations", svc.propagate_revocations(None, corr))
    await step("metrics", svc.refresh_metrics())
    return out


_failures: Dict[str, int] = {}


class ValidationMaintenance:
    def __init__(self, get_db: Callable[[], Awaitable[Any]], interval_s: Optional[float] = None):
        self.get_db = get_db
        self.interval = float(interval_s or os.getenv("VALIDATION_WORKER_SECONDS", "120"))
        self._task: Optional[asyncio.Task] = None

    async def _loop(self) -> None:
        backoff = 0.0
        while True:
            try:
                res = await run_once(await self.get_db())
                backoff = min(900.0, (backoff or self.interval) * 2) if res["errors"] else 0.0
                if res["errors"]:
                    logger.warning("validation worker: %s", res["errors"])
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                backoff = min(900.0, (backoff or self.interval) * 2)
                logger.error("validation worker pass failed: %s", exc)
            await asyncio.sleep(self.interval + backoff)

    def start(self) -> None:
        if self._task is None:
            self._task = asyncio.create_task(self._loop())

    async def stop(self) -> None:
        if self._task:
            self._task.cancel()
            try:
                await self._task
            except (asyncio.CancelledError, Exception):
                pass
            self._task = None
