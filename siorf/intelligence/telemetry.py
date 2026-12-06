"""Structured, in-process telemetry for the Intelligence Core: counters and timings, emitted as structured log lines.

Process-local by design (no external metrics backend exists in this codebase); `snapshot()` is exposed by the operations
endpoint and says so. Values never contain payloads, evidence or secrets: only names, counts and durations."""
from __future__ import annotations

import threading
import time
from contextlib import contextmanager
from typing import Any, Dict

from siorf.utils.logger import Logger

_log = Logger.get_logger("siorf.intelligence.telemetry")


class Telemetry:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.started = time.time()
        self.counters: Dict[str, int] = {}
        self.timings: Dict[str, Dict[str, float]] = {}

    def incr(self, name: str, n: int = 1, **fields: Any) -> None:
        with self._lock:
            self.counters[name] = self.counters.get(name, 0) + n
        _log.info("intelligence.metric", metric=name, delta=n, **fields)

    def observe(self, name: str, seconds: float) -> None:
        with self._lock:
            t = self.timings.setdefault(name, {"count": 0, "total_s": 0.0, "max_s": 0.0})
            t["count"] += 1
            t["total_s"] += seconds
            t["max_s"] = max(t["max_s"], seconds)

    @contextmanager
    def timed(self, name: str, **fields: Any):
        t0 = time.perf_counter()
        try:
            yield
        finally:
            dt = time.perf_counter() - t0
            self.observe(name, dt)
            _log.info("intelligence.timing", op=name, duration_ms=int(dt * 1000), **fields)

    def snapshot(self) -> Dict[str, Any]:
        with self._lock:
            return {"scope": "this process only; resets on restart", "uptime_s": int(time.time() - self.started), "counters": dict(self.counters),
                    "timings": {k: {"count": int(v["count"]), "avg_ms": round(1000 * v["total_s"] / v["count"], 2) if v["count"] else None, "max_ms": round(1000 * v["max_s"], 2)} for k, v in self.timings.items()}}


TELEMETRY = Telemetry()
