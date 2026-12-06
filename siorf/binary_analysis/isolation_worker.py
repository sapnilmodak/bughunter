"""
Entry point of the analysis process:
`python -m siorf.binary_analysis.isolation_worker <folder>`. Started only by
siorf/binary_analysis/isolation.py, which writes the folder's contents.

On Linux the process limits its own address space and CPU time. Windows has no
`resource` module: there the parent's hard timeout is the only limit.
"""

from __future__ import annotations

import asyncio
import importlib
import json
import os
import signal
import sys
from pathlib import Path
from typing import Any, Dict, Optional

from siorf.binary_analysis.exceptions import BinaryParseError
from siorf.binary_analysis.isolation import encode
from siorf.mobile.worker import limit_resources
from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)

_POLL_SECONDS = 0.05


class _Checkpoints:
    """The progress callback handed to a job. Each call returns only once the
    parent has run the real callback."""

    def __init__(self, work: Path, token: str, partial: bool) -> None:
        self._work = work
        self._token = token
        self._sequence = 0
        self._lock = asyncio.Lock()
        if partial:
            self._save_partial = self._partial

    async def __call__(self, stage: str, progress: float) -> None:
        await self._send({"kind": "progress", "stage": stage, "progress": progress})

    async def _partial(self, data: Dict[str, Any]) -> None:
        await self._send({"kind": "partial", "data": data})

    async def _send(self, event: Dict[str, Any]) -> None:
        async with self._lock:
            encoded = encode(event, self._token)
            ack = self._work / f"ack-{self._sequence}"
            _publish(self._work / f"event-{self._sequence}.json", encoded)
            self._sequence += 1
            # A paused analysis may be held here for any length of time, so the
            # orphan alarm is suspended and the parent is watched instead.
            alarm = getattr(signal, "alarm", None)
            remaining = alarm(0) if alarm else 0
            parent = os.getppid()
            while not ack.exists():
                if os.getppid() != parent:
                    os._exit(1)
                await asyncio.sleep(_POLL_SECONDS)
            if remaining:
                alarm(remaining)
            ack.unlink()


def _publish(path: Path, text: str) -> None:
    partial = path.with_name(path.name + ".tmp")
    partial.write_text(text, encoding="utf-8")
    os.replace(partial, path)


def _caused_by_memory(error: Optional[BaseException]) -> bool:
    for _ in range(10):
        if error is None:
            return False
        if isinstance(error, MemoryError):
            return True
        error = error.__cause__ or error.__context__
    return False


def main(folder: str) -> None:
    work = Path(folder)
    spec = json.loads((work / "job.json").read_text(encoding="utf-8"))
    module_name, function_name = spec["job"].split(":")
    job = getattr(importlib.import_module(module_name), function_name)
    limit_resources(spec["memory_bytes"], spec["timeout_seconds"])
    (work / "ready").touch()

    async def run() -> Any:
        checkpoints = _Checkpoints(work, spec["token"], spec["partial"]) if spec["progress"] else None
        return await job(spec["params"], checkpoints)

    try:
        encoded = encode({"ok": asyncio.run(run())}, spec["token"])
    except Exception as exc:  # noqa: BLE001 - reported to the parent
        if _caused_by_memory(exc):
            exc.__traceback__ = exc.__cause__ = exc.__context__ = None  # release before replying
            encoded = json.dumps({"error": "memory", "message": "out of memory"})
        else:
            logger.error("Analysis job %s failed: %s", spec["job"], exc, exc_info=True)
            if isinstance(exc, BinaryParseError):
                kind, message = "parse", str(exc)
            elif isinstance(exc, ValueError):
                kind, message = "value", str(exc)
            else:
                kind, message = "crash", f"{type(exc).__name__}: {exc}"
            encoded = json.dumps({"error": kind, "message": message[:2000]})
    _publish(work / "result.json", encoded)


if __name__ == "__main__":
    main(sys.argv[1])
