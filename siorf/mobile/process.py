"""
Parent side of the parser process: run one job from siorf/mobile/jobs.py in a
child interpreter that is killed on timeout or cancellation.

A plain subprocess (not multiprocessing) so that it also works from daemonic
workers and never re-runs the server's __main__. The child returns JSON, so
nothing it produces is unpickled here.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Callable

from siorf.mobile.limits import ParserError, ScanBudget, ScanDeadlineExceeded

# Interpreter start and imports; the scan timeout begins after them.
STARTUP_TIMEOUT_SECONDS = float(os.getenv("SIORF_MOBILE_PARSER_STARTUP_TIMEOUT", "60"))
# Address space a parser may add on top of what it uses after start-up (Linux).
MEMORY_LIMIT_BYTES = int(os.getenv("SIORF_MOBILE_PARSER_MEMORY_BYTES", str(2 * 1024 * 1024 * 1024)))
_POLL_SECONDS = 0.05


def run_job(
    job: Callable[[bytes, ScanBudget], Any], data: bytes, budget: ScanBudget, timeout_seconds: float,
) -> Any:
    """Blocking. `job` must be a module-level function."""
    with tempfile.TemporaryDirectory(prefix="siorf-mobile-") as folder:
        work = Path(folder)
        (work / "input.bin").write_bytes(data)
        (work / "job.json").write_text(json.dumps({
            "job": f"{job.__module__}:{job.__qualname__}",
            "max_inflated_bytes": budget.max_inflated_bytes,
            "max_entry_bytes": budget.max_entry_bytes,
            "timeout_seconds": timeout_seconds,
            "memory_bytes": MEMORY_LIMIT_BYTES,
        }), encoding="utf-8")
        environment = dict(os.environ, PYTHONPATH=os.pathsep.join(path for path in sys.path if path))
        child = subprocess.Popen(
            [sys.executable, "-m", "siorf.mobile.worker", str(work)],
            env=environment, stdin=subprocess.DEVNULL,
        )
        try:
            _wait(child, work / "ready", budget, timeout_seconds)
        finally:
            if child.poll() is None:
                child.kill()
            child.wait()

        try:
            outcome = json.loads((work / "result.json").read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise ParserError(
                f"The parser process exited with code {child.returncode} without a result "
                "(it may have hit its memory or CPU limit)") from exc

    if "ok" in outcome:
        budget.byte_limit_hit = outcome["byte_limit_hit"]
        return outcome["ok"]
    if outcome["error"] == "deadline":
        raise ScanDeadlineExceeded(outcome["message"])
    if outcome["error"] == "parser":
        raise ParserError(outcome["message"], outcome.get("stages"))
    if outcome["error"] == "memory":
        raise ParserError("The parser exceeded its memory limit")
    raise RuntimeError(f"Parser process failed: {outcome['message']}")


def _wait(child: subprocess.Popen, ready: Path, budget: ScanBudget, timeout_seconds: float) -> None:
    started = False
    deadline = time.monotonic() + STARTUP_TIMEOUT_SECONDS
    while child.poll() is None:
        if budget.cancelled.is_set():
            raise ScanDeadlineExceeded("Scan cancelled")
        if not started and ready.exists():
            started = True
            deadline = time.monotonic() + timeout_seconds
        if time.monotonic() > deadline:
            raise ScanDeadlineExceeded(
                "Scan deadline passed" if started else "The parser process did not start in time")
        budget.cancelled.wait(_POLL_SECONDS)
