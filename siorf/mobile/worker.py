"""
Entry point of the parser process: `python -m siorf.mobile.worker <folder>`.
Started only by siorf/mobile/process.py, which writes the folder's contents.

On Linux the process limits its own address space and CPU time. Windows has no
`resource` module: there the parent's hard timeout is the only limit besides the
byte budget.
"""

from __future__ import annotations

import importlib
import json
import os
import signal
import sys
import time
from pathlib import Path
from typing import Any, Dict

from siorf.android_intel.safezip import SCAN_DEADLINE
from siorf.mobile.limits import ParserError, ScanBudget, ScanDeadlineExceeded
from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)

# Slack beyond the scan timeout before the process ends itself, for the case
# where the parent died and cannot kill it.
_ORPHAN_GRACE_SECONDS = 60


def limit_resources(memory_bytes: int, timeout_seconds: float) -> bool:
    """Apply OS limits to this process. False if the memory limit is not in force."""
    try:
        import resource
    except ImportError:
        return False

    def lower(kind: int, value: int) -> None:
        hard = resource.getrlimit(kind)[1]
        if hard != resource.RLIM_INFINITY:
            value = min(value, hard)
        resource.setrlimit(kind, (value, value))

    seconds = int(timeout_seconds) + _ORPHAN_GRACE_SECONDS
    signal.alarm(seconds)
    try:
        lower(resource.RLIMIT_CORE, 0)
        used = resource.getrusage(resource.RUSAGE_SELF)
        lower(resource.RLIMIT_CPU, int(used.ru_utime + used.ru_stime) + seconds)
        # RLIMIT_AS counts address space, so allow for what imports already mapped.
        mapped = int(Path("/proc/self/statm").read_text().split()[0]) * resource.getpagesize()
        lower(resource.RLIMIT_AS, mapped + memory_bytes)
    except (OSError, ValueError) as exc:
        logger.warning("Parser process memory limit not applied: %s", exc)
        return False
    return True


def main(folder: str) -> None:
    work = Path(folder)
    spec = json.loads((work / "job.json").read_text(encoding="utf-8"))
    module_name, function_name = spec["job"].split(":")
    job = getattr(importlib.import_module(module_name), function_name)
    data = (work / "input.bin").read_bytes()
    limit_resources(spec["memory_bytes"], spec["timeout_seconds"])
    (work / "ready").touch()

    budget = ScanBudget(
        spec["max_inflated_bytes"], spec["max_entry_bytes"],
        deadline=time.monotonic() + spec["timeout_seconds"],
    )
    SCAN_DEADLINE.set(budget.deadline)
    outcome: Dict[str, Any]
    try:
        result = job(data, budget)
        outcome = {"ok": result, "byte_limit_hit": budget.byte_limit_hit}
        encoded = json.dumps(outcome, default=str)
    except ScanDeadlineExceeded as exc:
        encoded = json.dumps({"error": "deadline", "message": str(exc)})
    except ParserError as exc:
        encoded = json.dumps({"error": "parser", "message": str(exc), "stages": exc.stages}, default=str)
    except MemoryError:
        data = outcome = result = None  # release before allocating the reply
        encoded = json.dumps({"error": "memory", "message": "out of memory"})
    except Exception as exc:  # noqa: BLE001 - reported to the parent
        logger.error("Parser job %s failed: %s", spec["job"], exc, exc_info=True)
        encoded = json.dumps({"error": "crash", "message": f"{type(exc).__name__}: {exc}"[:2000]})
    partial = work / "result.json.tmp"
    partial.write_text(encoded, encoding="utf-8")
    os.replace(partial, work / "result.json")


if __name__ == "__main__":
    main(sys.argv[1])
