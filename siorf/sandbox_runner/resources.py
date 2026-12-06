"""CPU and memory this process may really use (cgroup limits, not the host's totals)."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Optional


def _read(path: str) -> str:
    try:
        return Path(path).read_text(encoding="ascii").strip()
    except OSError:
        return ""


def memory_limit_mb() -> Optional[int]:
    """The cgroup memory limit, else physical memory; None when unknown."""
    limit = _read("/sys/fs/cgroup/memory.max")
    if limit.isdigit():
        return int(limit) // (1024 * 1024)
    for line in _read("/proc/meminfo").splitlines():
        if line.startswith("MemTotal:"):
            return int(line.split()[1]) // 1024
    return None


def cpu_limit() -> int:
    quota = _read("/sys/fs/cgroup/cpu.max").split()
    count = len(os.sched_getaffinity(0)) if hasattr(os, "sched_getaffinity") else (os.cpu_count() or 1)
    if len(quota) == 2 and quota[0].isdigit() and quota[1].isdigit():
        count = min(count, max(1, int(quota[0]) // int(quota[1])))
    return max(1, count)


def codeql_ram_mb(override: Optional[str] = None) -> int:
    """``--ram`` for CodeQL: half of the memory limit (extractors, compilers and tmpfs need the rest)."""
    if override and override.strip().isdigit() and int(override) > 0:
        return int(override)
    limit = memory_limit_mb()
    if limit is None:
        return 2048
    return max(1024, min(limit // 2, 6144))


def codeql_threads(configured: object = 0) -> int:
    """``--threads``: the configured number, else the usable CPUs capped at 4 (memory grows per thread)."""
    try:
        value = int(str(configured))
    except ValueError:
        value = 0
    return value if value > 0 else min(cpu_limit(), 4)
