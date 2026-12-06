"""
Resource limits for analyzing uploaded packages: a byte budget and deadline per
scan, and a process-wide limit on scans that parse at the same time.

Parsing runs in a child process (siorf/mobile/process.py) that is killed on
timeout or cancellation. The deadline is also checked before every archive entry
is read, and a scan keeps its slot until its process has actually ended.
"""

from __future__ import annotations

import asyncio
import os
import threading
import time
import zipfile
from typing import Any, Awaitable, Callable, Dict, List, Optional

from siorf.android_intel.safezip import ArchiveError, read_bounded
from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)

MAX_ENTRY_BYTES = 128 * 1024 * 1024
# Cumulative over one scan, counting repeated reads of the same entry.
MAX_INFLATED_BYTES = 1024 * 1024 * 1024
DEFAULT_TIMEOUT_SECONDS = 300.0
MAX_CONCURRENT_SCANS = max(1, int(os.getenv("SIORF_MOBILE_MAX_CONCURRENT_SCANS", "2")))
_QUEUE_POLL_SECONDS = 0.05
_QUEUE_HEARTBEAT_SECONDS = 30.0
_MAX_NOTES = 20

_slots = threading.BoundedSemaphore(MAX_CONCURRENT_SCANS)


class ScanDeadlineExceeded(asyncio.TimeoutError):
    """The scan ran out of time."""


class ParserError(ValueError):
    """The package could not be parsed. Carries what each stage did."""

    def __init__(self, message: str, stages: Optional[List[Dict[str, Any]]] = None) -> None:
        super().__init__(message)
        self.stages = stages or []


class ScanBudget:
    def __init__(
        self, max_inflated_bytes: int = MAX_INFLATED_BYTES,
        max_entry_bytes: int = MAX_ENTRY_BYTES, deadline: Optional[float] = None,
    ) -> None:
        self.max_inflated_bytes = max_inflated_bytes
        self.max_entry_bytes = max_entry_bytes
        self.deadline = deadline
        self.inflated_bytes = 0
        self.expired = False
        self.byte_limit_hit = False
        self.skipped: List[str] = []
        self.cancelled = threading.Event()

    def cancel(self) -> None:
        self.deadline = float("-inf")
        self.cancelled.set()

    def check_deadline(self) -> None:
        if self.expired or (self.deadline is not None and time.monotonic() > self.deadline):
            self.expired = True
            raise ScanDeadlineExceeded("Scan deadline passed")

    def read(
        self, archive: zipfile.ZipFile, name: str, max_entry_bytes: Optional[int] = None,
    ) -> Optional[bytes]:
        """The entry's bytes, or None (with a note) if it is absent, unreadable
        or over a limit."""
        self.check_deadline()
        try:
            info = archive.getinfo(name)
        except KeyError:
            return None
        limit = min(self.max_entry_bytes, max_entry_bytes or self.max_entry_bytes)
        if info.file_size > limit:
            return self._skip(name, f"is {info.file_size} bytes (per-entry byte limit {limit})")
        if info.file_size > self.max_inflated_bytes - self.inflated_bytes:
            self.byte_limit_hit = True
            return self._skip(name, f"would exceed the per-scan byte limit of {self.max_inflated_bytes}")
        # Charged before reading, so entries that fail part-way still count.
        self.inflated_bytes += info.file_size
        try:
            return read_bounded(archive, info, limit)
        except ArchiveError as exc:
            return self._skip(name, str(exc))

    def _skip(self, name: str, reason: str) -> None:
        note = f"{name[:300]}: {reason[:300]}"
        if note not in self.skipped and len(self.skipped) < _MAX_NOTES:
            self.skipped.append(note)
            logger.warning("Archive entry not read: %s", note)
        return None


async def run_in_scan_slot(
    job: Callable[[bytes, ScanBudget], Any], data: bytes, budget: ScanBudget, timeout_seconds: float,
    while_queued: Optional[Callable[[], Awaitable[Any]]] = None,
) -> Any:
    """Run `job(data, budget)` in a parser process once a scan slot is free. The
    timeout starts when parsing does, not while the scan waits or the process
    starts."""
    from siorf.mobile import process  # process imports this module

    slots = _slots
    beat = time.monotonic()
    while not slots.acquire(blocking=False):
        if while_queued and time.monotonic() - beat >= _QUEUE_HEARTBEAT_SECONDS:
            beat = time.monotonic()
            await while_queued()
        await asyncio.sleep(_QUEUE_POLL_SECONDS)

    def supervise() -> Any:
        try:
            return process.run_job(job, data, budget, timeout_seconds)
        finally:
            slots.release()

    try:
        future = asyncio.get_running_loop().run_in_executor(None, supervise)
    except BaseException:
        slots.release()
        raise
    # Retrieve the exception of an abandoned thread so asyncio does not report it.
    future.add_done_callback(lambda done: done.cancelled() or done.exception())
    try:
        # Shielded: cancelling must not stop a queued thread from releasing its slot.
        return await asyncio.shield(future)
    except asyncio.CancelledError:
        budget.cancel()  # the supervising thread kills the process
        raise
