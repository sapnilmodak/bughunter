"""
Mutation session tracking: de-duplication, hard bounds and generation rate.

Used by the mutation corpus workbench (siorf/attack_engine/advanced_fuzzer.py). Despite the
historical file name nothing here is unlimited: every limit is clamped to a hard server cap, and
this module generates and sends no traffic of any kind.
"""

import hashlib
import time
from collections import OrderedDict
from typing import Any, Callable, Dict, Iterable, List, Optional

# Hard server caps. A caller may ask for less, never for more.
HARD_MAX_UNIQUE = 2000             # accepted mutations per session
HARD_MAX_ATTEMPTS = 50_000         # candidates examined per session (duplicates included)
HARD_MAX_SECONDS = 5.0             # wall clock per session
HARD_MAX_ITEM_BYTES = 4096         # one mutation
HARD_MAX_TOTAL_BYTES = 2_000_000   # all accepted mutations of one session
HARD_MAX_TRACKED = 50_000          # digests remembered for de-duplication


def _clamp(value: Optional[float], hard: float) -> float:
    if value is None:
        return hard
    if value <= 0:
        raise ValueError("limits must be positive")
    return min(value, hard)


class MutationSession:
    """One bounded generation run.

    De-duplication remembers SHA-256 digests in insertion order. When the window is full the
    oldest digest is evicted first (FIFO); `evicted` counts that, and while it is zero the
    de-duplication is exact.
    """

    def __init__(
        self,
        max_unique: Optional[int] = None,
        max_attempts: Optional[int] = None,
        max_seconds: Optional[float] = None,
        max_item_bytes: Optional[int] = None,
        max_total_bytes: Optional[int] = None,
        dedupe_window: Optional[int] = None,
        clock: Callable[[], float] = time.monotonic,
    ):
        self.max_unique = int(_clamp(max_unique, HARD_MAX_UNIQUE))
        self.max_attempts = int(_clamp(max_attempts, HARD_MAX_ATTEMPTS))
        self.max_seconds = float(_clamp(max_seconds, HARD_MAX_SECONDS))
        self.max_item_bytes = int(_clamp(max_item_bytes, HARD_MAX_ITEM_BYTES))
        self.max_total_bytes = int(_clamp(max_total_bytes, HARD_MAX_TOTAL_BYTES))
        self.dedupe_window = int(_clamp(dedupe_window, HARD_MAX_TRACKED))
        self._clock = clock
        self._digests: "OrderedDict[str, None]" = OrderedDict()
        self.accepted = 0
        self.attempts = 0
        self.duplicates = 0
        self.oversize = 0
        self.evicted = 0
        self.total_bytes = 0
        self.stop_reason: Optional[str] = None
        self._started: Optional[float] = None
        self._elapsed = 0.0

    @staticmethod
    def digest(data: bytes) -> str:
        return hashlib.sha256(data).hexdigest()

    def remember(self, digest: str) -> None:
        """Mark a digest as already known (e.g. already stored in the corpus)."""
        if digest in self._digests:
            return
        self._digests[digest] = None
        while len(self._digests) > self.dedupe_window:
            self._digests.popitem(last=False)
            self.evicted += 1

    def is_known(self, digest: str) -> bool:
        return digest in self._digests

    def offer(self, data: bytes) -> str:
        """Returns 'accepted', 'duplicate', 'too_large' or 'stopped'."""
        if self._started is None:
            self._started = self._clock()
        if self.stop_reason:
            return "stopped"
        self.attempts += 1
        digest = self.digest(data)
        if not data or len(data) > self.max_item_bytes:
            self.oversize += 1
            outcome = "too_large"
        elif digest in self._digests:
            self.duplicates += 1
            outcome = "duplicate"
        elif self.total_bytes + len(data) > self.max_total_bytes:
            self.stop_reason = "max_total_bytes"
            outcome = "stopped"
        else:
            self.remember(digest)
            self.accepted += 1
            self.total_bytes += len(data)
            outcome = "accepted"
        self._elapsed = self._clock() - self._started
        if not self.stop_reason:
            if self.accepted >= self.max_unique:
                self.stop_reason = "max_unique"
            elif self.attempts >= self.max_attempts:
                self.stop_reason = "max_attempts"
            elif self._elapsed >= self.max_seconds:
                self.stop_reason = "max_seconds"
        return outcome

    def run(self, candidates: Iterable[Any]) -> List[Any]:
        """Consume candidates until a bound is hit. Items are bytes, or tuples whose first element is bytes."""
        accepted: List[Any] = []
        self._started = self._clock()
        for candidate in candidates:
            data = candidate[0] if isinstance(candidate, tuple) else candidate
            if self.offer(data) == "accepted":
                accepted.append(candidate)
            if self.stop_reason:
                break
        if not self.stop_reason:
            self.stop_reason = "exhausted"
        self._elapsed = self._clock() - self._started
        return accepted

    def generation_rate(self) -> Optional[float]:
        """Accepted mutations per second of this session, or None if no time was measurable."""
        if self._elapsed <= 0:
            return None
        return self.accepted / self._elapsed

    def stats(self) -> Dict[str, Any]:
        rate = self.generation_rate()
        return {
            "accepted": self.accepted,
            "attempts": self.attempts,
            "duplicates": self.duplicates,
            "oversize_or_empty": self.oversize,
            "total_bytes": self.total_bytes,
            "elapsed_seconds": round(self._elapsed, 6),
            "mutations_per_second": None if rate is None else round(rate, 2),
            "stop_reason": self.stop_reason,
            "dedupe": {"window": self.dedupe_window, "tracked": len(self._digests), "evicted": self.evicted},
            "limits": {
                "max_unique": self.max_unique,
                "max_attempts": self.max_attempts,
                "max_seconds": self.max_seconds,
                "max_item_bytes": self.max_item_bytes,
                "max_total_bytes": self.max_total_bytes,
            },
        }
