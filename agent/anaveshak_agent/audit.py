"""Agent audit log: an append-only local JSON-lines file (size-bounded rotation, owner-only) plus a bounded queue of events shipped to the control plane on the next sync. Secrets are never
written: values under key names that look like credentials are replaced."""
from __future__ import annotations

import json
import os
import re
import threading
import time
from typing import Any, Dict, List

SECRET_KEY = re.compile(r"(pass(word)?|secret|token|private|credential|api[_-]?key|authorization)", re.I)
MAX_FILE = 1_000_000
KEEP = 3


def scrub(o: Any, depth: int = 0) -> Any:
    if depth > 4:
        return "[truncated]"
    if isinstance(o, dict):
        return {str(k)[:60]: ("[redacted]" if SECRET_KEY.search(str(k)) else scrub(v, depth + 1)) for k, v in list(o.items())[:30]}
    if isinstance(o, list):
        return [scrub(x, depth + 1) for x in o[:30]]
    if isinstance(o, str):
        return o[:300]
    return o


class AgentAuditLogger:
    def __init__(self, directory: str, clock=time.time):
        self.path = os.path.join(directory, "audit.log")
        self.clock = clock
        self.pending: List[Dict[str, Any]] = []
        self._lock = threading.Lock()

    def _rotate(self) -> None:
        if os.path.exists(self.path) and os.path.getsize(self.path) > MAX_FILE:
            for i in range(KEEP - 1, 0, -1):
                if os.path.exists(f"{self.path}.{i}"):
                    os.replace(f"{self.path}.{i}", f"{self.path}.{i + 1}")
            os.replace(self.path, f"{self.path}.1")

    def emit(self, event: str, detail: Any = None) -> None:
        rec = {"at": self.clock(), "event": event[:48], "detail": scrub(detail) if not isinstance(detail, str) else detail[:300]}
        with self._lock:
            self._rotate()
            fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            with os.fdopen(fd, "a", encoding="utf-8") as f:
                f.write(json.dumps(rec, sort_keys=True) + "\n")
            self.pending.append({"event": rec["event"], "detail": json.dumps(rec["detail"], default=str)[:300] if not isinstance(rec["detail"], str) else rec["detail"], "at": rec["at"]})
            del self.pending[:-200]

    def drain(self, n: int = 20) -> List[Dict[str, Any]]:
        with self._lock:
            out, self.pending = self.pending[:n], self.pending[n:]
            return out

    def requeue(self, events: List[Dict[str, Any]]) -> None:
        with self._lock:
            self.pending = (events + self.pending)[:200]
