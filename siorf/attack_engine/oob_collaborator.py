"""Airgapped out-of-band collaborator.

This does not depend on an internet callback service. It creates local canary
tokens and records observations. Scanners can embed the token in safe
SSRF/XSS probes and later correlate evidence when the token is observed.

Observations can be recorded two ways: manually, by pasting external
DNS/proxy/webhook log text via import_log_text(); or live, via the optional
HTTP/DNS listener pair in siorf/attack_engine/oob_listener.py, which binds
real local ports and calls record_observation() directly the moment a
callback actually arrives (off by default - see oob_listener.py and the
"oob" config block). Both paths write into the same storage file, so every
consumer of observations_for()/record_observation() works unchanged
regardless of which path produced the observation.

Ownership: a canary records the user and workspace that minted it (bound with
oob_owner(), None when the minting code has no identity) and every observation
inherits them. The API decides who may read what; this class is trusted
server-side code. Records without an "owner_user_id" key predate ownership.

The storage file is bounded (SIORF_OOB_STORAGE_MAX_BYTES): when it grows past
the limit the oldest records are dropped. Live listeners go through
record_callback(), which ignores tokens that were never issued.
"""

from __future__ import annotations

import hashlib
import json
import os
import threading
import time
import uuid
from contextlib import contextmanager
from contextvars import ContextVar
from pathlib import Path
from typing import Any, Collection, Dict, Iterator, List, Optional, Tuple

from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)

DEFAULT_STORAGE_PATH = "storage/oob_collaborator.jsonl"
DEFAULT_MAX_STORAGE_BYTES = 20 * 1024 * 1024
MAX_CALLBACKS_PER_TOKEN = 20
MAX_RAW_EVENT_CHARS = 8192
_OWNERSHIP_KEYS = ("scan_id", "owner_user_id", "workspace_id")

_OWNER: ContextVar[Tuple[Optional[str], Optional[str]]] = ContextVar("siorf_oob_owner", default=(None, None))
_LOCK = threading.RLock()


def resolve_oob_storage_path() -> str:
    """The one place that decides where canaries and observations are stored."""
    from siorf.config import get_config

    return str(get_config().get("oob.storage_path") or DEFAULT_STORAGE_PATH)


@contextmanager
def oob_owner(user_id: Optional[str], workspace_id: Optional[str] = None) -> Iterator[None]:
    """Attribute canaries minted in this context (and tasks created inside it).

    Pass only server-verified values: an authenticated user id and a workspace
    that already passed enforce_workspace()."""
    reset = _OWNER.set((str(user_id) if user_id else None, str(workspace_id) if workspace_id else None))
    try:
        yield
    finally:
        _OWNER.reset(reset)


def current_oob_owner() -> Tuple[Optional[str], Optional[str]]:
    """(user id, workspace id) set by the surrounding ``oob_owner`` block."""
    return _OWNER.get()


def _bounded_raw_event(raw_event: Dict[str, Any]) -> Dict[str, Any]:
    text = json.dumps(raw_event, sort_keys=True, default=str)
    if len(text) <= MAX_RAW_EVENT_CHARS:
        return raw_event
    return {"truncated": True, "sample": text[: MAX_RAW_EVENT_CHARS // 2]}


class _TokenIndex:
    """Issued tokens and their observation counts, read incrementally so that an
    unauthenticated callback does not re-parse the whole file."""

    def __init__(self) -> None:
        self.identity: Tuple[int, bytes] = (0, b"")
        self.offset = 0
        self.canaries: Dict[str, Dict[str, Any]] = {}
        self.counts: Dict[str, int] = {}

    def refresh(self, path: Path) -> "_TokenIndex":
        try:
            handle = path.open("rb")
        except FileNotFoundError:
            self.__init__()
            return self
        with handle:
            stat = os.fstat(handle.fileno())
            head = handle.read(256).split(b"\n", 1)[0]
            if stat.st_size < self.offset or (self.offset and (stat.st_ino, head) != self.identity):
                self.__init__()  # compacted or replaced
            self.identity = (stat.st_ino, head)
            handle.seek(self.offset)
            for line in handle:
                if not line.endswith(b"\n"):
                    break  # another writer is mid-line
                self.offset += len(line)
                try:
                    event = json.loads(line.decode("utf-8", errors="ignore"))
                    token = str(event["token"])
                except Exception:
                    continue
                if event.get("type") == "canary":
                    self.canaries.setdefault(token, event)  # first issuer keeps ownership
                elif event.get("type") == "observation":
                    self.counts[token] = self.counts.get(token, 0) + 1
        return self


_INDEXES: Dict[str, _TokenIndex] = {}


class AirgappedCollaborator:
    def __init__(self, storage_path: Optional[str] = None, max_bytes: Optional[int] = None):
        self.storage_path = Path(storage_path or resolve_oob_storage_path())
        self.storage_path.parent.mkdir(parents=True, exist_ok=True)
        self.max_bytes = int(max_bytes or os.getenv("SIORF_OOB_STORAGE_MAX_BYTES") or DEFAULT_MAX_STORAGE_BYTES)

    def create_canary(self, scan_id: str, family: str, endpoint: str) -> Dict[str, Any]:
        token = f"siorf-{family}-{uuid.uuid4().hex[:16]}"
        return self._issue(token, scan_id, family, endpoint)

    def register_canary(self, token: str, scan_id: str, family: str, endpoint: str) -> Dict[str, Any]:
        """Record ownership of a token minted elsewhere (Interactsh). Idempotent."""
        with _LOCK:
            return self.canary_for(token) or self._issue(token, scan_id, family, endpoint)

    def _issue(self, token: str, scan_id: str, family: str, endpoint: str) -> Dict[str, Any]:
        owner_user_id, workspace_id = _OWNER.get()
        canary = {
            "token": token,
            "scan_id": scan_id,
            "family": family,
            "endpoint": endpoint,
            "owner_user_id": owner_user_id,
            "workspace_id": workspace_id,
            "created_at": time.time(),
            "dns_label": f"{token}.oob.local",
            "http_path": f"/__siorf_oob/{token}",
            "header": {"X-SIORF-OOB": token},
        }
        self._append({"type": "canary", **canary})
        return canary

    def canary_for(self, token: str) -> Optional[Dict[str, Any]]:
        with _LOCK:
            return self._index().canaries.get(token)

    def canaries_for_scan(self, scan_id: str) -> List[Dict[str, Any]]:
        with _LOCK:
            return [c for c in self._index().canaries.values() if c.get("scan_id") == scan_id]

    def record_callback(
        self,
        token: str,
        *,
        source: str,
        raw_event: Optional[Dict[str, Any]] = None,
    ) -> Optional[Dict[str, Any]]:
        """record_observation() for untrusted network input: issued tokens only,
        with a per-token limit."""
        with _LOCK:
            index = self._index()
            if token not in index.canaries or index.counts.get(token, 0) >= MAX_CALLBACKS_PER_TOKEN:
                return None
            return self.record_observation(token, source=source, raw_event=raw_event)

    def record_observation(
        self,
        token: str,
        *,
        source: str,
        raw_event: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        raw_event = _bounded_raw_event(raw_event or {})
        event = {
            "type": "observation",
            "token": token,
            "source": source[:200],
            "raw_event": raw_event,
            "observed_at": time.time(),
            "event_id": hashlib.sha256(json.dumps(raw_event, sort_keys=True, default=str).encode()).hexdigest()[:16],
        }
        canary = self.canary_for(token)
        if canary and "owner_user_id" in canary:
            event.update({key: canary.get(key) for key in _OWNERSHIP_KEYS})
        self._append(event)
        return event

    def observations_for(self, token: str) -> List[Dict[str, Any]]:
        observations = []
        # The substring test skips JSON parsing of unrelated lines.
        for event in self._read_events(containing=json.dumps(token)):
            if event.get("type") == "observation" and event.get("token") == token:
                observations.append(event)
        return observations

    def import_log_text(
        self,
        scan_id: str,
        text: str,
        source: str = "manual-log-import",
        allowed_tokens: Optional[Collection[str]] = None,
    ) -> Dict[str, Any]:
        """Match this scan's canaries against log text. allowed_tokens, when
        given, limits matching to the tokens the caller may write to."""
        tokens = {str(c["token"]) for c in self.canaries_for_scan(scan_id)}
        if allowed_tokens is not None:
            tokens &= set(allowed_tokens)
        observed = []
        for token in sorted(t for t in tokens if t and t in text):
            observed.append(self.record_observation(token, source=source, raw_event={"line_match": token}))
        return {"scan_id": scan_id, "tokens_seen": len(observed), "observations": observed}

    def _index(self) -> _TokenIndex:
        return _INDEXES.setdefault(os.path.abspath(self.storage_path), _TokenIndex()).refresh(self.storage_path)

    def _append(self, event: Dict[str, Any]) -> None:
        with _LOCK:
            with self.storage_path.open("a", encoding="utf-8", newline="\n") as handle:
                handle.write(json.dumps(event, sort_keys=True, default=str) + "\n")
            if self.storage_path.stat().st_size > self.max_bytes:
                self._compact()

    def _compact(self) -> None:
        """Keep the newest records that fit in half the size limit."""
        with self.storage_path.open("rb") as handle:
            lines = handle.readlines()
        kept: List[bytes] = []
        budget = self.max_bytes // 2
        for line in reversed(lines):
            budget -= len(line)
            if budget < 0:
                break
            kept.append(line)
        temp = self.storage_path.with_name(f"{self.storage_path.name}.{uuid.uuid4().hex[:8]}.tmp")
        try:
            temp.write_bytes(b"".join(reversed(kept)))
            os.replace(temp, self.storage_path)
        except OSError as exc:  # e.g. Windows: file held open elsewhere; retried on the next append
            logger.warning(f"OOB storage compaction failed: {exc}")
            temp.unlink(missing_ok=True)
            return
        _INDEXES.pop(os.path.abspath(self.storage_path), None)

    def _read_events(self, containing: str = "") -> List[Dict[str, Any]]:
        if not self.storage_path.exists():
            return []
        out = []
        with _LOCK, self.storage_path.open("r", encoding="utf-8", errors="ignore") as handle:
            for line in handle:
                if containing not in line:
                    continue
                try:
                    out.append(json.loads(line))
                except Exception:
                    continue
        return out
