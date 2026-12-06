"""Safe local state persistence: one JSON document per name, written atomically (temp file in the same directory, fsync, rename) with owner-only permissions. A crash or power loss leaves
either the old or the new document, never a torn one. Corrupt documents are quarantined (renamed) and treated as absent, which fails closed (no policy => no work)."""
from __future__ import annotations

import json
import os
import stat
import tempfile
import threading
import time
from typing import Any, Dict, Optional


class StateStore:
    def __init__(self, directory: str):
        self.dir = os.path.abspath(directory)
        os.makedirs(self.dir, mode=0o700, exist_ok=True)
        try:
            os.chmod(self.dir, 0o700)
        except OSError:
            pass
        self._lock = threading.Lock()

    def path(self, name: str) -> str:
        if not name.replace("_", "").replace("-", "").isalnum():
            raise ValueError("invalid state name")
        return os.path.join(self.dir, f"{name}.json")

    def read(self, name: str, default: Any = None) -> Any:
        p = self.path(name)
        try:
            with open(p, "r", encoding="utf-8") as f:
                return json.load(f)
        except FileNotFoundError:
            return default
        except (ValueError, OSError):
            try:
                os.replace(p, p + f".corrupt-{int(time.time())}")
            except OSError:
                pass
            return default

    def write(self, name: str, data: Any) -> None:
        p = self.path(name)
        with self._lock:
            fd, tmp = tempfile.mkstemp(prefix=f".{name}.", dir=self.dir)
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as f:
                    json.dump(data, f, sort_keys=True)
                    f.flush()
                    os.fsync(f.fileno())
                try:
                    os.chmod(tmp, stat.S_IRUSR | stat.S_IWUSR)
                except OSError:
                    pass
                os.replace(tmp, p)
            except BaseException:
                try:
                    os.unlink(tmp)
                except OSError:
                    pass
                raise

    def delete(self, name: str) -> None:
        try:
            os.unlink(self.path(name))
        except FileNotFoundError:
            pass
