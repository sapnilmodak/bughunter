"""Failed-login lockout, per (username, client address) and per username.

An attempt is counted before the password is checked, so parallel guesses cannot all
pass the check first; a successful login removes it again. The API uses the ``shared_*``
methods, which keep the attempts in the database so every API process sees the same counts.
The synchronous methods keep them in memory and are the fallback when that table cannot be
used (the limit then applies per process).

The per-username cap exists because a client address can be varied (or spoofed through
a trusted proxy range). It is much higher, so that locking someone else out takes
far more attempts than the per-address limit.
"""

import math
import os
import time
import uuid
import weakref
from typing import Any, Dict, List, Optional, Tuple

from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)

_MAX_KEYS = 20000
_ready: "weakref.WeakSet" = weakref.WeakSet()  # databases whose table exists


class LoginThrottle:
    def __init__(self, clock=time.monotonic, scope: str = "password", wall_clock=time.time):
        self._clock = clock
        self._wall_clock = wall_clock  # shared attempts are compared across processes
        self.scope = scope
        self._attempts: Dict[Tuple[str, str], List[float]] = {}

    @staticmethod
    def _setting(name: str, default: int) -> int:
        return max(1, int(os.getenv(name) or default))

    def _recent(self, key: Tuple[str, str], cutoff: float) -> List[float]:
        recent = [t for t in self._attempts.get(key, []) if t > cutoff]
        if recent:
            self._attempts[key] = recent
        else:
            self._attempts.pop(key, None)
        return recent

    def _keys(self, username: str, ip: str):
        name = username.strip().lower()
        return (
            ((name, ip), self._setting("LOGIN_MAX_FAILURES", 5)),
            ((name, "*"), self._setting("LOGIN_ACCOUNT_MAX_FAILURES", 50)),
        )

    def register_attempt(self, username: str, ip: str) -> Optional[int]:
        """Count an attempt. Returns seconds to wait when it must be refused, else None."""
        window = self._setting("LOGIN_LOCKOUT_SECONDS", 900)
        now = self._clock()
        keys = self._keys(username, ip)
        for key, limit in keys:
            recent = self._recent(key, now - window)
            if len(recent) >= limit:
                return max(1, math.ceil(recent[-limit] + window - now))
        if len(self._attempts) >= _MAX_KEYS:
            for key in list(self._attempts):
                self._recent(key, now - window)
            while len(self._attempts) >= _MAX_KEYS:
                self._attempts.pop(next(iter(self._attempts)))
        for key, _ in keys:
            self._attempts.setdefault(key, []).append(now)
        return None

    def is_locked(self, username: str, ip: str) -> bool:
        window = self._setting("LOGIN_LOCKOUT_SECONDS", 900)
        now = self._clock()
        return any(len(self._recent(key, now - window)) >= limit for key, limit in self._keys(username, ip))

    def success(self, username: str, ip: str) -> None:
        pair, account = (key for key, _ in self._keys(username, ip))
        self._attempts.pop(pair, None)
        if self._attempts.get(account):
            self._attempts[account].pop()

    def reset(self) -> None:
        """Forget the in-memory attempts (shared ones live in the database)."""
        self._attempts.clear()

    # -- shared between processes -----------------------------------------------

    async def _table(self, db: Any) -> None:
        if db in _ready:
            return
        from siorf.durable_queue.schema import ddl_070
        from siorf.storage.postgres import PostgreSQLDatabase

        for statement in ddl_070(isinstance(db, PostgreSQLDatabase)):
            if "auth_login_attempts" in statement:
                await db.execute(statement)
        _ready.add(db)

    async def _times(self, db: Any, key: Tuple[str, str], cutoff: float) -> List[float]:
        rows = await db.fetchall(
            "SELECT attempted_at FROM auth_login_attempts WHERE scope = ? AND name = ? AND ip = ? "
            "AND attempted_at > ? ORDER BY attempted_at", (self.scope, *key, cutoff))
        return [float(row["attempted_at"]) for row in rows]

    async def shared_register_attempt(self, db: Any, username: str, ip: str) -> Optional[int]:
        """``register_attempt`` against the database."""
        try:
            window = self._setting("LOGIN_LOCKOUT_SECONDS", 900)
            now = self._wall_clock()
            keys = self._keys(username, ip)
            await self._table(db)
            await db.execute("DELETE FROM auth_login_attempts WHERE attempted_at <= ?", (now - window,))
            for key, limit in keys:
                recent = await self._times(db, key, now - window)
                if len(recent) >= limit:
                    return max(1, math.ceil(recent[-limit] + window - now))
            added = []
            for key, _ in keys:
                added.append(uuid.uuid4().hex)
                await db.execute(
                    "INSERT INTO auth_login_attempts (attempt_id, scope, name, ip, attempted_at) "
                    "VALUES (?, ?, ?, ?, ?)", (added[-1], self.scope, *key, now))
            # Counted again with this attempt included: parallel guesses in other processes
            # cannot all have passed the check above.
            for key, limit in keys:
                if len(await self._times(db, key, now - window)) > limit:
                    for attempt_id in added:
                        await db.execute("DELETE FROM auth_login_attempts WHERE attempt_id = ?", (attempt_id,))
                    return window
            return None
        except Exception as exc:  # noqa: BLE001 - never lets guessing go uncounted
            logger.warning(f"Shared login throttle unavailable, counting in this process: {exc}")
            return self.register_attempt(username, ip)

    async def shared_is_locked(self, db: Any, username: str, ip: str) -> bool:
        try:
            await self._table(db)
            cutoff = self._wall_clock() - self._setting("LOGIN_LOCKOUT_SECONDS", 900)
            for key, limit in self._keys(username, ip):
                if len(await self._times(db, key, cutoff)) >= limit:
                    return True
            return False
        except Exception as exc:  # noqa: BLE001
            logger.warning(f"Shared login throttle unavailable: {exc}")
            return self.is_locked(username, ip)

    async def shared_success(self, db: Any, username: str, ip: str) -> None:
        self.success(username, ip)
        try:
            await self._table(db)
            pair, account = (key for key, _ in self._keys(username, ip))
            await db.execute(
                "DELETE FROM auth_login_attempts WHERE scope = ? AND name = ? AND ip = ?", (self.scope, *pair))
            await db.execute(
                "DELETE FROM auth_login_attempts WHERE attempt_id = (SELECT attempt_id FROM auth_login_attempts "
                "WHERE scope = ? AND name = ? AND ip = ? ORDER BY attempted_at DESC LIMIT 1)",
                (self.scope, *account))
        except Exception as exc:  # noqa: BLE001
            logger.warning(f"Shared login throttle not cleared: {exc}")


login_throttle = LoginThrottle()
