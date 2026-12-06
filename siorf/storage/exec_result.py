"""What `Database.execute` returns (both backends). `rowcount` is the number of rows an INSERT/UPDATE/DELETE affected, or -1 when the backend does not report one."""
from __future__ import annotations

from typing import NamedTuple


class ExecuteResult(NamedTuple):
    rowcount: int = -1

    @classmethod
    def from_status(cls, status: object) -> "ExecuteResult":
        """asyncpg command tag, e.g. "DELETE 1", "UPDATE 0", "INSERT 0 1"."""
        tail = str(status or "").split()
        return cls(int(tail[-1]) if tail and tail[-1].isdigit() else -1)
