"""Append-only hash chains shared by chain-of-custody (per workspace) and campaign events (per campaign).

entry_hash = SHA-256(prev_hash | canonical-json(scope key, seq, hashed fields)). Concurrent writers cannot fork a chain: the (scope, seq) primary key rejects the second
insert for the same seq and the loser retries on the new head. Tamper-EVIDENT, not tamper-proof: whoever can rewrite the whole table and recompute every hash can forge a chain;
mitigations (DB triggers, signed manifests that pin the chain head, exported heads) are described in docs/phase4/IMMUTABLE_EVIDENCE.md."""
from __future__ import annotations

import asyncio
import hashlib
import json
import random
from typing import Any, Dict, Iterable, List, Optional, Sequence

class ChainConflict(Exception):
    pass


def canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str).encode()


def link_hash(prev: Optional[str], scope_col: str, scope_val: str, seq: int, fields: Dict[str, Any]) -> str:
    body = canonical({"scope": [scope_col, scope_val], "seq": seq, "f": fields})
    return hashlib.sha256((prev or "").encode() + b"|" + body).hexdigest()


def _is_conflict(exc: Exception) -> bool:
    m = str(exc).lower()
    return "unique" in m or "duplicate" in m or "primary key" in m or "constraint" in m


async def append(db: Any, table: str, scope_col: str, scope_val: str, row: Dict[str, Any], hashed: Sequence[str], retries: int = 100,
                 expect_seq: Optional[int] = None) -> Dict[str, Any]:
    """Insert `row` as the next link of the chain. `table`/`scope_col`/column names are internal constants (never user input).
    `expect_seq` is a compare-and-swap guard: the append only succeeds if the chain head is still at that seq (0 = empty chain), so a decision made on a
    state read cannot be committed on top of a concurrent change."""
    for attempt in range(retries):
        head = await db.fetchone(f"SELECT seq, entry_hash FROM {table} WHERE {scope_col}=? ORDER BY seq DESC LIMIT 1", (scope_val,))
        if expect_seq is not None and (head["seq"] if head else 0) != expect_seq:
            raise ChainConflict("state changed concurrently; reload and retry")
        seq = (head["seq"] + 1) if head else 1
        prev = head["entry_hash"] if head else None
        entry = link_hash(prev, scope_col, scope_val, seq, {k: row.get(k) for k in hashed})
        full = {**row, scope_col: scope_val, "seq": seq, "prev_hash": prev, "entry_hash": entry}
        cols = list(full)
        try:
            await db.execute(f"INSERT INTO {table} ({','.join(cols)}) VALUES ({','.join('?' for _ in cols)})", tuple(full[c] for c in cols))
            return full
        except Exception as exc:
            if not _is_conflict(exc) or attempt == retries - 1:
                raise
            if expect_seq is not None:
                raise ChainConflict("state changed concurrently; reload and retry")
            await asyncio.sleep(random.uniform(0.0, 0.004 * min(attempt + 1, 12)))     # jittered backoff: N writers on one chain need up to N attempts each
    raise ChainConflict("could not append to chain")


def verify(rows: Iterable[Dict[str, Any]], scope_col: str, scope_val: str, hashed: Sequence[str]) -> Dict[str, Any]:
    """Walk the chain in seq order. Detects altered fields, altered hashes, deleted rows (gap), reordered rows, rows moved from another scope and a truncated tail
    (only if the caller compares `head` against an externally pinned head)."""
    prev: Optional[str] = None
    expected = 1
    n = 0
    head = None
    for r in sorted(rows, key=lambda x: x["seq"]):
        n += 1
        if r["seq"] != expected:
            return {"ok": False, "checked": n, "first_bad_seq": r["seq"], "reason": f"gap or reorder: expected seq {expected}, found {r['seq']}", "head": head}
        if r.get(scope_col) != scope_val:
            return {"ok": False, "checked": n, "first_bad_seq": r["seq"], "reason": "row belongs to a different scope", "head": head}
        if r.get("prev_hash") != prev:
            return {"ok": False, "checked": n, "first_bad_seq": r["seq"], "reason": "prev_hash does not match previous entry", "head": head}
        calc = link_hash(prev, scope_col, scope_val, r["seq"], {k: r.get(k) for k in hashed})
        if calc != r["entry_hash"]:
            return {"ok": False, "checked": n, "first_bad_seq": r["seq"], "reason": "entry content does not match its hash", "head": head}
        prev, expected = r["entry_hash"], expected + 1
        head = {"seq": r["seq"], "entry_hash": r["entry_hash"]}
    return {"ok": True, "checked": n, "first_bad_seq": None, "reason": None, "head": head}


CUSTODY_HASHED: List[str] = ["event_id", "artifact_id", "version", "action", "actor", "occurred_at", "correlation_id", "sha256", "detail"]
EVENT_HASHED: List[str] = ["workspace_id", "event_id", "event_type", "actor", "occurred_at", "payload", "correlation_id"]
