"""
Audit Chain - hash-chaining primitives for tamper-evident audit log entries.

Each audit entry's hash is computed over its own content plus the previous
entry's hash, so altering any past entry's content (or deleting/reordering
entries) breaks the chain from that point forward - the same core idea as
a blockchain's block-hash linkage, applied to a single append-only table
rather than a distributed ledger. This module only computes/verifies
hashes; it does not itself enforce anything at the database level (a raw
SQL UPDATE can still alter a row - detecting that is exactly what
verify_chain() is for).
"""

from __future__ import annotations

import hashlib
import json
import struct
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


# Written by migration 063 as the first entry after the rows it marked.
PRECISION_BOUNDARY_ACTION = "audit.precision_boundary"


def compute_entry_hash(
    actor: Optional[str],
    action: str,
    detail: Dict[str, Any],
    created_at: float,
    previous_hash: Optional[str],
) -> str:
    """
    SHA-256 over a canonical (sorted-key) JSON serialization of the
    entry's content plus the previous entry's hash. previous_hash=None for
    the very first entry in the chain (encoded as the literal string
    "null" via json.dumps(None), not Python's None object, so the hash
    input is always a well-defined string).
    """
    canonical = json.dumps(
        {
            "actor": actor,
            "action": action,
            "detail": detail,
            "created_at": created_at,
            "previous_hash": previous_hash,
        },
        sort_keys=True,
        default=str,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


@dataclass
class ChainVerificationResult:
    valid: bool
    entries_verified: int = 0
    legacy_unverified_count: int = 0
    first_broken_at: Optional[int] = None
    broken_entry_id: Optional[Any] = None
    total_entries: int = 0
    # Part of legacy_unverified_count: chained rows whose timestamp precision was
    # lost in storage, so their content cannot be re-verified.
    precision_lost_count: int = 0


def _is_single_precision(value: Any) -> bool:
    try:
        return struct.unpack("f", struct.pack("f", value))[0] == value
    except (struct.error, OverflowError, TypeError):
        return False


def verify_chain(entries: List[Dict[str, Any]]) -> ChainVerificationResult:
    """
    Args:
        entries: audit rows in ascending created_at order (oldest first),
            each with at least {id, actor, action, detail, created_at,
            entry_hash, previous_hash}. `detail` must already be the
            decoded dict (not a JSON string) - callers are responsible for
            json.loads()'ing it before calling this, matching whatever
            decoding convention the storage layer already uses.

    Returns:
        ChainVerificationResult. Entries with entry_hash is None (rows
        written before this migration) are skipped from verification
        entirely - counted in legacy_unverified_count, not treated as
        broken - and do not participate in the chain (the next real
        chained entry's previous_hash is checked against the last
        *chained* entry's hash, not the legacy row immediately before it).

        Entries flagged ``time_precision_lost`` (stored in single precision
        before migration 063) whose hash cannot be reproduced are counted as
        unverifiable, not as broken. Their linkage is still checked. This is
        accepted only for the unbroken run of flagged entries at the start of
        the chain, with timestamps that really are single precision, closed by
        the migration's own chained boundary entry naming the last of them. The
        flag alone excuses nothing, so a mismatch anywhere else breaks the chain.
    """
    result = ChainVerificationResult(valid=True, total_entries=len(entries))
    last_chained_hash: Optional[str] = None
    in_flagged_run = True
    # (index, id) of the first and last unverifiable entry still awaiting the boundary.
    first_unverified = last_unverified = None

    def broken(idx: int, entry_id: Any) -> ChainVerificationResult:
        result.valid = False
        result.first_broken_at = idx
        result.broken_entry_id = entry_id
        return result

    for idx, entry in enumerate(entries):
        entry_hash = entry.get("entry_hash")
        if entry_hash is None:
            result.legacy_unverified_count += 1
            continue

        expected_hash = compute_entry_hash(
            entry.get("actor"),
            entry.get("action", ""),
            entry.get("detail") or {},
            entry.get("created_at", 0.0),
            entry.get("previous_hash"),
        )

        flagged = bool(entry.get("time_precision_lost"))
        content_verified = entry_hash == expected_hash
        unverifiable = (
            not content_verified and flagged and in_flagged_run
            and _is_single_precision(entry.get("created_at"))
        )

        if not content_verified and not unverifiable:
            return broken(idx, entry.get("id"))

        if entry.get("previous_hash") != last_chained_hash:
            return broken(idx, entry.get("id"))

        if unverifiable:
            last_unverified = (idx, entry.get("id"))
            first_unverified = first_unverified or last_unverified
        elif not flagged and in_flagged_run:
            in_flagged_run = False
            if last_unverified and not (
                entry.get("action") == PRECISION_BOUNDARY_ACTION
                and (entry.get("detail") or {}).get("last_unverifiable_id") == last_unverified[1]
            ):
                return broken(*first_unverified)

        last_chained_hash = entry_hash
        if content_verified:
            result.entries_verified += 1
        else:
            result.precision_lost_count += 1
            result.legacy_unverified_count += 1

    if in_flagged_run and first_unverified:
        return broken(*first_unverified)  # no boundary entry closes the run

    return result
