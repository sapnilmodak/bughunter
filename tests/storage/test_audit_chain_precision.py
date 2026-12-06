"""Audit hash chain over PostgreSQL: double precision timestamps, migration 063,
and honest reporting of rows whose precision was already lost.

The PostgreSQL tests need SIORF_TEST_PG_URL pointing at a disposable database:
they drop the audit and migration-063 tables.
"""

import asyncio
import os
import struct
import subprocess
from pathlib import Path

import pytest

from siorf.utils.audit_chain import PRECISION_BOUNDARY_ACTION, compute_entry_hash, verify_chain

PG_URL = os.environ.get("SIORF_TEST_PG_URL")
ROOT = Path(__file__).resolve().parents[2]


def _float4(value: float) -> float:
    return struct.unpack("f", struct.pack("f", value))[0]


def _chain(specs):
    """specs: (created_at, flagged). Flagged rows are stored in single precision.
    The first unflagged row after flagged ones is the migration's boundary entry."""
    entries, previous = [], None
    for number, (created_at, flagged) in enumerate(specs, 1):
        boundary = not flagged and bool(entries) and entries[-1]["time_precision_lost"]
        action = PRECISION_BOUNDARY_ACTION if boundary else "act"
        detail = {"last_unverifiable_id": number - 1} if boundary else {"n": number}
        digest = compute_entry_hash("a", action, detail, created_at, previous)
        entries.append({
            "id": number, "actor": "a", "action": action, "detail": detail,
            "created_at": _float4(created_at) if flagged else created_at,
            "entry_hash": digest, "previous_hash": previous, "time_precision_lost": flagged,
        })
        previous = digest
    return entries


T = 1795678401.123456


def test_rows_with_lost_precision_are_unverifiable_not_broken():
    result = verify_chain(_chain([(T, True), (T + 1, True), (T + 2, False)]))
    assert result.valid
    assert (result.entries_verified, result.precision_lost_count, result.legacy_unverified_count) == (1, 2, 2)


def test_unflagged_rows_with_lost_precision_are_still_broken():
    entries = _chain([(T, True)])
    entries[0]["time_precision_lost"] = False
    assert not verify_chain(entries).valid


def test_the_flag_alone_excuses_nothing():
    # An install with no migrated rows: no boundary entry, so a flagged edit is a break.
    entries = _chain([(T, False), (T + 1, False)])
    entries[0].update(detail={"n": 99}, time_precision_lost=True, created_at=_float4(T))
    assert not verify_chain(entries).valid
    assert not verify_chain(_chain([(T, True), (T + 1, True)])).valid


@pytest.mark.parametrize("tamper", [
    # A deleted unverifiable row still breaks the linkage.
    lambda e: e.pop(1),
    # Flagging the boundary or a later row does not excuse an edit to it.
    lambda e: e[2].update(detail={"last_unverifiable_id": 9}, time_precision_lost=True, created_at=_float4(T + 2)),
    lambda e: e[3].update(detail={"n": 99}, time_precision_lost=True, created_at=_float4(T + 3)),
    # A flagged row must really hold a single precision timestamp.
    lambda e: e[0].update(created_at=T + 0.5),
    lambda e: e[3].update(detail={"n": 99}),
])
def test_tampering_is_still_detected(tamper):
    entries = _chain([(T, True), (T + 1, True), (T + 2, False), (T + 3, False)])
    tamper(entries)
    assert not verify_chain(entries).valid


def _upgrade(url: str) -> None:
    """The real command the container entrypoint runs, from the previous revision."""
    environment = dict(os.environ, DATABASE_TYPE="postgresql", DATABASE_URL=url)
    for arguments in (["stamp", "--purge", "062"], ["upgrade", "063"]):
        done = subprocess.run(
            ["alembic", *arguments], cwd=ROOT, env=environment, capture_output=True, text=True, timeout=120)
        assert done.returncode == 0, done.stdout + done.stderr


async def _types(db):
    rows = await db.fetchall(
        "SELECT table_name, column_name, data_type FROM information_schema.columns "
        "WHERE table_schema = current_schema()")
    return {(r["table_name"], r["column_name"]): r["data_type"] for r in rows}


CHECKED = [("audits", "created_at"), ("refresh_tokens", "expires_at"), ("file_shares", "expires_at"),
           ("binary_analyses", "updated_at"), ("authorized_targets", "expires_at"),
           ("poc_execution_log", "executed_at")]


async def _with_db(work):
    from siorf.storage.postgres import PostgreSQLDatabase

    db = PostgreSQLDatabase(PG_URL, min_pool_size=1, max_pool_size=3)
    await db.connect()
    try:
        return await work(db)
    finally:
        await db.close()


async def _reset(db):
    for table, _ in CHECKED:
        await db.execute(f"DROP TABLE IF EXISTS {table} CASCADE")


@pytest.mark.skipif(not PG_URL, reason="SIORF_TEST_PG_URL not set")
def test_fresh_postgres_schema_verifies():
    async def work(db):
        await _reset(db)
        await db._init_schema()
        await db.execute("ALTER TABLE audits ADD COLUMN IF NOT EXISTS entry_hash TEXT")
        await db.execute("ALTER TABLE audits ADD COLUMN IF NOT EXISTS previous_hash TEXT")
        types = await _types(db)
        assert {types[key] for key in CHECKED} == {"double precision"}
        for number in range(3):
            await db.add_audit("alice", "act", {"n": number})
        return verify_chain(await db.get_all_audits_for_verification())

    result = asyncio.run(_with_db(work))
    assert result.valid and result.entries_verified == 3 and result.precision_lost_count == 0
    _upgrade(PG_URL)  # nothing to mark on a fresh install
    after = asyncio.run(_with_db(
        lambda db: db.get_all_audits_for_verification()))
    assert verify_chain(after).entries_verified == 3


@pytest.mark.skipif(not PG_URL, reason="SIORF_TEST_PG_URL not set")
def test_migration_063_marks_old_rows_and_keeps_history():
    async def before(db):
        await _reset(db)
        await db._init_schema()
        await db.execute("ALTER TABLE audits ADD COLUMN IF NOT EXISTS entry_hash TEXT")
        await db.execute("ALTER TABLE audits ADD COLUMN IF NOT EXISTS previous_hash TEXT")
        # The schema as it was before the fix.
        for table, column in CHECKED:
            await db.execute(f"ALTER TABLE {table} ALTER COLUMN {column} TYPE REAL")
        await db.execute("INSERT INTO audits (actor, action, detail, created_at) VALUES ('old', 'x', '{}', 1.0)")
        for number in range(2):
            await db.add_audit("alice", "act", {"n": number})
        rows = await db.get_all_audits_for_verification()
        assert not verify_chain(rows).valid  # the defect
        return rows

    old = asyncio.run(_with_db(before))
    _upgrade(PG_URL)
    _upgrade(PG_URL)  # running it again marks nothing new

    async def after(db):
        types = await _types(db)
        assert {types[key] for key in CHECKED} == {"double precision"}
        for number in range(2):
            await db.add_audit("alice", "act", {"n": 10 + number})
        return await db.get_all_audits_for_verification()

    rows = asyncio.run(_with_db(after))
    kept = ("created_at", "entry_hash", "previous_hash", "detail")
    assert [[r[k] for k in kept] for r in rows[:3]] == [[r[k] for k in kept] for r in old]
    assert [r["time_precision_lost"] for r in rows] == [False, True, True, False, False, False]
    assert rows[3]["action"] == PRECISION_BOUNDARY_ACTION
    assert rows[3]["detail"]["last_unverifiable_id"] == rows[2]["id"]
    result = verify_chain(rows)
    assert result.valid, result
    assert (result.entries_verified, result.precision_lost_count, result.legacy_unverified_count) == (3, 2, 3)

    async def tamper(db):
        await db.execute("UPDATE audits SET actor = 'mallory' WHERE id = ?", (rows[-2]["id"],))
        return await db.get_all_audits_for_verification()

    assert not verify_chain(asyncio.run(_with_db(tamper))).valid
