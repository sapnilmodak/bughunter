"""
Add entry_hash/previous_hash columns to the audits table for tamper-evident
hash-chaining. Existing rows get NULL for both columns - the chain
verification logic (siorf/utils/audit_chain.py) treats NULL-hash rows as
"pre-chain, unverifiable" rather than "tampered", so this migration does
not retroactively invalidate any existing audit history.
"""


async def _column_exists_sqlite(db, table: str, column: str) -> bool:
    rows = await db.fetchall(f"PRAGMA table_info({table})")
    return any(row["name"] == column for row in rows)


async def _column_exists_postgres(db, table: str, column: str) -> bool:
    row = await db.fetchone(
        "SELECT column_name FROM information_schema.columns WHERE table_name = $1 AND column_name = $2",
        (table, column),
    )
    return row is not None


async def up(db):
    is_postgres = hasattr(db, "_pool") and db._pool is not None

    for column in ("entry_hash", "previous_hash"):
        if is_postgres:
            exists = await _column_exists_postgres(db, "audits", column)
        else:
            exists = await _column_exists_sqlite(db, "audits", column)
        if exists:
            continue
        await db.execute(f"ALTER TABLE audits ADD COLUMN {column} TEXT")



# No down() function defined: SQLite does not support DROP COLUMN before
# 3.35 without a full table rebuild, and the added columns are nullable
# and purely additive (no data-loss risk in leaving them) - the migration
# manager already raises MigrationRollbackUnsupported for any migration
# with no down_func, which is the correct behavior here.
