"""Add authenticated DAST profiles and scanner run idempotency columns."""


async def _column_exists_sqlite(db, table: str, column: str) -> bool:
    rows = await db.fetchall(f"PRAGMA table_info({table})")
    return any(row["name"] == column for row in rows)


async def _column_exists_postgres(db, table: str, column: str) -> bool:
    row = await db.fetchone(
        "SELECT column_name FROM information_schema.columns WHERE table_name = $1 AND column_name = $2",
        (table, column),
    )
    return row is not None


async def _add_column_if_missing(db, table: str, column: str, definition: str, is_postgres: bool) -> None:
    exists = (
        await _column_exists_postgres(db, table, column)
        if is_postgres
        else await _column_exists_sqlite(db, table, column)
    )
    if not exists:
        await db.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")


async def up(db):
    is_postgres = hasattr(db, "_pool") and db._pool is not None

    await db.execute(
        """
        CREATE TABLE IF NOT EXISTS authenticated_dast_profiles (
            profile_id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            login_url TEXT NOT NULL,
            username_selector TEXT NOT NULL,
            password_selector TEXT NOT NULL,
            submit_selector TEXT,
            success_indicator TEXT,
            username_secret_ref TEXT NOT NULL,
            password_secret_ref TEXT NOT NULL,
            target_scope TEXT,
            notes TEXT,
            created_by TEXT,
            updated_by TEXT,
            created_at REAL NOT NULL,
            updated_at REAL NOT NULL
        )
        """
    )
    await db.execute(
        "CREATE INDEX IF NOT EXISTS ix_authenticated_dast_profiles_scope ON authenticated_dast_profiles(target_scope)"
    )

    try:
        await db.execute("CREATE UNIQUE INDEX IF NOT EXISTS ux_scanner_module_runs_idempotency ON scanner_module_runs(idempotency_key)")
    except Exception:
        pass
    try:
        await _add_column_if_missing(db, "scanner_module_runs", "idempotency_key", "TEXT", is_postgres)
        await _add_column_if_missing(db, "scanner_module_runs", "queue_attempts", "INTEGER DEFAULT 0", is_postgres)
        await _add_column_if_missing(db, "scanner_module_runs", "locked_by", "TEXT", is_postgres)
        await _add_column_if_missing(db, "scanner_module_runs", "locked_at", "REAL", is_postgres)
        await db.execute("CREATE UNIQUE INDEX IF NOT EXISTS ux_scanner_module_runs_idempotency ON scanner_module_runs(idempotency_key)")
    except Exception:
        # scanner_module_runs is also created lazily by ScannerModulesService;
        # that service applies the same additive columns if this migration ran first.
        pass
