"""Add schedule_type to schedules, so a schedule can drive a network_discovery
scan or a scanner_modules run, not only the traditional web scan pipeline.

ScheduleService.execute_due_schedules() previously only ever called
ScanService.create_scan() for every due schedule - the only recurring-scan
option in the codebase was a web/app scan. This column lets a schedule row
say what kind of thing to run (schedule_type: "web_scan" | "network_discovery"
| "scanner_module"), defaulting existing rows to "web_scan" so nothing already
scheduled changes behavior. This is the mechanism behind the periodic
Network Discovery / router-posture / credentialed-infrastructure / AD /
cloud-snapshot re-scanning ("Shadow IT discovery every 2-4 hours") that
those modules don't have their own bespoke scheduler for - one existing,
already-wired ScheduleExecutionLoop now drives all of them.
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


async def _add_column_if_missing(db, table: str, column: str, definition: str, is_postgres: bool) -> None:
    exists = (
        await _column_exists_postgres(db, table, column)
        if is_postgres
        else await _column_exists_sqlite(db, table, column)
    )
    if not exists:
        await db.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")


async def up(db):
    is_postgres = db.__class__.__name__ == "PostgreSQLDatabase"

    await _add_column_if_missing(
        db, "schedules", "schedule_type", "TEXT NOT NULL DEFAULT 'web_scan'", is_postgres
    )
    try:
        await db.execute("CREATE INDEX IF NOT EXISTS ix_schedules_schedule_type ON schedules(schedule_type)")
    except Exception:
        pass
