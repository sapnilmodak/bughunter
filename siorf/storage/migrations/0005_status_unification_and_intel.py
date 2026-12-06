"""Add finding-status/schedule/saved-filter tables, and side-tables for authz-diff runs,
tech-index/re-evaluation tracking, and false-positive regression tracking.

Sections:
  1. finding_statuses / finding_status_history / schedules / saved_filters
     (existing router/service code already reads/writes these tables, but no
     schema anywhere created them - this fixes that gap.)
  2. authz_diff_runs (new authz-diff scanner capability run history)
  3. finding_tech_index / reeval_runs (continuous re-evaluation on CVE/ExploitDB sync)
  4. fp_tracking_registry (regression/lab false-positive-rate tracking)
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
    # `connect()` invokes migrations while a PostgreSQL pool is being
    # initialised.  Detect the backend by its concrete capability instead of
    # transient pool state, otherwise PostgreSQL receives SQLite's
    # `AUTOINCREMENT` syntax and the migration can never be recorded.
    is_postgres = db.__class__.__name__ == "PostgreSQLDatabase"

    # --- Section 1: finding status lifecycle + schedules + saved filters ---

    await db.execute(
        """
        CREATE TABLE IF NOT EXISTS finding_statuses (
            finding_id TEXT PRIMARY KEY,
            scan_id TEXT NOT NULL,
            status TEXT NOT NULL,
            owner TEXT,
            due_date REAL,
            sla_policy TEXT,
            risk_acceptance_reason TEXT,
            false_positive_reason TEXT,
            resolution_summary TEXT,
            tags TEXT,
            retest_requested_at REAL,
            created_at REAL NOT NULL,
            updated_at REAL NOT NULL,
            created_by TEXT,
            updated_by TEXT
        )
        """
    )
    try:
        await db.execute("CREATE INDEX IF NOT EXISTS ix_finding_statuses_scan_id ON finding_statuses(scan_id)")
        await db.execute("CREATE INDEX IF NOT EXISTS ix_finding_statuses_status ON finding_statuses(status)")
    except Exception:
        pass

    await db.execute(
        f"""
        CREATE TABLE IF NOT EXISTS finding_status_history (
            id {"SERIAL" if is_postgres else "INTEGER"} PRIMARY KEY {"" if is_postgres else "AUTOINCREMENT"},
            finding_id TEXT NOT NULL,
            status TEXT NOT NULL,
            comment TEXT,
            changed_by TEXT,
            changed_at REAL NOT NULL
        )
        """
    )
    try:
        await db.execute(
            "CREATE INDEX IF NOT EXISTS ix_finding_status_history_finding_id ON finding_status_history(finding_id)"
        )
    except Exception:
        pass

    await db.execute(
        """
        CREATE TABLE IF NOT EXISTS schedules (
            schedule_id TEXT PRIMARY KEY,
            user_id TEXT NOT NULL,
            name TEXT NOT NULL,
            cron_expression TEXT NOT NULL,
            scan_config TEXT NOT NULL,
            active INTEGER NOT NULL DEFAULT 1,
            created_at REAL NOT NULL,
            updated_at REAL NOT NULL,
            last_run REAL,
            next_run REAL
        )
        """
    )
    try:
        await db.execute("CREATE INDEX IF NOT EXISTS ix_schedules_user_id ON schedules(user_id)")
        await db.execute("CREATE INDEX IF NOT EXISTS ix_schedules_active_next_run ON schedules(active, next_run)")
    except Exception:
        pass

    await db.execute(
        """
        CREATE TABLE IF NOT EXISTS saved_filters (
            filter_id TEXT PRIMARY KEY,
            user_id TEXT NOT NULL,
            name TEXT NOT NULL,
            description TEXT,
            filters TEXT NOT NULL,
            created_at REAL NOT NULL,
            updated_at REAL NOT NULL
        )
        """
    )
    try:
        await db.execute("CREATE INDEX IF NOT EXISTS ix_saved_filters_user_id ON saved_filters(user_id)")
    except Exception:
        pass

    # --- Section 2: authz-diff run history ---

    await db.execute(
        """
        CREATE TABLE IF NOT EXISTS authz_diff_runs (
            run_id TEXT PRIMARY KEY,
            scan_id TEXT,
            target TEXT NOT NULL,
            roles_json TEXT NOT NULL,
            endpoints_tested INTEGER NOT NULL DEFAULT 0,
            methods_tested TEXT,
            finding_count INTEGER NOT NULL DEFAULT 0,
            matrix_json TEXT,
            created_by TEXT,
            created_at REAL NOT NULL
        )
        """
    )
    try:
        await db.execute("CREATE INDEX IF NOT EXISTS ix_authz_diff_runs_scan_id ON authz_diff_runs(scan_id)")
    except Exception:
        pass

    # --- Section 3: tech-index + re-evaluation run tracking ---

    await db.execute(
        f"""
        CREATE TABLE IF NOT EXISTS finding_tech_index (
            id {"SERIAL" if is_postgres else "INTEGER"} PRIMARY KEY {"" if is_postgres else "AUTOINCREMENT"},
            scan_id TEXT NOT NULL,
            finding_index INTEGER NOT NULL,
            finding_id TEXT NOT NULL,
            product TEXT,
            version TEXT,
            cve_ids TEXT,
            indexed_at REAL NOT NULL,
            UNIQUE(scan_id, finding_index)
        )
        """
    )
    try:
        await db.execute("CREATE INDEX IF NOT EXISTS ix_finding_tech_index_product ON finding_tech_index(product)")
        await db.execute("CREATE INDEX IF NOT EXISTS ix_finding_tech_index_scan_id ON finding_tech_index(scan_id)")
    except Exception:
        pass

    await db.execute(
        """
        CREATE TABLE IF NOT EXISTS reeval_runs (
            run_id TEXT PRIMARY KEY,
            trigger_source TEXT NOT NULL,
            started_at REAL NOT NULL,
            finished_at REAL,
            findings_scanned INTEGER NOT NULL DEFAULT 0,
            findings_updated INTEGER NOT NULL DEFAULT 0,
            error TEXT
        )
        """
    )

    # --- Section 4: false-positive regression tracking registry ---

    await db.execute(
        f"""
        CREATE TABLE IF NOT EXISTS fp_tracking_registry (
            id {"SERIAL" if is_postgres else "INTEGER"} PRIMARY KEY {"" if is_postgres else "AUTOINCREMENT"},
            test_id TEXT NOT NULL,
            vuln_class TEXT NOT NULL,
            expected_result TEXT NOT NULL,
            last_run_at REAL NOT NULL,
            last_actual_result TEXT NOT NULL,
            matches_expected INTEGER NOT NULL,
            proof_status TEXT,
            run_metadata TEXT
        )
        """
    )
    try:
        await db.execute(
            "CREATE INDEX IF NOT EXISTS ix_fp_tracking_registry_test_id ON fp_tracking_registry(test_id)"
        )
        await db.execute(
            "CREATE INDEX IF NOT EXISTS ix_fp_tracking_registry_vuln_class ON fp_tracking_registry(vuln_class)"
        )
    except Exception:
        pass
