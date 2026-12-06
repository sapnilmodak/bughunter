"""Add CVE/NVD/OSV-derived template library tables.

Sections:
  1. cve_templates - one row per ingested CVE/OSV/KEV record. tier='metadata'
     rows are search/browse intel only; tier='active' rows carry a rendered
     YAML rulepack test (yaml_content) generated for CVEs with a real
     ExploitDB cross-reference.
  2. cve_template_cpe_index - normalized vendor/product/version-range side
     table (mirrors exploitdb_cve_map) so the scan engine's guided-testing
     lookup can match a detected component without scanning/parsing a JSON
     blob per row.
  3. cve_template_sync_runs - job/run history for the background generation
     job, same shape as reeval_runs; also serves as the DB-backed
     progress-poll source for the sync status API (no in-memory job dict).
"""


async def up(db):
    # `connect()` invokes migrations while a PostgreSQL pool is being
    # initialised. Detect the backend by its concrete capability instead of
    # transient pool state, otherwise PostgreSQL receives SQLite's
    # `AUTOINCREMENT` syntax and the migration can never be recorded.
    is_postgres = db.__class__.__name__ == "PostgreSQLDatabase"

    # --- Section 1: cve_templates ---

    await db.execute(
        f"""
        CREATE TABLE IF NOT EXISTS cve_templates (
            id {"SERIAL" if is_postgres else "INTEGER"} PRIMARY KEY {"" if is_postgres else "AUTOINCREMENT"},
            cve_id TEXT NOT NULL UNIQUE,
            source TEXT NOT NULL,
            title TEXT,
            description TEXT,
            severity TEXT,
            cvss_score REAL,
            cvss_vector TEXT,
            cwes TEXT,
            "references" TEXT,
            raw_ranges TEXT,
            tier TEXT NOT NULL DEFAULT 'metadata',
            status TEXT NOT NULL DEFAULT 'candidate',
            yaml_content TEXT,
            published_at REAL,
            modified_at REAL,
            generated_at REAL NOT NULL,
            updated_at REAL NOT NULL
        )
        """
    )
    try:
        await db.execute("CREATE INDEX IF NOT EXISTS ix_cve_templates_cve_id ON cve_templates(cve_id)")
        await db.execute("CREATE INDEX IF NOT EXISTS ix_cve_templates_tier_status ON cve_templates(tier, status)")
        await db.execute("CREATE INDEX IF NOT EXISTS ix_cve_templates_severity ON cve_templates(severity)")
        await db.execute("CREATE INDEX IF NOT EXISTS ix_cve_templates_source ON cve_templates(source)")
    except Exception:
        pass

    # --- Section 2: cve_template_cpe_index ---

    await db.execute(
        f"""
        CREATE TABLE IF NOT EXISTS cve_template_cpe_index (
            id {"SERIAL" if is_postgres else "INTEGER"} PRIMARY KEY {"" if is_postgres else "AUTOINCREMENT"},
            cve_id TEXT NOT NULL,
            cpe_vendor TEXT,
            cpe_product TEXT,
            version_start TEXT,
            version_end TEXT
        )
        """
    )
    try:
        await db.execute(
            "CREATE INDEX IF NOT EXISTS ix_cve_template_cpe_index_cve_id ON cve_template_cpe_index(cve_id)"
        )
        await db.execute(
            "CREATE INDEX IF NOT EXISTS ix_cve_template_cpe_index_product "
            "ON cve_template_cpe_index(cpe_vendor, cpe_product)"
        )
    except Exception:
        pass

    # --- Section 3: cve_template_sync_runs ---

    await db.execute(
        """
        CREATE TABLE IF NOT EXISTS cve_template_sync_runs (
            run_id TEXT PRIMARY KEY,
            trigger_source TEXT NOT NULL,
            started_at REAL NOT NULL,
            finished_at REAL,
            records_processed INTEGER NOT NULL DEFAULT 0,
            templates_created INTEGER NOT NULL DEFAULT 0,
            templates_updated INTEGER NOT NULL DEFAULT 0,
            tier1_count INTEGER NOT NULL DEFAULT 0,
            tier2_count INTEGER NOT NULL DEFAULT 0,
            status TEXT NOT NULL DEFAULT 'running',
            error TEXT
        )
        """
    )
    try:
        await db.execute(
            "CREATE INDEX IF NOT EXISTS ix_cve_template_sync_runs_status ON cve_template_sync_runs(status)"
        )
    except Exception:
        pass
