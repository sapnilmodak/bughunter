"""Tables of third-party report imports, shared by migration 069 and the runtime store."""

TABLES = ("fi_imports", "fi_findings")
DDL = (
    """CREATE TABLE IF NOT EXISTS fi_imports (
        import_id TEXT PRIMARY KEY,
        workspace_id TEXT NOT NULL,
        project TEXT NOT NULL,
        filename TEXT NOT NULL,
        content_sha256 TEXT NOT NULL,
        format_id TEXT NOT NULL,
        tool TEXT NOT NULL,
        status TEXT NOT NULL,
        finding_count INTEGER NOT NULL,
        skipped_count INTEGER NOT NULL,
        severity_counts TEXT NOT NULL,
        warnings TEXT NOT NULL,
        batch_id TEXT,
        created_by TEXT,
        created_at DOUBLE PRECISION NOT NULL,
        updated_at DOUBLE PRECISION NOT NULL,
        UNIQUE (workspace_id, project, content_sha256)
    )""",
    """CREATE TABLE IF NOT EXISTS fi_findings (
        finding_id TEXT PRIMARY KEY,
        import_id TEXT NOT NULL,
        workspace_id TEXT NOT NULL,
        position INTEGER NOT NULL,
        severity TEXT NOT NULL,
        severity_rank INTEGER NOT NULL,
        title TEXT NOT NULL,
        target TEXT NOT NULL,
        target_kind TEXT NOT NULL,
        rule_id TEXT NOT NULL,
        description TEXT NOT NULL,
        remediation TEXT NOT NULL,
        cves TEXT NOT NULL,
        cwes TEXT NOT NULL,
        cvss_score DOUBLE PRECISION,
        cvss_vector TEXT NOT NULL,
        location TEXT NOT NULL,
        evidence TEXT NOT NULL
    )""",
    "CREATE INDEX IF NOT EXISTS ix_fi_imports_workspace ON fi_imports(workspace_id, created_at)",
    "CREATE INDEX IF NOT EXISTS ix_fi_findings_import ON fi_findings(import_id, severity_rank, position)",
)
