"""Tables of the plan entitlements, shared by migration 068 and the runtime service."""

TABLES = ("workspace_entitlements", "billing_usage")
DDL = (
    """CREATE TABLE IF NOT EXISTS workspace_entitlements (
        workspace_id TEXT PRIMARY KEY,
        module_packs_json TEXT NOT NULL,
        updated_by TEXT,
        updated_at DOUBLE PRECISION NOT NULL
    )""",
    """CREATE TABLE IF NOT EXISTS billing_usage (
        usage_id TEXT PRIMARY KEY,
        workspace_id TEXT NOT NULL,
        module TEXT NOT NULL,
        user_id TEXT,
        created_at DOUBLE PRECISION NOT NULL
    )""",
    "CREATE INDEX IF NOT EXISTS ix_billing_usage_workspace ON billing_usage(workspace_id)",
)
