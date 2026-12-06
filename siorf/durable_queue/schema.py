"""DDL shared by alembic revision 067 and the single-node SQLite fallback."""

from typing import List, Tuple


def ddl(postgres: bool) -> List[str]:
    blob = "BYTEA" if postgres else "BLOB"
    real = "DOUBLE PRECISION" if postgres else "REAL"
    return [
        f"""CREATE TABLE IF NOT EXISTS scan_queue_jobs (
            queue_id TEXT PRIMARY KEY,
            kind TEXT NOT NULL,
            ref_id TEXT NOT NULL,
            payload TEXT NOT NULL,
            payload_blob {blob},
            status TEXT NOT NULL,
            control TEXT,
            priority INTEGER NOT NULL DEFAULT 5,
            attempts INTEGER NOT NULL DEFAULT 0,
            max_attempts INTEGER NOT NULL DEFAULT 2,
            lease_owner TEXT,
            lease_expires_at {real},
            available_at {real} NOT NULL,
            created_at {real} NOT NULL,
            updated_at {real} NOT NULL,
            error TEXT
        )""",
        "CREATE INDEX IF NOT EXISTS ix_scan_queue_claim "
        "ON scan_queue_jobs (status, priority, created_at)",
        "CREATE UNIQUE INDEX IF NOT EXISTS uq_scan_queue_active "
        "ON scan_queue_jobs (kind, ref_id) WHERE status IN ('queued', 'leased', 'paused')",
        f"""CREATE TABLE IF NOT EXISTS scan_queue_leaders (
            name TEXT PRIMARY KEY,
            owner TEXT NOT NULL,
            expires_at {real} NOT NULL
        )""",
    ]


def columns_070() -> List[Tuple[str, str]]:
    """Columns revision 070 adds to scan_queue_jobs."""
    return [("replay_safe", "INTEGER NOT NULL DEFAULT 1"), ("owner_id", "TEXT")]


def ddl_070(postgres: bool) -> List[str]:
    """Tables of revision 070 (shared with the single-node SQLite fallback)."""
    blob = "BYTEA" if postgres else "BLOB"
    real = "DOUBLE PRECISION" if postgres else "REAL"
    return [
        f"""CREATE TABLE IF NOT EXISTS auth_login_attempts (
            attempt_id TEXT PRIMARY KEY,
            scope TEXT NOT NULL,
            name TEXT NOT NULL,
            ip TEXT NOT NULL,
            attempted_at {real} NOT NULL
        )""",
        "CREATE INDEX IF NOT EXISTS ix_auth_login_attempts_key "
        "ON auth_login_attempts (scope, name, ip, attempted_at)",
        "CREATE INDEX IF NOT EXISTS ix_auth_login_attempts_at ON auth_login_attempts (attempted_at)",
        f"""CREATE TABLE IF NOT EXISTS queue_live_events (
            event_id TEXT PRIMARY KEY,
            body TEXT NOT NULL,
            created_at {real} NOT NULL
        )""",
        f"""CREATE TABLE IF NOT EXISTS queue_runtime_state (
            state_key TEXT PRIMARY KEY,
            body TEXT NOT NULL,
            updated_at {real} NOT NULL
        )""",
        f"""CREATE TABLE IF NOT EXISTS repo_review_jobs (
            review_id TEXT PRIMARY KEY,
            owner TEXT NOT NULL,
            status TEXT NOT NULL,
            progress TEXT NOT NULL,
            results TEXT NOT NULL,
            created_at {real} NOT NULL,
            updated_at {real} NOT NULL
        )""",
        f"""CREATE TABLE IF NOT EXISTS bulk_export_jobs (
            export_id TEXT PRIMARY KEY,
            created_by TEXT,
            body TEXT NOT NULL,
            content {blob},
            created_at {real} NOT NULL,
            updated_at {real} NOT NULL
        )""",
    ]


def ddl_071(postgres: bool) -> List[str]:
    """Tables of revision 071 (shared with the single-node SQLite fallback)."""
    real = "DOUBLE PRECISION" if postgres else "REAL"
    return [
        f"""CREATE TABLE IF NOT EXISTS poc_confirmations (
            token_hash TEXT PRIMARY KEY,
            edb_id TEXT NOT NULL,
            user_id TEXT NOT NULL,
            payload_sha256 TEXT NOT NULL,
            expires_at {real} NOT NULL,
            created_at {real} NOT NULL
        )""",
    ]
