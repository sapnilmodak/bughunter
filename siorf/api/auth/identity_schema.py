"""Tables for local-account MFA, SCIM provisioning and SAML request/replay state.

alembic/versions/066_identity_mfa_scim.py creates the same tables; ensure_schema()
covers SQLite development databases that are not migrated by Alembic.
"""

from typing import Any

DDL = (
    """CREATE TABLE IF NOT EXISTS identity_mfa (
        user_id TEXT PRIMARY KEY, secret_enc TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 0,
        last_used_step BIGINT NOT NULL DEFAULT 0, created_at DOUBLE PRECISION, enabled_at DOUBLE PRECISION)""",
    """CREATE TABLE IF NOT EXISTS identity_mfa_recovery (
        user_id TEXT NOT NULL, code_hash TEXT NOT NULL, created_at DOUBLE PRECISION,
        PRIMARY KEY (user_id, code_hash))""",
    """CREATE TABLE IF NOT EXISTS identity_settings (
        setting_key TEXT PRIMARY KEY, setting_value TEXT NOT NULL, updated_by TEXT, updated_at DOUBLE PRECISION)""",
    """CREATE TABLE IF NOT EXISTS identity_scim_tokens (
        token_id TEXT PRIMARY KEY, name TEXT NOT NULL, token_hash TEXT NOT NULL UNIQUE, created_by TEXT,
        created_at DOUBLE PRECISION, revoked_at DOUBLE PRECISION, last_used_at DOUBLE PRECISION)""",
    """CREATE TABLE IF NOT EXISTS identity_scim_groups (
        group_id TEXT PRIMARY KEY, display_name TEXT NOT NULL UNIQUE, external_id TEXT,
        created_at DOUBLE PRECISION, updated_at DOUBLE PRECISION)""",
    """CREATE TABLE IF NOT EXISTS identity_scim_group_members (
        group_id TEXT NOT NULL, user_id TEXT NOT NULL, PRIMARY KEY (group_id, user_id))""",
    """CREATE TABLE IF NOT EXISTS identity_saml_requests (
        request_id TEXT PRIMARY KEY, expires_at DOUBLE PRECISION NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS identity_saml_assertions (
        assertion_id TEXT PRIMARY KEY, expires_at DOUBLE PRECISION NOT NULL)""",
)

_ready: "dict[int, Any]" = {}


async def ensure_schema(db: Any) -> None:
    """Idempotent; runs once per database handle."""
    if _ready.get(id(db)) is db:
        return
    for statement in DDL:
        await db.execute(statement)
    _ready[id(db)] = db
