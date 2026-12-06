"""Tenant (workspace) isolation for SSDLC, SaaS intake, SaaS threat models and mobile scans, plus
the identities SSDLC separation of duties compares.

Revision ID: 060
Revises: 059
Create Date: 2026-11-26

All columns are nullable and nothing is backfilled: existing rows have no known tenant and are
therefore visible to platform administrators only. `ssdlc_workspaces.workspace_id` already names
the SSDLC workspace itself, so the owning tenant is `tenant_workspace_id` everywhere.

A table that does not exist yet is skipped; its service creates it and adds the same column.
Downgrade removes the columns and `ssdlc_retests`, discarding tenant assignments and the retest
record. It is required before running the previous application version on this database, whose
SSDLC inserts are positional.
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy import inspect

revision = "060"
down_revision = "059"
branch_labels = None
depends_on = None

# (table, column, index name or None)
_COLUMNS = (
    ("ssdlc_workspaces", "tenant_workspace_id", "ix_ssdlc_workspaces_tenant"),
    ("ssdlc_approvals", "approver_user_id", None),
    ("saas_intake_profiles", "tenant_workspace_id", "ix_saas_intake_profiles_tenant"),
    ("saas_intake_discovery_jobs", "tenant_workspace_id", None),
    ("mobile_scans", "tenant_workspace_id", "ix_mobile_scans_tenant"),
    ("saas_threat_models", "tenant_workspace_id", "ix_saas_threat_models_tenant"),
)


def _columns(table: str) -> set:
    inspector = inspect(op.get_bind())
    if table not in inspector.get_table_names():
        return set()
    return {column["name"] for column in inspector.get_columns(table)}


def _indexes(table: str) -> set:
    return {index["name"] for index in inspect(op.get_bind()).get_indexes(table)}


def upgrade():
    for table, column, index in _COLUMNS:
        columns = _columns(table)
        if not columns:
            continue
        if column not in columns:
            op.add_column(table, sa.Column(column, sa.Text(), nullable=True))
        if index and index not in _indexes(table):
            op.create_index(index, table, [column])
    # Same DDL as SSDLCService._ready.
    op.execute(
        "CREATE TABLE IF NOT EXISTS ssdlc_retests (retest_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, "
        "finding_id TEXT NOT NULL, status TEXT NOT NULL, user_id TEXT, created_at REAL NOT NULL)"
    )
    op.execute("CREATE INDEX IF NOT EXISTS ix_ssdlc_retests_workspace ON ssdlc_retests(workspace_id)")


def downgrade():
    if _columns("ssdlc_retests"):
        op.drop_table("ssdlc_retests")
    for table, column, index in reversed(_COLUMNS):
        if column not in _columns(table):
            continue
        drop_index = index if index and index in _indexes(table) else None
        with op.batch_alter_table(table) as batch:
            if drop_index:
                batch.drop_index(drop_index)
            batch.drop_column(column)
