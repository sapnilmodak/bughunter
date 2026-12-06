"""Tenant (workspace) isolation for recon, network discovery, authz diff, scanner-module runs,
login profiles, the ASM inventory and code-audit suppression rules.

Revision ID: 065
Revises: 064
Create Date: 2026-11-26

All columns are nullable and nothing is backfilled. A record with no workspace stays with its
recorded creator; one with no creator either is visible to platform administrators only.

A table that does not exist yet is skipped; its service adds the same columns and index on first
use. Downgrade removes only what is added here, discarding ownership.
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy import inspect

revision = "065"
down_revision = "064"
branch_labels = None
depends_on = None

_TENANT = "tenant_workspace_id"
# table -> owner column added besides the tenant column (the other tables already record a creator)
_TABLES = {
    "recon_scans": (),
    "network_discovery_scans": (),
    "authz_diff_runs": (),
    "scanner_module_runs": ("created_by",),
    "authenticated_dast_profiles": (),
    "asm_assets": ("owner_user_id",),
    "asm_snapshots": ("owner_user_id",),
    "asm_alerts": ("owner_user_id",),
    "code_audit_suppressions": (),
}


def _columns(table: str) -> set:
    inspector = inspect(op.get_bind())
    if table not in inspector.get_table_names():
        return set()
    return {column["name"] for column in inspector.get_columns(table)}


def _indexes(table: str) -> set:
    return {index["name"] for index in inspect(op.get_bind()).get_indexes(table)}


def upgrade():
    for table, extra in _TABLES.items():
        columns = _columns(table)
        if not columns:
            continue
        for column in (_TENANT, *extra):
            if column not in columns:
                op.add_column(table, sa.Column(column, sa.Text(), nullable=True))
        if f"ix_{table}_tenant" not in _indexes(table):
            op.create_index(f"ix_{table}_tenant", table, [_TENANT])


def downgrade():
    for table, extra in reversed(list(_TABLES.items())):
        present = [column for column in (_TENANT, *extra) if column in _columns(table)]
        if not present:
            continue
        index = f"ix_{table}_tenant"
        drop_index = index if index in _indexes(table) else None
        with op.batch_alter_table(table) as batch:
            if drop_index:
                batch.drop_index(drop_index)
            for column in present:
                batch.drop_column(column)
