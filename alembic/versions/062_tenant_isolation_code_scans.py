"""Tenant (workspace) isolation for the stored code scans: SAST, SCA, secrets, container, CSPM
and code audit.

Revision ID: 062
Revises: 061
Create Date: 2026-11-26

The column is nullable and nothing is backfilled: existing rows have no known tenant and are
therefore visible to platform administrators only, until assigned to a workspace.

A table that does not exist yet is skipped; its service adds the same column and index on first
use. Downgrade removes the columns and indexes, discarding tenant assignments.
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy import inspect

revision = "062"
down_revision = "061"
branch_labels = None
depends_on = None

_TABLES = ("sast_scans", "sca_scans", "secrets_scans", "container_scans", "cspm_scans", "code_audits")
_COLUMN = "tenant_workspace_id"


def _columns(table: str) -> set:
    inspector = inspect(op.get_bind())
    if table not in inspector.get_table_names():
        return set()
    return {column["name"] for column in inspector.get_columns(table)}


def _indexes(table: str) -> set:
    return {index["name"] for index in inspect(op.get_bind()).get_indexes(table)}


def upgrade():
    for table in _TABLES:
        columns = _columns(table)
        if not columns:
            continue
        if _COLUMN not in columns:
            op.add_column(table, sa.Column(_COLUMN, sa.Text(), nullable=True))
        if f"ix_{table}_tenant" not in _indexes(table):
            op.create_index(f"ix_{table}_tenant", table, [_COLUMN])


def downgrade():
    for table in reversed(_TABLES):
        if _COLUMN not in _columns(table):
            continue
        index = f"ix_{table}_tenant"
        drop_index = index if index in _indexes(table) else None
        with op.batch_alter_table(table) as batch:
            if drop_index:
                batch.drop_index(drop_index)
            batch.drop_column(_COLUMN)
