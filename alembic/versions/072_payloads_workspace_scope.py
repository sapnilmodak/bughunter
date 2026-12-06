"""Scope custom_payloads to a workspace.

Revision ID: 072_payloads_workspace_scope
Revises: 071_poc_confirmations
Create Date: 2026-11-27

custom_payloads had no workspace_id column; a user who is a member of more
than one workspace could see/edit/delete the same custom payload from every
workspace they belong to, inconsistent with every other tenant-scoped table
in this codebase. Additive; downgrade drops the column and its index.
"""
import sqlalchemy as sa
from alembic import op

revision = "072_payloads_workspace_scope"
down_revision = "071_poc_confirmations"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    present = {c["name"] for c in sa.inspect(bind).get_columns("custom_payloads")}
    if "workspace_id" not in present:
        op.execute("ALTER TABLE custom_payloads ADD COLUMN workspace_id TEXT")
    existing_indexes = {i["name"] for i in sa.inspect(bind).get_indexes("custom_payloads")}
    if "ix_custom_payloads_workspace_id" not in existing_indexes:
        op.create_index("ix_custom_payloads_workspace_id", "custom_payloads", ["workspace_id"])


def downgrade() -> None:
    op.drop_index("ix_custom_payloads_workspace_id", table_name="custom_payloads")
    op.drop_column("custom_payloads", "workspace_id")
