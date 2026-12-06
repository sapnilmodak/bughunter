"""Add a `purpose` column to `workspaces` so a workspace can record what it is for
(engagement type, or which platform module it is organized around) at creation time.

Revision ID: 053
Revises: 052
Create Date: 2026-11-25

Nullable, not backfilled - existing workspaces simply have no recorded purpose until
edited. The allowed values are validated in the API layer (siorf/api/routers/workspaces.py
WORKSPACE_PURPOSES), not enforced here, so the list can grow without a migration.
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy import inspect

revision = "053"
down_revision = "052"
branch_labels = None
depends_on = None


def _column_exists(table: str, column: str) -> bool:
    try:
        return any(c["name"] == column for c in inspect(op.get_bind()).get_columns(table))
    except Exception:
        return False


def upgrade():
    if not _column_exists("workspaces", "purpose"):
        op.add_column("workspaces", sa.Column("purpose", sa.String(), nullable=True))


def downgrade():
    if _column_exists("workspaces", "purpose"):
        op.drop_column("workspaces", "purpose")
