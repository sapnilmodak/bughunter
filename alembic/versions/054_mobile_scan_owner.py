"""Record who uploaded each mobile scan, so scans are visible only to their owner.

Revision ID: 054
Revises: 053
Create Date: 2026-11-25

Nullable and not backfilled: no owner is known for existing rows, which stay
visible as before. Reversible.
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy import inspect

revision = "054"
down_revision = "053"
branch_labels = None
depends_on = None


def _columns() -> set:
    inspector = inspect(op.get_bind())
    if "mobile_scans" not in inspector.get_table_names():
        return set()
    return {column["name"] for column in inspector.get_columns("mobile_scans")}


def upgrade():
    columns = _columns()
    if columns and "owner_id" not in columns:
        op.add_column("mobile_scans", sa.Column("owner_id", sa.String(), nullable=True))
        op.create_index("ix_mobile_scans_owner_id", "mobile_scans", ["owner_id"])


def downgrade():
    if "owner_id" in _columns():
        with op.batch_alter_table("mobile_scans") as batch:
            indexes = {i["name"] for i in inspect(op.get_bind()).get_indexes("mobile_scans")}
            if "ix_mobile_scans_owner_id" in indexes:
                batch.drop_index("ix_mobile_scans_owner_id")
            batch.drop_column("owner_id")
