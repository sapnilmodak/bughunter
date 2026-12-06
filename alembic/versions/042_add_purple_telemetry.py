"""Phase 6: security controls and telemetry.

Revision ID: 042
Revises: 041

Additive; DDL shared with siorf.purpleops.base.ensure_schema through siorf.purpleops.schema. Downgrade drops only these px_* tables.
"""
from alembic import op
from sqlalchemy import inspect

from siorf.purpleops import schema as s

revision = "042"
down_revision = "041"
branch_labels = None
depends_on = None


def upgrade():
    for stmt in s.TABLES_042:
        op.execute(stmt)


def downgrade():
    present = set(inspect(op.get_bind()).get_table_names())
    for t in reversed(s.TABLE_NAMES_042):
        if t in present:
            op.drop_table(t)
