"""Phase 6: coverage, effectiveness, gaps and schedules.

Revision ID: 046
Revises: 045

Additive; DDL shared with siorf.purpleops.base.ensure_schema through siorf.purpleops.schema. Downgrade drops only these px_* tables.
"""
from alembic import op
from sqlalchemy import inspect

from siorf.purpleops import schema as s

revision = "046"
down_revision = "045"
branch_labels = None
depends_on = None


def upgrade():
    for stmt in s.TABLES_046:
        op.execute(stmt)


def downgrade():
    present = set(inspect(op.get_bind()).get_table_names())
    for t in reversed(s.TABLE_NAMES_046):
        if t in present:
            op.drop_table(t)
