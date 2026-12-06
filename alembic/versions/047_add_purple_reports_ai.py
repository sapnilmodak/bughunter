"""Phase 6: purple team reports and AI runs.

Revision ID: 047
Revises: 046

Additive; DDL shared with siorf.purpleops.base.ensure_schema through siorf.purpleops.schema. Downgrade drops only these px_* tables.
"""
from alembic import op
from sqlalchemy import inspect

from siorf.purpleops import schema as s

revision = "047"
down_revision = "046"
branch_labels = None
depends_on = None


def upgrade():
    for stmt in s.TABLES_047:
        op.execute(stmt)


def downgrade():
    present = set(inspect(op.get_bind()).get_table_names())
    for t in reversed(s.TABLE_NAMES_047):
        if t in present:
            op.drop_table(t)
