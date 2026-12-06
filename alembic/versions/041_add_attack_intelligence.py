"""Phase 6 increment 1: MITRE ATT&CK datasets (global, versioned), technique mappings and threat profiles (tenant scoped).

Revision ID: 041
Revises: 040

Additive; DDL shared with siorf.purpleops.base.ensure_schema through siorf.purpleops.schema. Downgrade drops only these px_* tables.
"""
from alembic import op
from sqlalchemy import inspect

from siorf.purpleops import schema as s

revision = "041"
down_revision = "040"
branch_labels = None
depends_on = None


def upgrade():
    for stmt in s.TABLES_041:
        op.execute(stmt)


def downgrade():
    present = set(inspect(op.get_bind()).get_table_names())
    for t in reversed(s.TABLE_NAMES_041):
        if t in present:
            op.drop_table(t)
