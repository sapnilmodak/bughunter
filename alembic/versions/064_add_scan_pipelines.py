"""Scan pipeline tables (sp_*).

Revision ID: 064
Revises: 063

Additive; DDL shared with siorf.scan_pipeline.service through siorf.scan_pipeline.schema.
Downgrade drops only the sp_* tables.
"""
from alembic import op
from sqlalchemy import inspect

from siorf.scan_pipeline import schema as s

revision = "064"
down_revision = "063"
branch_labels = None
depends_on = None


def upgrade():
    for stmt in s.DDL:
        op.execute(stmt)


def downgrade():
    present = set(inspect(op.get_bind()).get_table_names())
    for t in reversed(s.TABLES):
        if t in present:
            op.drop_table(t)
