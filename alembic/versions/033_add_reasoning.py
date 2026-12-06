"""Phase 3 attack-path reasoning tables (rs_*).

Revision ID: 033
Revises: 032

Additive; DDL shared with siorf.reasoning.service.ensure_schema through siorf.reasoning.schema. Downgrade drops only the rs_* tables
(Phase 1 ic_* and Phase 2 id_* data are untouched).
"""
from alembic import op
from sqlalchemy import inspect

from siorf.reasoning import schema as s

revision = "033"
down_revision = "032"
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
