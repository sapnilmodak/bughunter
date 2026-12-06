"""Phase 2 identity intelligence tables (id_*).

Revision ID: 031
Revises: 030

Additive; DDL shared with siorf.identity.service.ensure_schema through siorf.identity.schema. Downgrade drops only the id_* tables
(canonical ic_* data is untouched).
"""
from alembic import op
from sqlalchemy import inspect

from siorf.identity import schema as s

revision = "031"
down_revision = "030"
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
