"""Phase 4 evidence store / custody / campaign governance / identity policy / agent admin tables (cg_*).

Revision ID: 034
Revises: 033

Additive; DDL shared with siorf.campaigns.service.ensure_schema through siorf.campaigns.schema. Downgrade drops only cg_* tables (and the append-only trigger function).
"""
from alembic import op
from sqlalchemy import inspect

from siorf.campaigns import schema as s

revision = "034"
down_revision = "033"
branch_labels = None
depends_on = None


def upgrade():
    postgres = op.get_bind().dialect.name == "postgresql"
    for stmt in s.DDL + s.trigger_ddl(postgres):
        op.execute(stmt)


def downgrade():
    bind = op.get_bind()
    postgres = bind.dialect.name == "postgresql"
    present = set(inspect(bind).get_table_names())
    for t in reversed(s.TABLES):
        if t in present:
            op.drop_table(t)               # drops the table's triggers with it
    for stmt in s.drop_trigger_ddl(postgres):
        op.execute(stmt)
