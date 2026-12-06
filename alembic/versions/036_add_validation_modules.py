"""Phase 4C security validation module framework tables (vm_*): trusted publishers, modules, immutable signed versions, review history, plans, results, observations, edge validations, audit.

Revision ID: 036
Revises: 035

Additive; DDL shared with siorf.validation.service.ensure_schema through siorf.validation.schema. Downgrade drops only vm_* tables (and the trigger functions).
"""
from alembic import op
from sqlalchemy import inspect

from siorf.validation import schema as s

revision = "036"
down_revision = "035"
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
            op.drop_table(t)
    for stmt in s.drop_trigger_ddl(postgres):
        op.execute(stmt)
