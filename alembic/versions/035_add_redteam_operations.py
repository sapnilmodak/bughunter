"""Phase 4B operations controller tables (ro_*): controllers, endpoints, enrollments, agent bindings, sessions, health observations, revocations, certificates, trust anchors, audit events.

Revision ID: 035
Revises: 034

Additive; DDL shared with siorf.redteam_ops.service.ensure_schema through siorf.redteam_ops.schema. Depends on 034 (cg_* tables hold agent identity/certificates and campaigns).
Downgrade drops only ro_* tables (and the append-only trigger function).
"""
from alembic import op
from sqlalchemy import inspect

from siorf.redteam_ops import schema as s

revision = "035"
down_revision = "034"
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
