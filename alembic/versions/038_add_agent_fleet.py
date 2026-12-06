"""Phase 5 agent fleet tables (af_*): trusted publishers, signed capability catalog, signed policies + versions + assignments, per-agent sync state, signed tasks + results, inventory,
signed releases, staged deployments + targets.

Revision ID: 038
Revises: 037

Additive; DDL shared with siorf.agentfleet.base.ensure_schema through siorf.agentfleet.schema. Downgrade drops only af_* tables (and the append-only trigger function). The Phase 4B ro_* /
cg_agent_* tables are untouched.
"""
from alembic import op
from sqlalchemy import inspect

from siorf.agentfleet import schema as s

revision = "038"
down_revision = "037"
branch_labels = None
depends_on = None


def upgrade():
    postgres = op.get_bind().dialect.name == "postgresql"
    for stmt in s.TABLES + s.trigger_ddl(postgres):
        op.execute(stmt)


def downgrade():
    bind = op.get_bind()
    postgres = bind.dialect.name == "postgresql"
    present = set(inspect(bind).get_table_names())
    for t in reversed(s.TABLE_NAMES):
        if t in present:
            op.drop_table(t)
    for stmt in s.drop_trigger_ddl(postgres):
        op.execute(stmt)
