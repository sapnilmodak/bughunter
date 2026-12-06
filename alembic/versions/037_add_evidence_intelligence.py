"""Phase 4E evidence intelligence tables (ei_*): signing-key registry, signed custody checkpoints (anchored externally), per-evidence manifests, integrity verifications, attack-graph evidence
links, replay snapshots and sessions, export jobs, retention policies, reconciliation log.

Revision ID: 037
Revises: 036

Additive; DDL shared with siorf.evidence_intel.base.ensure_schema through siorf.evidence_intel.schema. Downgrade drops only ei_* tables (and the trigger function). Phase 4A tables are untouched:
tenant-scoped blob keys are an application change, existing objects keep their stored key.
"""
from alembic import op
from sqlalchemy import inspect

from siorf.evidence_intel import schema as s

revision = "037"
down_revision = "036"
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
