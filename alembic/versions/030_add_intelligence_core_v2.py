"""Intelligence Core v2: governance, correlation, risk, merge review, AI audit (ic_* additions).

Revision ID: 030
Revises: 029

Additive. DDL is imported from siorf.intelligence.schema_v2 (single source of truth shared with the service's idempotent
ensure_schema). Downgrade drops only the v2 tables.
"""
from alembic import op
from sqlalchemy import inspect

from siorf.intelligence import schema_v2 as v2

revision = "030"
down_revision = "029"
branch_labels = None
depends_on = None


def upgrade():
    for stmt in v2.DDL_V2:
        op.execute(stmt)


def downgrade():
    present = set(inspect(op.get_bind()).get_table_names())
    for t in reversed(v2.TABLES_V2):
        if t in present:
            op.drop_table(t)
