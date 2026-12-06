"""Add Phase 1 Unified Intelligence Core tables (ic_*).

Revision ID: 029
Revises: 028

Additive only: no existing table is touched. The DDL is imported from siorf.intelligence.schema so the migration and the
service's idempotent ensure_schema() can never drift apart. Downgrade drops only the ic_* tables (children first) and
therefore discards canonical intelligence data (the source engine tables are untouched and can be re-ingested).
"""
from alembic import op
from sqlalchemy import inspect

from siorf.intelligence import schema as ic

revision = "029"
down_revision = "028"
branch_labels = None
depends_on = None


def upgrade():
    for stmt in ic.DDL:                                   # all statements are CREATE ... IF NOT EXISTS
        op.execute(stmt)


def downgrade():
    present = set(inspect(op.get_bind()).get_table_names())
    for t in reversed(ic.TABLES):
        if t in present:
            op.drop_table(t)
