"""Digital Twin core tables (dt_*) -- Phase 7 Stage 1.

Revision ID: 055
Revises: 054
Create Date: 2026-11-25

Additive; DDL shared with siorf.digital_twin.base.DigitalTwinBase.ensure_schema through
siorf.digital_twin.schema (used for fresh/test databases). This migration applies the same DDL to an
existing, already-migrated database. Downgrade drops only the dt_* tables (rs_*, px_*, bz_*, id_*,
ic_* and every other module's data is untouched).
"""
from alembic import op
from sqlalchemy import inspect

from siorf.digital_twin import schema as s

revision = "055"
down_revision = "054"
branch_labels = None
depends_on = None


def upgrade():
    for stmt in s.TABLES:
        op.execute(stmt)


def downgrade():
    present = set(inspect(op.get_bind()).get_table_names())
    for t in reversed(s.TABLE_NAMES):
        if t in present:
            op.drop_table(t)
