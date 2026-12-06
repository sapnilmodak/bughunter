"""Malware Blast-Radius Correlation tables (bz_*).

Revision ID: 048
Revises: 047

Additive; DDL shared with siorf.blast_radius.service.BlastRadiusService.ensure_schema through
siorf.blast_radius.schema. Downgrade drops only the bz_* tables (rs_*, id_*, ic_* and every other
module's data is untouched).
"""
from alembic import op
from sqlalchemy import inspect

from siorf.blast_radius import schema as s

revision = "048"
down_revision = "047"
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
