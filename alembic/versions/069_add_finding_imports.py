"""Third-party report imports (SARIF, Nessus, Burp and other tool reports).

Revision ID: 069_finding_imports
Revises: 068_entitlements
Create Date: 2026-11-27

Additive; DDL shared with siorf.finding_imports.store through siorf.finding_imports.schema.
Downgrade drops only the two tables added here.
"""
from alembic import op
from sqlalchemy import inspect

from siorf.finding_imports.schema import DDL, TABLES

revision = "069_finding_imports"
down_revision = "068_entitlements"
branch_labels = None
depends_on = None


def upgrade():
    for statement in DDL:
        op.execute(statement)


def downgrade():
    present = set(inspect(op.get_bind()).get_table_names())
    for table in reversed(TABLES):
        if table in present:
            op.drop_table(table)
