"""Platform audit: uploaded test and coverage reports (pa_test_reports).

Revision ID: 061
Revises: 060

Additive and idempotent: the table and its indexes are only created when missing, so it is safe on databases where
siorf.platform_audit.service.ensure_schema already created them at runtime. Downgrade drops only this table.
"""
import sqlalchemy as sa
from alembic import op
from sqlalchemy import inspect

revision = "061"
down_revision = "060"
branch_labels = None
depends_on = None

TABLE = "pa_test_reports"
INDEXES = (("ix_pa_test_reports_run", ["run_id"]), ("ix_pa_test_reports_scope", ["scope_key", "uploaded_at"]))


def upgrade():
    insp = inspect(op.get_bind())
    if TABLE not in insp.get_table_names():
        op.create_table(
            "pa_test_reports",                       # literal, so static schema discovery sees this table is in Alembic
            sa.Column("report_id", sa.String(), primary_key=True), sa.Column("run_id", sa.String(), nullable=False),
            sa.Column("scope_key", sa.String(), nullable=False), sa.Column("workspace_id", sa.String()), sa.Column("uploaded_by", sa.String()),
            sa.Column("uploaded_at", sa.Float(precision=53), nullable=False), sa.Column("commit_id", sa.String()), sa.Column("run_commit", sa.String()),
            sa.Column("files", sa.Text(), nullable=False), sa.Column("totals", sa.Text(), nullable=False), sa.Column("failures", sa.Text(), nullable=False),
            sa.Column("outcomes", sa.Text(), nullable=False), sa.Column("coverage", sa.Text()), sa.Column("warnings", sa.Text(), nullable=False),
        )
    have = {i["name"] for i in inspect(op.get_bind()).get_indexes(TABLE)}
    for name, cols in INDEXES:
        if name not in have:
            op.create_index(name, TABLE, cols)


def downgrade():
    if TABLE in inspect(op.get_bind()).get_table_names():
        op.drop_table(TABLE)
