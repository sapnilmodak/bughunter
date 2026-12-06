"""Add SSDLC finding workflow (owner, due date, workflow status).

Revision ID: 027
Revises: 026

A side table keyed by finding_id keeps the existing ssdlc_findings table untouched,
so the upgrade is additive and needs no ALTER on a populated table.
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy import inspect

revision = "027"
down_revision = "026"
branch_labels = None
depends_on = None


def upgrade():
    if "ssdlc_finding_workflow" not in inspect(op.get_bind()).get_table_names():
        op.create_table(
            "ssdlc_finding_workflow",
            sa.Column("finding_id", sa.String(), primary_key=True),
            sa.Column("workspace_id", sa.String(), nullable=False),
            sa.Column("owner", sa.String()),
            sa.Column("due_at", sa.Float()),
            sa.Column("workflow_status", sa.String(), nullable=False),
            sa.Column("updated_by", sa.String()),
            sa.Column("updated_at", sa.Float(), nullable=False),
        )
        op.create_index("ix_ssdlc_finding_workflow_workspace", "ssdlc_finding_workflow", ["workspace_id"])


def downgrade():
    try:
        op.drop_table("ssdlc_finding_workflow")
    except Exception:
        pass
