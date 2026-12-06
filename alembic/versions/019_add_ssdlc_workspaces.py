"""Add persistent SSDLC assurance workflow tables.

Revision ID: 019
Revises: 018
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy import inspect

revision = "019"
down_revision = "018"
branch_labels = None
depends_on = None

def upgrade():
    tables = inspect(op.get_bind()).get_table_names()
    if "ssdlc_workspaces" not in tables:
        op.create_table("ssdlc_workspaces", sa.Column("workspace_id", sa.String(), primary_key=True), sa.Column("intake_id", sa.String()), sa.Column("name", sa.String(), nullable=False), sa.Column("status", sa.String(), nullable=False), sa.Column("release_name", sa.String()), sa.Column("framework_inventory", sa.Text(), nullable=False), sa.Column("phases", sa.Text(), nullable=False), sa.Column("risk_summary", sa.Text(), nullable=False), sa.Column("created_by", sa.String()), sa.Column("updated_by", sa.String()), sa.Column("created_at", sa.Float(), nullable=False), sa.Column("updated_at", sa.Float(), nullable=False))
    if "ssdlc_evidence" not in tables:
        op.create_table("ssdlc_evidence", sa.Column("evidence_id", sa.String(), primary_key=True), sa.Column("workspace_id", sa.String(), nullable=False), sa.Column("phase_id", sa.String(), nullable=False), sa.Column("control_id", sa.String(), nullable=False), sa.Column("status", sa.String(), nullable=False), sa.Column("evidence_type", sa.String(), nullable=False), sa.Column("reference", sa.Text()), sa.Column("notes", sa.Text()), sa.Column("created_by", sa.String()), sa.Column("created_at", sa.Float(), nullable=False))
    if "ssdlc_findings" not in tables:
        op.create_table("ssdlc_findings", sa.Column("finding_id", sa.String(), primary_key=True), sa.Column("workspace_id", sa.String(), nullable=False), sa.Column("title", sa.String(), nullable=False), sa.Column("severity", sa.String(), nullable=False), sa.Column("status", sa.String(), nullable=False), sa.Column("mappings", sa.Text(), nullable=False), sa.Column("evidence_ids", sa.Text(), nullable=False), sa.Column("remediation", sa.Text()), sa.Column("retest_status", sa.String(), nullable=False), sa.Column("created_by", sa.String()), sa.Column("created_at", sa.Float(), nullable=False), sa.Column("updated_at", sa.Float(), nullable=False))
    for name, table, columns in [("ix_ssdlc_evidence_workspace", "ssdlc_evidence", ["workspace_id"]), ("ix_ssdlc_findings_workspace", "ssdlc_findings", ["workspace_id"])]:
        try: op.create_index(name, table, columns)
        except Exception: pass

def downgrade():
    for table in ("ssdlc_findings", "ssdlc_evidence", "ssdlc_workspaces"):
        try: op.drop_table(table)
        except Exception: pass
