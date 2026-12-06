"""Add SSDLC signed approval and time-bound exception records.

Revision ID: 020
Revises: 019
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy import inspect

revision="020"
down_revision="019"
branch_labels=None
depends_on=None

def upgrade():
    if "ssdlc_approvals" not in inspect(op.get_bind()).get_table_names():
        op.create_table("ssdlc_approvals",sa.Column("approval_id",sa.String(),primary_key=True),sa.Column("workspace_id",sa.String(),nullable=False),sa.Column("decision",sa.String(),nullable=False),sa.Column("approver",sa.String(),nullable=False),sa.Column("reason",sa.Text()),sa.Column("expires_at",sa.Float()),sa.Column("created_at",sa.Float(),nullable=False))
        op.create_index("ix_ssdlc_approvals_workspace","ssdlc_approvals",["workspace_id"])

def downgrade():
    try: op.drop_table("ssdlc_approvals")
    except Exception: pass
