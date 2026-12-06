"""Add workspace_id tenancy columns and workspace_quotas / subscriptions

Revision ID: 026
Revises: 025
Create Date: 2026-09-23
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy import inspect
from sqlalchemy.exc import ProgrammingError, OperationalError

revision = "026"
down_revision = "025"
branch_labels = None
depends_on = None


def _table_exists(name: str) -> bool:
    try:
        return name in inspect(op.get_bind()).get_table_names()
    except Exception:
        return False


def _column_exists(table: str, column: str) -> bool:
    try:
        return any(c["name"] == column for c in inspect(op.get_bind()).get_columns(table))
    except Exception:
        return False


def upgrade():
    if _table_exists("scan_jobs") and not _column_exists("scan_jobs", "workspace_id"):
        try:
            op.add_column("scan_jobs", sa.Column("workspace_id", sa.String(), nullable=True))
            op.create_index("ix_scan_jobs_workspace_id", "scan_jobs", ["workspace_id"])
        except (ProgrammingError, OperationalError):
            pass

    if _table_exists("findings") and not _column_exists("findings", "workspace_id"):
        try:
            op.add_column("findings", sa.Column("workspace_id", sa.String(), nullable=True))
            op.create_index("ix_findings_workspace_id", "findings", ["workspace_id"])
        except (ProgrammingError, OperationalError):
            pass

    if not _table_exists("workspace_quotas"):
        op.create_table(
            "workspace_quotas",
            sa.Column("workspace_id", sa.String(), primary_key=True),
            sa.Column("max_scans", sa.Integer(), nullable=True),
            sa.Column("max_users", sa.Integer(), nullable=True),
            sa.Column("updated_at", sa.Float(), nullable=True),
        )

    if not _table_exists("subscriptions"):
        op.create_table(
            "subscriptions",
            sa.Column("workspace_id", sa.String(), primary_key=True),
            sa.Column("stripe_customer_id", sa.String(), nullable=True),
            sa.Column("stripe_subscription_id", sa.String(), nullable=True),
            sa.Column("stripe_session_id", sa.String(), nullable=True),
            sa.Column("status", sa.String(), nullable=False, server_default="inactive"),
            sa.Column("module_packs_json", sa.Text(), nullable=True),
            sa.Column("created_at", sa.Float(), nullable=False),
            sa.Column("updated_at", sa.Float(), nullable=False),
        )


def downgrade():
    try:
        op.drop_table("subscriptions")
    except Exception:
        pass
    try:
        op.drop_table("workspace_quotas")
    except Exception:
        pass
    for table, index in (
        ("findings", "ix_findings_workspace_id"),
        ("scan_jobs", "ix_scan_jobs_workspace_id"),
    ):
        try:
            op.drop_index(index, table_name=table)
        except Exception:
            pass
        try:
            op.drop_column(table, "workspace_id")
        except Exception:
            pass
