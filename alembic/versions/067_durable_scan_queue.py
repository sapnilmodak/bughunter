"""Database-backed scan queue and maintenance leader lease.

Revision ID: 067_durable_scan_queue
Revises: 066_identity_mfa_scim
Create Date: 2026-11-26

Adds two new tables only. Downgrade drops them, discarding queued work.
"""
from alembic import op

from siorf.durable_queue.schema import ddl

revision = "067_durable_scan_queue"
down_revision = "066_identity_mfa_scim"
branch_labels = None
depends_on = None


def upgrade() -> None:
    for statement in ddl(op.get_bind().dialect.name == "postgresql"):
        op.execute(statement)


def downgrade() -> None:
    op.execute("DROP TABLE IF EXISTS scan_queue_jobs")
    op.execute("DROP TABLE IF EXISTS scan_queue_leaders")
