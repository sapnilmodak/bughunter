"""Billing entitlements: administrator module-pack grants and the scan usage ledger.

Revision ID: 068_entitlements
Revises: 067_durable_scan_queue
Create Date: 2026-11-26

Additive; DDL shared with siorf.billing.entitlements through siorf.billing.schema. Quotas use the existing workspace_quotas
table (026). Downgrade drops only the two tables added here.
"""
from alembic import op
from sqlalchemy import inspect

from siorf.billing.schema import DDL, TABLES

revision = "068_entitlements"
down_revision = "067_durable_scan_queue"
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
