"""PoC preview confirmation tokens, shared by every process/worker.

Revision ID: 071_poc_confirmations
Revises: 070_queue_expansion
Create Date: 2026-11-27

Additive. Downgrade drops the table.
"""
from alembic import op

from siorf.durable_queue.schema import ddl_071

revision = "071_poc_confirmations"
down_revision = "070_queue_expansion"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    for statement in ddl_071(bind.dialect.name == "postgresql"):
        op.execute(statement)


def downgrade() -> None:
    op.execute("DROP TABLE IF EXISTS poc_confirmations")
