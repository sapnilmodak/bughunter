"""Queue expansion: replay policy and owner per job; shared login lockout, live events,
repository reviews and bulk exports.

Revision ID: 070_queue_expansion
Revises: 069_finding_imports
Create Date: 2026-11-27

Additive. Downgrade drops the new tables and columns.
"""
import sqlalchemy as sa
from alembic import op

from siorf.durable_queue.schema import columns_070, ddl_070

revision = "070_queue_expansion"
down_revision = "069_finding_imports"
branch_labels = None
depends_on = None

_TABLES = ("auth_login_attempts", "queue_live_events", "queue_runtime_state",
           "repo_review_jobs", "bulk_export_jobs")


def upgrade() -> None:
    bind = op.get_bind()
    present = {c["name"] for c in sa.inspect(bind).get_columns("scan_queue_jobs")}
    for name, definition in columns_070():
        if name not in present:
            op.execute(f"ALTER TABLE scan_queue_jobs ADD COLUMN {name} {definition}")
    for statement in ddl_070(bind.dialect.name == "postgresql"):
        op.execute(statement)


def downgrade() -> None:
    for table in _TABLES:
        op.execute(f"DROP TABLE IF EXISTS {table}")
    for name, _definition in columns_070():
        op.execute(f"ALTER TABLE scan_queue_jobs DROP COLUMN {name}")
