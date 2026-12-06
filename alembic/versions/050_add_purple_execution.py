"""Phase 6 / 4D: execution engine (px_executions) and the px_validations.execution_id link.

Revision ID: 050
Revises: 049
Create Date: 2026-11-25

Additive. `px_executions` DDL is shared with `siorf.purpleops.schema` (used by
`PXBase.ensure_schema()` for fresh/test databases) through `TABLES_050`; this
migration applies the same DDL to an existing, already-migrated database and also
adds the one column (`px_validations.execution_id`) that a scenario needs to point
at the execution record a linked Phase 4C module produced. `execution_id` is
nullable and not backfilled: validations created before this migration never had
a linked module execution, so there is nothing to backfill it with (same
reasoning as migration 051's `integrations.workspace_id`). Downgrade drops only
`px_executions` and the added column; nothing else is touched.
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy import inspect
from sqlalchemy.exc import OperationalError, ProgrammingError

from siorf.purpleops import schema as s

revision = "050"
down_revision = "049"
branch_labels = None
depends_on = None


def upgrade():
    for stmt in s.TABLES_050:
        op.execute(stmt)
    bind = op.get_bind()
    inspector = inspect(bind)
    if "px_validations" in inspector.get_table_names():
        columns = {c["name"] for c in inspector.get_columns("px_validations")}
        if "execution_id" not in columns:
            try:
                op.add_column("px_validations", sa.Column("execution_id", sa.String(), nullable=True))
            except (OperationalError, ProgrammingError) as exc:
                if "already exists" not in str(exc).lower() and "duplicate" not in str(exc).lower():
                    raise


def downgrade():
    bind = op.get_bind()
    inspector = inspect(bind)
    if "px_validations" in inspector.get_table_names():
        columns = {c["name"] for c in inspector.get_columns("px_validations")}
        if "execution_id" in columns:
            op.drop_column("px_validations", "execution_id")
    present = set(inspector.get_table_names())
    for t in reversed(s.TABLE_NAMES_050):
        if t in present:
            op.drop_table(t)
