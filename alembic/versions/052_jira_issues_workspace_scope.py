"""Scope the legacy `jira_issues` cache table to a workspace.

Revision ID: 052
Revises: 051
Create Date: 2026-11-25

Context: `GET /api/v1/integrations/jira/issues` had no tenant filter at all - any
authenticated user with FINDINGS_READ could see every JIRA issue key/summary/status
created by every workspace on the instance. Unlike `integration_links` (which can be
scoped purely by joining on `integration_links.integration_id -> integrations.workspace_id`,
no schema change needed - see the router fix in the same change as this migration),
`jira_issues` carries no integration_id at all, only `scan_id`/`finding_id`, so it needs
its own workspace_id column.

Same non-destructive convention as migration 051: nullable, not backfilled (no correct
value exists for pre-existing rows), and the API layer (siorf/api/routers/integrations.py,
changed alongside this migration) now requires workspace_id on every read of this table,
with a NULL row admin-only post-fix - this migration does not guess an owner.

Additive and reversible: downgrade drops only the column (and its index) this revision added.
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy import inspect
from sqlalchemy.exc import ProgrammingError, OperationalError

revision = "052"
down_revision = "051"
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
    if _table_exists("jira_issues") and not _column_exists("jira_issues", "workspace_id"):
        try:
            op.add_column("jira_issues", sa.Column("workspace_id", sa.String(), nullable=True))
            op.create_index("ix_jira_issues_workspace_id", "jira_issues", ["workspace_id"])
        except (ProgrammingError, OperationalError):
            pass


def downgrade():
    if not (_table_exists("jira_issues") and _column_exists("jira_issues", "workspace_id")):
        return
    with op.batch_alter_table("jira_issues") as batch:
        try:
            batch.drop_index("ix_jira_issues_workspace_id")
        except Exception:
            pass
        batch.drop_column("workspace_id")
