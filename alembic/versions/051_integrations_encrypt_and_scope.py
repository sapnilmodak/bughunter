"""Scope the legacy integrations module (siorf/integrations/*: Jira, Slack, GitHub,
HackerOne connectors) to a workspace, and make that scoping available alongside the
encryption-at-rest work already done in siorf/integrations/sync.py.

Revision ID: 051
Revises: 050
Create Date: 2026-11-25

Context (see docs/phase6/PHASE_6_READINESS.md and
docs/phase6/PHASE_6_LEGACY_INTEGRATION_SECURITY_FIX.md): this `integrations` table had
no tenant column at all, so any authenticated user could list/use/update every
integration on the instance regardless of which workspace configured it - unlike the
newer siorf/purpleops/connectors module, which has required a workspace_id on every
row and call since it was built.

What this migration does, and - importantly - does NOT do:
* Adds `integrations.workspace_id` (nullable TEXT, indexed). It is nullable, not
  backfilled, and not required at the database level, because:
    - Existing rows were created with no notion of a workspace at all, so there is no
      correct value to backfill them with; inventing one would misattribute someone's
      integration to the wrong tenant, which is worse than leaving it unscoped.
    - siorf/api/routers/integrations.py (changed in the same change as this migration)
      now REQUIRES workspace_id on every read/write of this table at the API layer, and
      a row with workspace_id IS NULL is therefore only reachable by a platform admin
      (the same "no scope = admin-only" rule migration 026 established for scan_jobs/
      findings, and that the purple-team legacy-run fix - see
      docs/phase6/PHASE_6_COMPLETION_REPORT.md item 3 - used for ungrouped old runs).
    - An operator who wants existing integrations attributed to a specific workspace
      must do that explicitly (`UPDATE integrations SET workspace_id=? WHERE
      integration_id=?`); this migration does not guess.
* Does NOT add a separate "encrypted secret" column. That part of the legacy-integration
  security gap (secrets stored in plaintext) was already fixed in a different way, before
  this migration: siorf/integrations/sync.py's encrypt_config()/decrypt_config() encrypt
  each secret VALUE in place inside the existing `config` JSON TEXT column (prefixed
  "enc:", using siorf.utils.credential_crypto.encrypt_credential - the same Fernet
  helper siorf/purpleops/connectors/service.py uses), rather than storing a whole
  second ciphertext blob column. Any still-plaintext row is migrated to that scheme by
  `encrypt_stored_integrations()` (run once at API startup; idempotent) or, for an
  operator who wants to run it explicitly/with a dry run first instead of relying on
  that automatic pass, scripts/migrate_integration_secrets_encrypt.py. Neither of those
  needs a schema change - this migration only adds the column this one still-open gap
  (tenancy) needed.

Additive and reversible: downgrade drops only the column (and its index) this revision
added.
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy import inspect
from sqlalchemy.exc import ProgrammingError, OperationalError

revision = "051"
down_revision = "050"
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
    if _table_exists("integrations") and not _column_exists("integrations", "workspace_id"):
        try:
            # Nullable on purpose - see module docstring. Existing rows stay NULL
            # (admin-only post-fix) until an operator explicitly assigns them.
            op.add_column("integrations", sa.Column("workspace_id", sa.String(), nullable=True))
            op.create_index("ix_integrations_workspace_id", "integrations", ["workspace_id"])
        except (ProgrammingError, OperationalError):
            pass


def downgrade():
    if not (_table_exists("integrations") and _column_exists("integrations", "workspace_id")):
        return
    # batch mode (not a plain op.drop_column): SQLite has no native DROP COLUMN
    # support in Alembic outside batch mode, which rebuilds the table instead.
    with op.batch_alter_table("integrations") as batch:
        try:
            batch.drop_index("ix_integrations_workspace_id")
        except Exception:
            pass
        batch.drop_column("workspace_id")
