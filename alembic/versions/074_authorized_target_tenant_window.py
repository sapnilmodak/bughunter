"""Authorized-target tenant isolation + per-target maintenance windows.

Revision ID: 074_auth_target_tenant_window
Revises: 073_authorized_target_governance
Create Date: 2026-12-03

Adds the two schema columns the centralized target-authorization service
(siorf/core/target_authorization.py) needs to enforce two spec requirements
it currently cannot express per-target:

  * ``workspace_id`` (TEXT, nullable, indexed) — tenant isolation. NULL means
    a global / legacy scope record visible to every workspace, consistent with
    how 072 scoped custom_payloads. The enforcement service treats a non-NULL
    workspace_id as "this authorization is only valid inside that workspace".

  * ``maintenance_windows`` (TEXT, nullable) — a JSON array of
    ``{"start_epoch": <float>, "end_epoch": <float>, "tz": <str|null>}`` objects
    giving per-target approved testing windows. NULL (or an empty array) means
    no per-target restriction, so the service falls back to its global
    env-configured window.

Strictly ADDITIVE and backward-compatible: both columns are nullable with no
server default, so existing rows and every existing code path keep working
unchanged. Idempotent: re-runnable. Downgrade drops the index and both columns.
"""
import sqlalchemy as sa
from alembic import op

revision = "074_auth_target_tenant_window"
down_revision = "073_authorized_target_governance"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    insp = sa.inspect(bind)
    if "authorized_targets" not in insp.get_table_names():
        return

    present = {c["name"] for c in insp.get_columns("authorized_targets")}
    if "workspace_id" not in present:
        op.add_column("authorized_targets", sa.Column("workspace_id", sa.Text(), nullable=True))
    if "maintenance_windows" not in present:
        op.add_column("authorized_targets", sa.Column("maintenance_windows", sa.Text(), nullable=True))

    existing_idx = {i["name"] for i in sa.inspect(bind).get_indexes("authorized_targets")}
    if "ix_authorized_targets_workspace_id" not in existing_idx:
        op.create_index("ix_authorized_targets_workspace_id", "authorized_targets", ["workspace_id"])


def downgrade() -> None:
    bind = op.get_bind()
    try:
        op.drop_index("ix_authorized_targets_workspace_id", table_name="authorized_targets")
    except Exception:
        pass
    present = {c["name"] for c in sa.inspect(bind).get_columns("authorized_targets")}
    for name in ("maintenance_windows", "workspace_id"):
        if name in present:
            try:
                op.drop_column("authorized_targets", name)
            except Exception:
                pass
