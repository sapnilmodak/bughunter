"""Authorized-target governance: richer scope records + approval workflow + audit.

Revision ID: 073_authorized_target_governance
Revises: 072_payloads_workspace_scope
Create Date: 2026-12-02

Extends the authorized_targets registry so a scope record carries the full
governance context an Admin/CISO needs to approve it: a human name, asset
owner + ownership-verification state, environment classification, the external
authorization reference, the approved testing scope and permitted assessment
categories, and an explicit approval workflow (pending -> approved/rejected)
with who approved it and from when. Adds an append-only authorized_target_audit
table recording every registration/approval/rejection/modification/revocation.

Strictly ADDITIVE and backward-compatible:
  * every new column is nullable or defaulted, so existing rows and the
    existing add_target()/is_authorized() code paths keep working unchanged;
  * all pre-existing rows are backfilled to approval_status='approved' so the
    new "must be approved" gate never retroactively disables a target that was
    already live.
Epoch columns use sa.Float, which maps to DOUBLE PRECISION on PostgreSQL and
FLOAT on SQLite (consistent with migration 063). Idempotent: re-runnable.
"""
import sqlalchemy as sa
from alembic import op

revision = "073_authorized_target_governance"
down_revision = "072_payloads_workspace_scope"
branch_labels = None
depends_on = None


# (column name, SQLAlchemy type, server_default) for authorized_targets.
_NEW_COLUMNS = [
    ("name", sa.String(), None),
    ("asset_owner", sa.String(), None),
    ("ownership_verified", sa.Boolean(), sa.false()),
    ("ownership_reference", sa.Text(), None),
    ("environment", sa.String(), None),
    ("authorization_reference", sa.String(), None),
    ("approved_scope", sa.Text(), None),
    ("approved_categories", sa.Text(), None),   # JSON array of category slugs
    ("approval_status", sa.String(), None),      # pending | approved | rejected
    ("approved_by", sa.String(), None),
    ("approved_at", sa.Float(), None),
    ("authorized_from", sa.Float(), None),
    ("rejected_reason", sa.Text(), None),
    ("updated_at", sa.Float(), None),
]


def upgrade() -> None:
    bind = op.get_bind()
    insp = sa.inspect(bind)

    if "authorized_targets" in insp.get_table_names():
        present = {c["name"] for c in insp.get_columns("authorized_targets")}
        for name, type_, default in _NEW_COLUMNS:
            if name in present:
                continue
            col = sa.Column(name, type_, nullable=True,
                            server_default=default) if default is not None else sa.Column(name, type_, nullable=True)
            op.add_column("authorized_targets", col)

        # Grandfather every pre-existing row to 'approved' so the new approval
        # gate does not retroactively disable targets that were already active.
        op.execute(
            "UPDATE authorized_targets SET approval_status = 'approved' "
            "WHERE approval_status IS NULL"
        )
        # Seed name from engagement_name where a human name was not given.
        op.execute(
            "UPDATE authorized_targets SET name = engagement_name "
            "WHERE name IS NULL"
        )

    # Append-only governance audit trail.
    if "authorized_target_audit" not in insp.get_table_names():
        op.create_table(
            "authorized_target_audit",
            sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
            sa.Column("target_id", sa.String(), nullable=False),
            sa.Column("event", sa.String(), nullable=False),   # registered|approved|rejected|modified|revoked
            sa.Column("actor", sa.String(), nullable=False),
            sa.Column("at", sa.Float(), nullable=False),
            sa.Column("detail", sa.Text(), nullable=True),     # JSON
            sa.PrimaryKeyConstraint("id"),
        )
        existing_idx = set()
    else:
        existing_idx = {i["name"] for i in sa.inspect(bind).get_indexes("authorized_target_audit")}
    if "ix_authorized_target_audit_target_id" not in existing_idx:
        op.create_index("ix_authorized_target_audit_target_id",
                        "authorized_target_audit", ["target_id"])


def downgrade() -> None:
    try:
        op.drop_index("ix_authorized_target_audit_target_id",
                      table_name="authorized_target_audit")
    except Exception:
        pass
    try:
        op.drop_table("authorized_target_audit")
    except Exception:
        pass
    bind = op.get_bind()
    present = {c["name"] for c in sa.inspect(bind).get_columns("authorized_targets")}
    for name, _type, _default in reversed(_NEW_COLUMNS):
        if name in present:
            try:
                op.drop_column("authorized_targets", name)
            except Exception:
                pass
