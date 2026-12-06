"""Platform audit targets: audit runs can target a git repository, an uploaded ZIP or a server folder, not only this repository.

Revision ID: 032
Revises: 031

Adds pa_runs.target_type / target_ref / target_branch / scope_key. Additive and idempotent (columns are only added when missing, so it is
safe on databases where siorf.platform_audit.service.ensure_schema already added them at runtime). Existing rows become target_type='self'.
"""
import sqlalchemy as sa
from alembic import op
from sqlalchemy import inspect

revision = "032"
down_revision = "031"
branch_labels = None
depends_on = None

COLUMNS = [
    ("target_type", sa.Column("target_type", sa.String(), nullable=False, server_default="self")),
    ("target_ref", sa.Column("target_ref", sa.String(), nullable=True)),
    ("target_branch", sa.Column("target_branch", sa.String(), nullable=True)),
    ("scope_key", sa.Column("scope_key", sa.String(), nullable=False, server_default="self")),
]


def _have() -> set:
    insp = inspect(op.get_bind())
    if "pa_runs" not in insp.get_table_names():
        return {"__no_table__"}
    return {c["name"] for c in insp.get_columns("pa_runs")}


def upgrade():
    have = _have()
    if "__no_table__" in have:
        return                                    # table is created with these columns by migration 028 / ensure_schema
    for name, col in COLUMNS:
        if name not in have:
            op.add_column("pa_runs", col)


def downgrade():
    have = _have()
    if "__no_table__" in have:
        return
    with op.batch_alter_table("pa_runs") as batch:
        for name, _ in reversed(COLUMNS):
            if name in have:
                batch.drop_column(name)
