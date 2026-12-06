"""Store security-relevant epoch timestamps in double precision (PostgreSQL).

Revision ID: 063
Revises: 062
Create Date: 2026-11-26

PostgreSQL REAL is float4: at today's epoch values its step is 128 seconds. That
broke audit hash-chain verification (the hash covers the exact ``created_at``),
and moved expiry, revocation and staleness times by up to about a minute.

Converting widens the stored, already rounded value; the lost precision cannot be
recovered. Audit rows written before this migration therefore cannot have their
content re-verified. They are marked ``time_precision_lost`` so verification
reports them as unverifiable; their timestamps and hashes are not rewritten. One
chained audit entry is appended naming the last marked row: verification accepts
the marks only when that entry follows them.

SQLite REAL is already double precision, so nothing changes there. Downgrade is a
no-op: narrowing the columns again would destroy data.
"""
import json
import time

from alembic import op
import sqlalchemy as sa
from sqlalchemy import inspect

from siorf.utils.audit_chain import PRECISION_BOUNDARY_ACTION, compute_entry_hash

revision = "063"
down_revision = "062"
branch_labels = None
depends_on = None

_COLUMNS = {
    "audits": ("created_at",),
    "refresh_tokens": ("expires_at", "created_at"),
    "file_shares": ("expires_at", "created_at"),
    "binary_analyses": ("created_at", "updated_at"),
    "authorized_targets": ("added_at", "expires_at", "revoked_at"),
    "poc_execution_log": ("executed_at",),
}
_FLAG = "time_precision_lost"


def _single_precision(table: str) -> set:
    rows = op.get_bind().execute(
        sa.text(
            "SELECT column_name FROM information_schema.columns "
            "WHERE table_schema = current_schema() AND table_name = :table AND data_type = 'real'"
        ),
        {"table": table},
    )
    return {row[0] for row in rows}


def _append_boundary() -> None:
    connection = op.get_bind()
    count, last_id = connection.execute(
        sa.text(f"SELECT COUNT(*), MAX(id) FROM audits WHERE {_FLAG}")).one()
    if not count:
        return
    previous_hash = connection.execute(
        sa.text("SELECT entry_hash FROM audits ORDER BY id DESC LIMIT 1")).scalar()
    detail = {"migration": revision, "last_unverifiable_id": last_id, "unverifiable_rows": count}
    created_at = time.time()
    connection.execute(
        sa.text(
            "INSERT INTO audits (actor, action, detail, created_at, entry_hash, previous_hash) "
            "VALUES (:actor, :action, :detail, :created_at, :entry_hash, :previous_hash)"),
        {
            "actor": "system", "action": PRECISION_BOUNDARY_ACTION, "detail": json.dumps(detail),
            "created_at": created_at, "previous_hash": previous_hash,
            "entry_hash": compute_entry_hash(
                "system", PRECISION_BOUNDARY_ACTION, detail, created_at, previous_hash),
        },
    )


def upgrade():
    if op.get_bind().dialect.name != "postgresql":
        return
    inspector = inspect(op.get_bind())
    tables = set(inspector.get_table_names())
    mark_audits = False
    if "audits" in tables:
        columns = {column["name"] for column in inspector.get_columns("audits")}
        # No audit write may slip in between marking the rows and widening the column.
        op.execute("LOCK TABLE audits IN ACCESS EXCLUSIVE MODE")
        if _FLAG not in columns:
            op.add_column("audits", sa.Column(_FLAG, sa.Boolean(), nullable=False, server_default=sa.false()))
        # Only hash-chained rows stored in single precision. Without the hash
        # columns no row is chained, so there is nothing to mark.
        mark_audits = "entry_hash" in columns and "created_at" in _single_precision("audits")
        if mark_audits:
            op.execute(f"UPDATE audits SET {_FLAG} = TRUE WHERE entry_hash IS NOT NULL")
    for table, wanted in _COLUMNS.items():
        if table not in tables:
            continue
        narrow = _single_precision(table)
        changes = [f"ALTER COLUMN {column} TYPE DOUBLE PRECISION" for column in wanted if column in narrow]
        if changes:
            op.execute(f"ALTER TABLE {table} {', '.join(changes)}")
    if mark_audits:
        _append_boundary()  # after the column holds the full timestamp


def downgrade():
    pass
