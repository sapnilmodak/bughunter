"""Add Phase 0 platform audit tables (pa_*).

Revision ID: 028
Revises: 027

Additive only; mirrors PlatformAuditService.ensure_schema(). Downgrade drops
only these tables (children first) and never touches existing data.
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy import inspect

revision = "028"
down_revision = "027"
branch_labels = None
depends_on = None

TABLES = ["pa_reports", "pa_events", "pa_evidence", "pa_findings", "pa_relationships", "pa_db_tables", "pa_apis", "pa_items", "pa_stages", "pa_runs"]


def _run_fk():
    return sa.ForeignKey("pa_runs.run_id")


def upgrade():
    existing = set(inspect(op.get_bind()).get_table_names())

    def create(name, *cols):
        if name not in existing:
            op.create_table(name, *cols)

    create("pa_runs", sa.Column("run_id", sa.String(), primary_key=True), sa.Column("status", sa.String(), nullable=False),
           sa.Column("scope_root", sa.String(), nullable=False), sa.Column("workspace_id", sa.String()), sa.Column("created_by", sa.String()),
           sa.Column("created_at", sa.Float(), nullable=False), sa.Column("updated_at", sa.Float(), nullable=False), sa.Column("started_at", sa.Float()),
           sa.Column("completed_at", sa.Float()), sa.Column("cancel_requested", sa.Integer(), nullable=False, server_default="0"),
           sa.Column("summary", sa.Text()), sa.Column("error", sa.Text()))
    create("pa_stages", sa.Column("stage_id", sa.String(), primary_key=True), sa.Column("run_id", sa.String(), _run_fk(), nullable=False),
           sa.Column("name", sa.String(), nullable=False), sa.Column("ordinal", sa.Integer(), nullable=False), sa.Column("status", sa.String(), nullable=False),
           sa.Column("progress", sa.Float(), nullable=False, server_default="0"), sa.Column("started_at", sa.Float()), sa.Column("completed_at", sa.Float()),
           sa.Column("duration_ms", sa.Integer()), sa.Column("error", sa.Text()), sa.Column("retry_count", sa.Integer(), nullable=False, server_default="0"),
           sa.Column("item_count", sa.Integer(), nullable=False, server_default="0"), sa.UniqueConstraint("run_id", "name"))
    create("pa_items", sa.Column("item_id", sa.String(), primary_key=True), sa.Column("run_id", sa.String(), _run_fk(), nullable=False),
           sa.Column("kind", sa.String(), nullable=False), sa.Column("key", sa.String(), nullable=False), sa.Column("name", sa.String(), nullable=False),
           sa.Column("status", sa.String()), sa.Column("verification_status", sa.String(), nullable=False), sa.Column("data", sa.Text(), nullable=False),
           sa.Column("created_at", sa.Float(), nullable=False), sa.UniqueConstraint("run_id", "kind", "key"))
    create("pa_apis", sa.Column("api_id", sa.String(), primary_key=True), sa.Column("run_id", sa.String(), _run_fk(), nullable=False),
           sa.Column("method", sa.String(), nullable=False), sa.Column("path", sa.String(), nullable=False), sa.Column("handler", sa.String()),
           sa.Column("router_file", sa.String(), nullable=False), sa.Column("auth_required", sa.Integer(), nullable=False), sa.Column("permission", sa.String()),
           sa.Column("has_response_model", sa.Integer(), nullable=False), sa.Column("data", sa.Text(), nullable=False),
           sa.UniqueConstraint("run_id", "method", "path", "router_file", "handler"))
    create("pa_db_tables", sa.Column("table_id", sa.String(), primary_key=True), sa.Column("run_id", sa.String(), _run_fk(), nullable=False),
           sa.Column("name", sa.String(), nullable=False), sa.Column("defined_in", sa.String()), sa.Column("in_alembic", sa.Integer(), nullable=False),
           sa.Column("in_runtime_ddl", sa.Integer(), nullable=False), sa.Column("data", sa.Text(), nullable=False), sa.UniqueConstraint("run_id", "name"))
    create("pa_relationships", sa.Column("rel_id", sa.String(), primary_key=True), sa.Column("run_id", sa.String(), _run_fk(), nullable=False),
           sa.Column("src_kind", sa.String(), nullable=False), sa.Column("src_key", sa.String(), nullable=False), sa.Column("dst_kind", sa.String(), nullable=False),
           sa.Column("dst_key", sa.String(), nullable=False), sa.Column("rel_type", sa.String(), nullable=False), sa.Column("basis", sa.String(), nullable=False),
           sa.Column("data", sa.Text(), nullable=False), sa.UniqueConstraint("run_id", "src_kind", "src_key", "dst_kind", "dst_key", "rel_type"))
    create("pa_findings", sa.Column("finding_id", sa.String(), primary_key=True), sa.Column("run_id", sa.String(), _run_fk(), nullable=False),
           sa.Column("fingerprint", sa.String(), nullable=False), sa.Column("kind", sa.String(), nullable=False), sa.Column("title", sa.String(), nullable=False),
           sa.Column("severity", sa.String(), nullable=False), sa.Column("severity_rank", sa.Integer(), nullable=False), sa.Column("component", sa.String()),
           sa.Column("source_path", sa.String()), sa.Column("line", sa.Integer()), sa.Column("description", sa.Text(), nullable=False), sa.Column("impact", sa.Text()),
           sa.Column("remediation", sa.Text()), sa.Column("verification_status", sa.String(), nullable=False),
           sa.Column("status", sa.String(), nullable=False, server_default="open"), sa.Column("status_note", sa.Text()), sa.Column("updated_by", sa.String()),
           sa.Column("created_at", sa.Float(), nullable=False), sa.Column("updated_at", sa.Float(), nullable=False), sa.UniqueConstraint("run_id", "fingerprint"))
    create("pa_evidence", sa.Column("evidence_id", sa.String(), primary_key=True), sa.Column("run_id", sa.String(), _run_fk(), nullable=False),
           sa.Column("stage", sa.String(), nullable=False), sa.Column("owner_kind", sa.String(), nullable=False), sa.Column("owner_key", sa.String(), nullable=False),
           sa.Column("type", sa.String(), nullable=False), sa.Column("path", sa.String(), nullable=False), sa.Column("line_start", sa.Integer()),
           sa.Column("line_end", sa.Integer()), sa.Column("sha256", sa.String()), sa.Column("verification_status", sa.String(), nullable=False),
           sa.Column("collected_at", sa.Float(), nullable=False))
    create("pa_events", sa.Column("event_id", sa.String(), primary_key=True), sa.Column("run_id", sa.String()), sa.Column("actor", sa.String()),
           sa.Column("action", sa.String(), nullable=False), sa.Column("detail", sa.Text()), sa.Column("created_at", sa.Float(), nullable=False))
    create("pa_reports", sa.Column("report_id", sa.String(), primary_key=True), sa.Column("run_id", sa.String(), _run_fk(), nullable=False),
           sa.Column("format", sa.String(), nullable=False), sa.Column("content", sa.Text(), nullable=False), sa.Column("sha256", sa.String(), nullable=False),
           sa.Column("created_by", sa.String()), sa.Column("created_at", sa.Float(), nullable=False))
    for ix, tbl, cols in (("ix_pa_stages_run", "pa_stages", ["run_id"]), ("ix_pa_items_run_kind", "pa_items", ["run_id", "kind"]),
                          ("ix_pa_apis_run", "pa_apis", ["run_id"]), ("ix_pa_db_tables_run", "pa_db_tables", ["run_id"]),
                          ("ix_pa_rel_run", "pa_relationships", ["run_id"]), ("ix_pa_findings_run", "pa_findings", ["run_id", "kind"]),
                          ("ix_pa_evidence_run", "pa_evidence", ["run_id"]), ("ix_pa_events_run", "pa_events", ["run_id"])):
        if tbl not in existing:
            op.create_index(ix, tbl, cols)


def downgrade():
    present = set(inspect(op.get_bind()).get_table_names())
    for t in TABLES:
        if t in present:
            op.drop_table(t)
