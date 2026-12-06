"""Campaign report history (cg_reports).

Revision ID: 049
Revises: 048

Persists every generated campaign executive report (full JSON body + digest) so past reports can be listed and
re-fetched instead of only recomputed live. Append-only, same convention as cg_events/cg_custody. Additive;
downgrade drops only cg_reports.
"""
from alembic import op
from sqlalchemy import inspect

from siorf.campaigns import schema as s

revision = "049"
down_revision = "048"
branch_labels = None
depends_on = None


def upgrade():
    for stmt in s.REPORTS_DDL:
        op.execute(stmt)
    postgres = op.get_bind().dialect.name == "postgresql"
    if postgres:
        op.execute("CREATE OR REPLACE FUNCTION cg_block_mutation() RETURNS trigger AS $$ BEGIN RAISE EXCEPTION 'cg: % on % is not allowed (append-only)', TG_OP, TG_TABLE_NAME; END; $$ LANGUAGE plpgsql")
        op.execute("DROP TRIGGER IF EXISTS cg_reports_ro ON cg_reports")
        op.execute("CREATE TRIGGER cg_reports_ro BEFORE UPDATE OR DELETE ON cg_reports FOR EACH ROW EXECUTE FUNCTION cg_block_mutation()")
    else:
        for action in ("UPDATE", "DELETE"):
            op.execute(f"CREATE TRIGGER IF NOT EXISTS cg_reports_no_{action.lower()} BEFORE {action} ON cg_reports BEGIN SELECT RAISE(ABORT, 'cg: cg_reports is append-only'); END")


def downgrade():
    present = set(inspect(op.get_bind()).get_table_names())
    if "cg_reports" in present:
        op.drop_table("cg_reports")
