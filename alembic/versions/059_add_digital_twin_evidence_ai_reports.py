"""Digital Twin evidence links / AI assistant runs / reports tables (dt_*) -- Phase 7 Stage 3
(final backend stage: Twin Evidence Service, AI Digital Twin Assistant, Reporting Engine).

Revision ID: 059
Revises: 058
Create Date: 2026-11-26

Additive; DDL shared with `siorf.digital_twin.evidence_link.TwinEvidenceService.ensure_schema` (and
its sibling services `siorf.digital_twin.ai_assistant.TwinAIAssistant` /
`siorf.digital_twin.reporting.TwinReportingService`, all three via
`siorf.digital_twin.evidence_schema`, used for fresh/test databases). This migration applies the same
DDL to an existing, already-migrated database. Downgrade drops only this stage's dt_* tables
(dt_evidence_links/dt_ai_runs/dt_reports; every earlier stage's tables are untouched).

Revision number confirmed for real: `docker exec siorf-api alembic heads` was run at the start of this
agent's work and returned "058 (head)" with no sibling migration present on disk or in the container,
so down_revision is "058" with no re-pointing needed.
"""
from alembic import op
from sqlalchemy import inspect

from siorf.digital_twin import evidence_schema as s

revision = "059"
down_revision = "058"
branch_labels = None
depends_on = None


def upgrade():
    for stmt in s.TABLES:
        op.execute(stmt)


def downgrade():
    present = set(inspect(op.get_bind()).get_table_names())
    for t in reversed(s.TABLE_NAMES):
        if t in present:
            op.drop_table(t)
