"""Business service / dependency / critical-asset / exposure tables (dt_*) -- Phase 7 Stage 2.

Revision ID: 056
Revises: 055
Create Date: 2026-11-25

Additive; DDL shared with `siorf.digital_twin.business.BusinessServiceModel` /
`siorf.digital_twin.critical_assets.CriticalAssetService` / `siorf.digital_twin.exposure
.ExposureAnalysisService`'s own `ensure_schema()` overrides through `siorf.digital_twin
.business_schema` (used for fresh/test databases). This migration applies the same DDL to an
existing, already-migrated database (confirmed head at the time this migration was written: "055",
via `docker exec siorf-api alembic heads`). Downgrade drops only this file's own dt_* tables
(dt_models/dt_sync_jobs/dt_sync_conflicts/dt_snapshots/dt_quality_assessments from migration 055, and
every other module's data, are untouched).
"""
from alembic import op
from sqlalchemy import inspect

from siorf.digital_twin import business_schema as s

revision = "056"
down_revision = "055"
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
