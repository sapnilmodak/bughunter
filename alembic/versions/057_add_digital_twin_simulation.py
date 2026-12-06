"""Digital Twin blast-radius/simulation/remediation-impact tables (dt_*) -- Phase 7 Stage 2.

Revision ID: 057
Revises: 056
Create Date: 2026-11-25

Additive; DDL shared with siorf.digital_twin.simulation.DigitalTwinSimulationStage.ensure_schema
through siorf.digital_twin.sim_schema (used for fresh/test databases). This migration applies the
same DDL to an existing, already-migrated database. Downgrade drops only this stage's dt_* tables
(dt_blast_radius_assessments/dt_simulation_jobs/dt_remediation_impacts from this file; Stage 1's
dt_models/dt_sync_jobs/dt_snapshots/dt_quality_assessments and every other module's data are
untouched).

NOTE on revision number (observed, not guessed): `alembic heads` was checked twice early in this
session (once at the start of this stage's work, once immediately before this file was first
written) and both times returned `055 (head)` with no sibling migration present yet. A sibling
Stage-2 agent (business-service/critical-asset/exposure) then landed its own migration "056"
(down_revision "055") on disk while this stage's files were being written -- confirmed by reading
`alembic/versions/056_add_digital_twin_business_exposure.py` directly, which states it also observed
head "055" at the time it was written. Since both files originally pointed at "055", this file's
down_revision was repointed to "056" (after 056 was copied into the container) so the migration
chain stays linear (055 -> 056 -> 057) instead of leaving two competing heads.
"""
from alembic import op
from sqlalchemy import inspect

from siorf.digital_twin import sim_schema as s

revision = "057"
down_revision = "056"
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
