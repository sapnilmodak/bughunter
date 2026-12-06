"""Digital Twin predictive risk / propagation / remediation prioritization / forecasting tables
(dt_*) -- Phase 7 Stage 2.

Revision ID: 058
Revises: 057
Create Date: 2026-11-26

Additive; DDL shared with `siorf.digital_twin.twin_risk.RiskIntelligence.ensure_schema` (and its
sibling services' own `ensure_schema`) through `siorf.digital_twin.risk_schema` (used for fresh/test
databases). This migration applies the same DDL to an existing, already-migrated database. Downgrade
drops only this agent's dt_* tables (dt_risk_assessments/dt_risk_propagation_runs/
dt_remediation_rankings/dt_forecasts from this file; Stage 1's dt_models/dt_sync_jobs/dt_snapshots/
dt_quality_assessments and the two sibling Stage-2 agents' tables -- dt_exposures/
dt_business_services/dt_critical_assets/dt_blast_radius_assessments/dt_simulation_jobs/
dt_remediation_impacts -- are untouched).

NOTE on revision number (observed, not guessed): `alembic heads` was checked at the start of this
agent's work and returned "055 (head)" with no sibling migration present yet on disk or in the
container. By the time this file was written, BOTH parallel Stage-2 agents had landed their own
migrations (`056_add_digital_twin_business_exposure.py`, down_revision "055", and
`057_add_digital_twin_simulation.py`, down_revision "056" -- see that file's own note on how it
re-pointed itself once "056" appeared), and a direct `alembic heads` re-check inside the running
`siorf-api` container returned "057 (head)". This file's down_revision is therefore "057", not "055",
so the chain stays linear (055 -> 056 -> 057 -> 058) instead of creating a competing head. If a
fourth migration lands on top of "057" before this one is applied, this file's down_revision will need
the same kind of re-pointing the sibling agents already did -- flagged here for whoever applies it.
"""
from alembic import op
from sqlalchemy import inspect

from siorf.digital_twin import risk_schema as s

revision = "058"
down_revision = "057"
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
