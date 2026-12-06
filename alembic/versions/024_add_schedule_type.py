"""Add schedule_type column to schedules

Revision ID: 024
Revises: 023
Create Date: 2026-08-29 00:00:00.000000

"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy import inspect


# revision identifiers, used by Alembic.
revision = '024'
down_revision = '023'
branch_labels = None
depends_on = None


def _column_exists(table_name: str, column_name: str) -> bool:
    try:
        bind = op.get_bind()
        inspector = inspect(bind)
        return any(col['name'] == column_name for col in inspector.get_columns(table_name))
    except Exception:
        return False


def _index_exists(table_name: str, index_name: str) -> bool:
    try:
        bind = op.get_bind()
        inspector = inspect(bind)
        return any(idx['name'] == index_name for idx in inspector.get_indexes(table_name))
    except Exception:
        return False


def upgrade():
    # Mirrors siorf/storage/migrations/0007_add_schedule_type.py (the
    # SQLite-dev bootstrap path) - see that file's docstring for why this
    # column exists: a schedule can now drive a network_discovery scan or a
    # scanner_modules run, not only the traditional web scan pipeline.
    #
    # Both steps are existence-checked (not just try/except-wrapped) before
    # executing, matching create_table_safe/create_index_safe's convention
    # in every other migration in this file series. On Postgres, a failed
    # statement poisons the *entire* transaction until rollback - unlike
    # SQLite, catching the Python exception from a duplicate-object error
    # does NOT let the migration keep going; every statement after it
    # (including alembic's own version-bookkeeping UPDATE) fails too. A
    # partial/retried run of this exact migration hit exactly that.
    if not _column_exists('schedules', 'schedule_type'):
        op.add_column('schedules', sa.Column('schedule_type', sa.String(), nullable=False, server_default='web_scan'))
    if not _index_exists('schedules', 'ix_schedules_schedule_type'):
        op.create_index('ix_schedules_schedule_type', 'schedules', ['schedule_type'])


def downgrade():
    try:
        op.drop_index('ix_schedules_schedule_type', table_name='schedules')
        op.drop_column('schedules', 'schedule_type')
    except Exception:
        pass
