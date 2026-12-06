"""Add batch_operations table (siorf/api/routers/batch.py)

Revision ID: 039
Revises: 038
Create Date: 2026-11-23 00:00:00.000000

The batch router (POST /api/v1/batch, GET /api/v1/batch/status/{batch_id},
GET /api/v1/batch/history) has read/written this table since it was added,
but no migration ever created it — every call fell back to a swallowed
INSERT exception (batch still ran) and a 500 from status/history (no table
to SELECT from). This migration only adds the missing table; the router is
unchanged.
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy import inspect
from sqlalchemy.exc import ProgrammingError, OperationalError


# revision identifiers, used by Alembic.
revision = '039'
down_revision = '038'
branch_labels = None
depends_on = None


def table_exists(table_name: str) -> bool:
    """Check if a table exists in the database."""
    try:
        bind = op.get_bind()
        inspector = inspect(bind)
        return table_name in inspector.get_table_names()
    except Exception:
        return False


def create_table_safe(table_name: str, *args, **kwargs):
    """Safely create a table, ignoring if it already exists."""
    try:
        if not table_exists(table_name):
            op.create_table(table_name, *args, **kwargs)
    except (ProgrammingError, OperationalError) as e:
        error_msg = str(e).lower()
        if 'already exists' in error_msg or 'duplicate' in error_msg:
            pass
        else:
            raise


def create_index_safe(index_name: str, table_name: str, columns: list):
    """Safely create an index, ignoring if it already exists."""
    try:
        if not table_exists(table_name):
            return
        bind = op.get_bind()
        inspector = inspect(bind)
        existing_indexes = [idx['name'] for idx in inspector.get_indexes(table_name)]
        if index_name not in existing_indexes:
            op.create_index(index_name, table_name, columns)
    except Exception:
        pass


def upgrade():
    create_table_safe(
        'batch_operations',
        sa.Column('batch_id', sa.String(), nullable=False),
        sa.Column('user_id', sa.String(), nullable=False),
        sa.Column('status', sa.String(), nullable=False),
        sa.Column('operations', sa.Text(), nullable=True),
        sa.Column('results', sa.Text(), nullable=True),
        sa.Column('success_count', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('error_count', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('created_at', sa.Float(), nullable=False),
        sa.Column('updated_at', sa.Float(), nullable=False),
        sa.PrimaryKeyConstraint('batch_id')
    )
    create_index_safe('ix_batch_operations_user_id', 'batch_operations', ['user_id'])
    create_index_safe('ix_batch_operations_created_at', 'batch_operations', ['created_at'])


def downgrade():
    try:
        op.drop_index('ix_batch_operations_created_at', table_name='batch_operations')
        op.drop_index('ix_batch_operations_user_id', table_name='batch_operations')
        op.drop_table('batch_operations')
    except Exception:
        pass
