"""Add recon_scans table (subdomain/IP/port/API-endpoint/directory discovery)

Revision ID: 009
Revises: 008
Create Date: 2026-07-11 00:00:00.000000

"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy import inspect
from sqlalchemy.exc import ProgrammingError, OperationalError


# revision identifiers, used by Alembic.
revision = '009'
down_revision = '008'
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
    # Recon scans - subdomain/IP/port/API-endpoint/directory discovery runs.
    # Every scan is gated on the target being an active row in
    # authorized_targets (see ReconEngine.run_recon) before any network I/O.
    create_table_safe(
        'recon_scans',
        sa.Column('scan_id', sa.String(), nullable=False),
        sa.Column('target', sa.String(), nullable=False),
        sa.Column('status', sa.String(), nullable=False),
        sa.Column('results', sa.Text(), nullable=True),
        sa.Column('progress', sa.Text(), nullable=True),
        sa.Column('statistics', sa.Text(), nullable=True),
        sa.Column('created_by', sa.String(), nullable=True),
        sa.Column('created_at', sa.Float(), nullable=False),
        sa.Column('updated_at', sa.Float(), nullable=False),
        sa.PrimaryKeyConstraint('scan_id')
    )
    create_index_safe('ix_recon_scans_target', 'recon_scans', ['target'])
    create_index_safe('ix_recon_scans_status', 'recon_scans', ['status'])


def downgrade():
    try:
        op.drop_index('ix_recon_scans_status', table_name='recon_scans')
        op.drop_index('ix_recon_scans_target', table_name='recon_scans')
        op.drop_table('recon_scans')
    except Exception:
        pass
