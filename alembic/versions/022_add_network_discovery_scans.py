"""Add network_discovery_scans table (CIDR/IP-range host + port/service discovery)

Revision ID: 022
Revises: 021
Create Date: 2026-08-29 00:00:00.000000

"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy import inspect
from sqlalchemy.exc import ProgrammingError, OperationalError


# revision identifiers, used by Alembic.
revision = '022'
down_revision = '021'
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
    # Network discovery scans - CIDR/IP-range host discovery + TCP/UDP
    # port/service scan runs. Every scan is gated on NETWORK_SCAN_EXECUTION_ENABLED
    # (default off) and on the target being fully contained in an active
    # IP/CIDR row in authorized_targets (see NetworkDiscoveryEngine.run_discovery)
    # before any network I/O.
    create_table_safe(
        'network_discovery_scans',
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
    create_index_safe('ix_network_discovery_scans_target', 'network_discovery_scans', ['target'])
    create_index_safe('ix_network_discovery_scans_status', 'network_discovery_scans', ['status'])


def downgrade():
    try:
        op.drop_index('ix_network_discovery_scans_status', table_name='network_discovery_scans')
        op.drop_index('ix_network_discovery_scans_target', table_name='network_discovery_scans')
        op.drop_table('network_discovery_scans')
    except Exception:
        pass
