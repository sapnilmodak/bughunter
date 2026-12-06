"""Add cspm_scans table (Terraform / CloudFormation / Helm misconfig scans)

Revision ID: 015
Revises: 014
Create Date: 2026-07-12 00:00:00.000000

"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy import inspect
from sqlalchemy.exc import ProgrammingError, OperationalError


# revision identifiers, used by Alembic.
revision = '015'
down_revision = '014'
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
    # CSPM scans - Terraform (.tf/.tf.json), CloudFormation (JSON/YAML), and
    # Helm chart misconfiguration scanning. scan_mode distinguishes which of
    # the three modes produced a given row: "terraform" | "cloudformation" | "helm".
    create_table_safe(
        'cspm_scans',
        sa.Column('scan_id', sa.String(), nullable=False),
        sa.Column('scan_mode', sa.String(), nullable=False),
        sa.Column('file_path', sa.String(), nullable=False),
        sa.Column('file_hash', sa.String(), nullable=False),
        sa.Column('status', sa.String(), nullable=False),
        sa.Column('results', sa.Text(), nullable=True),
        sa.Column('progress', sa.Text(), nullable=True),
        sa.Column('statistics', sa.Text(), nullable=True),
        sa.Column('created_at', sa.Float(), nullable=False),
        sa.Column('updated_at', sa.Float(), nullable=False),
        sa.PrimaryKeyConstraint('scan_id')
    )
    create_index_safe('ix_cspm_scans_status', 'cspm_scans', ['status'])
    create_index_safe('ix_cspm_scans_mode', 'cspm_scans', ['scan_mode'])


def downgrade():
    try:
        op.drop_index('ix_cspm_scans_mode', table_name='cspm_scans')
        op.drop_index('ix_cspm_scans_status', table_name='cspm_scans')
        op.drop_table('cspm_scans')
    except Exception:
        pass
