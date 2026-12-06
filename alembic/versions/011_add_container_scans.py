"""Add container_scans table (Dockerfile lint / image CVE / K8s manifest misconfig scans)

Revision ID: 011
Revises: 010
Create Date: 2026-07-12 00:00:00.000000

"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy import inspect
from sqlalchemy.exc import ProgrammingError, OperationalError


# revision identifiers, used by Alembic.
revision = '011'
down_revision = '010'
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
    # Container/IaC scans - Dockerfile linting, built-image package/CVE
    # scanning (via OSV.dev), and Kubernetes manifest misconfiguration
    # scanning. scan_mode distinguishes which of the three modes produced
    # a given row: "dockerfile" | "image" | "k8s_manifest".
    create_table_safe(
        'container_scans',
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
    create_index_safe('ix_container_scans_status', 'container_scans', ['status'])
    create_index_safe('ix_container_scans_mode', 'container_scans', ['scan_mode'])


def downgrade():
    try:
        op.drop_index('ix_container_scans_mode', table_name='container_scans')
        op.drop_index('ix_container_scans_status', table_name='container_scans')
        op.drop_table('container_scans')
    except Exception:
        pass
