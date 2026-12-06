"""Add sast_scans table (static vulnerability-pattern scans of uploaded source zips)

Revision ID: 013
Revises: 012
Create Date: 2026-07-12 00:00:00.000000

"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy import inspect
from sqlalchemy.exc import ProgrammingError, OperationalError


# revision identifiers, used by Alembic.
revision = '013'
down_revision = '012'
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
    # SAST scans - static vulnerability-pattern scans (SQL injection, command
    # injection, path traversal, SSRF, insecure deserialization, XSS sinks,
    # hardcoded/weak cryptography) over an uploaded source-code zip.
    create_table_safe(
        'sast_scans',
        sa.Column('scan_id', sa.String(), nullable=False),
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
    create_index_safe('ix_sast_scans_status', 'sast_scans', ['status'])


def downgrade():
    try:
        op.drop_index('ix_sast_scans_status', table_name='sast_scans')
        op.drop_table('sast_scans')
    except Exception:
        pass
