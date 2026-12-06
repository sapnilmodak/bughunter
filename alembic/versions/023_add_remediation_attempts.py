"""Add remediation_attempts table (GenAI auto-remediation PR attempts)

Revision ID: 023
Revises: 022
Create Date: 2026-08-29 00:00:00.000000

"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy import inspect
from sqlalchemy.exc import ProgrammingError, OperationalError


# revision identifiers, used by Alembic.
revision = '023'
down_revision = '022'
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
    # GenAI auto-remediation PR attempts - never stores the caller-supplied
    # github_token (used in-memory for one request, discarded). See
    # siorf/api/services/remediation_service.py for the self-sufficient
    # (also-creates-its-own-table) service that writes here.
    create_table_safe(
        'remediation_attempts',
        sa.Column('attempt_id', sa.String(), nullable=False),
        sa.Column('finding_id', sa.String(), nullable=True),
        sa.Column('scan_id', sa.String(), nullable=True),
        sa.Column('github_owner', sa.String(), nullable=True),
        sa.Column('github_repo', sa.String(), nullable=True),
        sa.Column('file_path', sa.String(), nullable=False),
        sa.Column('status', sa.String(), nullable=False),
        sa.Column('pr_url', sa.String(), nullable=True),
        sa.Column('pr_number', sa.Integer(), nullable=True),
        sa.Column('branch', sa.String(), nullable=True),
        sa.Column('explanation', sa.Text(), nullable=True),
        sa.Column('error', sa.Text(), nullable=True),
        sa.Column('created_by', sa.String(), nullable=True),
        sa.Column('created_at', sa.Float(), nullable=False),
        sa.Column('updated_at', sa.Float(), nullable=False),
        sa.PrimaryKeyConstraint('attempt_id')
    )
    create_index_safe('ix_remediation_attempts_finding_id', 'remediation_attempts', ['finding_id'])
    create_index_safe('ix_remediation_attempts_status', 'remediation_attempts', ['status'])


def downgrade():
    try:
        op.drop_index('ix_remediation_attempts_status', table_name='remediation_attempts')
        op.drop_index('ix_remediation_attempts_finding_id', table_name='remediation_attempts')
        op.drop_table('remediation_attempts')
    except Exception:
        pass
