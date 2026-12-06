"""Add indexes

Revision ID: 002_indexes
Revises: 001_initial
Create Date: 2024-01-01 00:00:01.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy import inspect
from sqlalchemy.exc import ProgrammingError, OperationalError


# revision identifiers, used by Alembic.
revision: str = '002_indexes'
down_revision: Union[str, None] = '001_initial'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def index_exists(index_name: str, table_name: str) -> bool:
    """Check if an index exists on a table."""
    try:
        bind = op.get_bind()
        inspector = inspect(bind)
        indexes = inspector.get_indexes(table_name)
        return any(idx['name'] == index_name for idx in indexes)
    except Exception:
        return False


def create_index_safe(index_name: str, table_name: str, columns: list, **kwargs):
    """Safely create an index, ignoring if it already exists."""
    try:
        if not index_exists(index_name, table_name):
            op.create_index(index_name, table_name, columns, **kwargs)
    except (ProgrammingError, OperationalError) as e:
        # Check if error is about index already existing
        error_msg = str(e).lower()
        if 'already exists' in error_msg or 'duplicate' in error_msg:
            # Index already exists, which is fine
            pass
        else:
            # Re-raise if it's a different error
            raise


def upgrade() -> None:
    # Indexes for scan_jobs
    create_index_safe('idx_scan_jobs_state', 'scan_jobs', ['state'])
    create_index_safe('idx_scan_jobs_created_at', 'scan_jobs', ['created_at'])
    
    # Indexes for findings
    create_index_safe('idx_findings_job_id', 'findings', ['job_id'])
    
    # Indexes for events
    create_index_safe('idx_events_job_id', 'events', ['job_id'])
    
    # Indexes for sessions
    create_index_safe('idx_sessions_session_id', 'sessions', ['session_id'])
    
    # Indexes for refresh_tokens
    create_index_safe('idx_refresh_tokens_user_id', 'refresh_tokens', ['user_id'])
    create_index_safe('idx_refresh_tokens_expires_at', 'refresh_tokens', ['expires_at'])


def downgrade() -> None:
    op.drop_index('idx_refresh_tokens_expires_at', table_name='refresh_tokens')
    op.drop_index('idx_refresh_tokens_user_id', table_name='refresh_tokens')
    op.drop_index('idx_sessions_session_id', table_name='sessions')
    op.drop_index('idx_events_job_id', table_name='events')
    op.drop_index('idx_findings_job_id', table_name='findings')
    op.drop_index('idx_scan_jobs_created_at', table_name='scan_jobs')
    op.drop_index('idx_scan_jobs_state', table_name='scan_jobs')

