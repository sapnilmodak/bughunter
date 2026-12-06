"""Initial schema

Revision ID: 001_initial
Revises: 
Create Date: 2024-01-01 00:00:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy import inspect
from sqlalchemy.exc import ProgrammingError, OperationalError


# revision identifiers, used by Alembic.
revision: str = '001_initial'
down_revision: Union[str, None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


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
        # Check if error is about table already existing
        error_msg = str(e).lower()
        if 'already exists' in error_msg or 'duplicate' in error_msg:
            # Table already exists, which is fine
            pass
        else:
            # Re-raise if it's a different error
            raise


def upgrade() -> None:
    # Create scan_jobs table
    create_table_safe(
        'scan_jobs',
        sa.Column('job_id', sa.Text(), nullable=False),
        sa.Column('target', sa.Text(), nullable=True),
        sa.Column('state', sa.Text(), nullable=True),
        sa.Column('config', sa.Text(), nullable=True),
        sa.Column('progress', sa.Text(), nullable=True),
        sa.Column('stats', sa.Text(), nullable=True),
        sa.Column('findings', sa.Text(), nullable=True),
        sa.Column('report', sa.Text(), nullable=True),
        sa.Column('created_at', sa.REAL(), nullable=True),
        sa.Column('updated_at', sa.REAL(), nullable=True),
        sa.PrimaryKeyConstraint('job_id')
    )
    
    # Create checkpoints table
    create_table_safe(
        'checkpoints',
        sa.Column('job_id', sa.Text(), nullable=False),
        sa.Column('checkpoint', sa.Text(), nullable=True),
        sa.Column('updated_at', sa.REAL(), nullable=True),
        sa.PrimaryKeyConstraint('job_id')
    )
    
    # Create events table
    create_table_safe(
        'events',
        sa.Column('id', sa.Integer(), nullable=False, autoincrement=True),
        sa.Column('job_id', sa.Text(), nullable=True),
        sa.Column('level', sa.Text(), nullable=True),
        sa.Column('message', sa.Text(), nullable=True),
        sa.Column('created_at', sa.REAL(), nullable=True),
        sa.PrimaryKeyConstraint('id')
    )
    
    # Create findings table
    create_table_safe(
        'findings',
        sa.Column('id', sa.Integer(), nullable=False, autoincrement=True),
        sa.Column('job_id', sa.Text(), nullable=True),
        sa.Column('finding', sa.Text(), nullable=True),
        sa.Column('created_at', sa.REAL(), nullable=True),
        sa.PrimaryKeyConstraint('id')
    )
    
    # Create sessions table
    create_table_safe(
        'sessions',
        sa.Column('session_id', sa.Text(), nullable=False),
        sa.Column('target', sa.Text(), nullable=True),
        sa.Column('cookies', sa.Text(), nullable=True),
        sa.Column('headers', sa.Text(), nullable=True),
        sa.Column('auth_state', sa.Text(), nullable=True),
        sa.Column('metadata', sa.Text(), nullable=True),
        sa.Column('created_at', sa.REAL(), nullable=True),
        sa.Column('updated_at', sa.REAL(), nullable=True),
        sa.PrimaryKeyConstraint('session_id')
    )
    
    # Create settings table
    create_table_safe(
        'settings',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('data', sa.Text(), nullable=True),
        sa.Column('updated_at', sa.REAL(), nullable=True),
        sa.PrimaryKeyConstraint('id')
    )
    
    # Create users table
    create_table_safe(
        'users',
        sa.Column('user_id', sa.Text(), nullable=False),
        sa.Column('username', sa.Text(), nullable=False),
        sa.Column('password_hash', sa.Text(), nullable=True),
        sa.Column('role', sa.Text(), nullable=True, server_default='viewer'),
        sa.Column('active', sa.Integer(), nullable=True, server_default='1'),
        sa.Column('metadata', sa.Text(), nullable=True),
        sa.Column('created_at', sa.REAL(), nullable=True),
        sa.Column('updated_at', sa.REAL(), nullable=True),
        sa.PrimaryKeyConstraint('user_id'),
        sa.UniqueConstraint('username')
    )
    
    # Create audits table
    create_table_safe(
        'audits',
        sa.Column('id', sa.Integer(), nullable=False, autoincrement=True),
        sa.Column('actor', sa.Text(), nullable=True),
        sa.Column('action', sa.Text(), nullable=True),
        sa.Column('detail', sa.Text(), nullable=True),
        sa.Column('created_at', sa.REAL(), nullable=True),
        sa.PrimaryKeyConstraint('id')
    )
    
    # Create refresh_tokens table
    create_table_safe(
        'refresh_tokens',
        sa.Column('token', sa.Text(), nullable=False),
        sa.Column('user_id', sa.Text(), nullable=False),
        sa.Column('expires_at', sa.REAL(), nullable=False),
        sa.Column('created_at', sa.REAL(), nullable=False),
        sa.PrimaryKeyConstraint('token'),
        sa.ForeignKeyConstraint(['user_id'], ['users.user_id'], ondelete='CASCADE')
    )


def downgrade() -> None:
    op.drop_table('refresh_tokens')
    op.drop_table('audits')
    op.drop_table('users')
    op.drop_table('settings')
    op.drop_table('sessions')
    op.drop_table('findings')
    op.drop_table('events')
    op.drop_table('checkpoints')
    op.drop_table('scan_jobs')

