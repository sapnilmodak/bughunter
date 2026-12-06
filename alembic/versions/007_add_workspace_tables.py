"""Add workspace, workspace_members, and shared_items tables

Revision ID: 007
Revises: e0f79387c314
Create Date: 2026-03-16 00:00:00.000000

"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy import inspect
from sqlalchemy.exc import ProgrammingError, OperationalError


# revision identifiers, used by Alembic.
revision = '007'
down_revision = '6d2d7c98c01d'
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
    # Workspaces table
    create_table_safe(
        'workspaces',
        sa.Column('workspace_id', sa.String(), nullable=False),
        sa.Column('name', sa.String(), nullable=False),
        sa.Column('description', sa.Text(), nullable=True),
        sa.Column('created_by', sa.String(), nullable=False),
        sa.Column('created_at', sa.Float(), nullable=False),
        sa.PrimaryKeyConstraint('workspace_id')
    )
    create_index_safe('ix_workspaces_created_by', 'workspaces', ['created_by'])
    create_index_safe('ix_workspaces_created_at', 'workspaces', ['created_at'])

    # Workspace members table
    create_table_safe(
        'workspace_members',
        sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
        sa.Column('workspace_id', sa.String(), nullable=False),
        sa.Column('user_id', sa.String(), nullable=False),
        sa.Column('role', sa.String(), nullable=False, server_default='member'),
        sa.Column('joined_at', sa.Float(), nullable=False),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('workspace_id', 'user_id', name='uq_workspace_member')
    )
    create_index_safe('ix_workspace_members_workspace_id', 'workspace_members', ['workspace_id'])
    create_index_safe('ix_workspace_members_user_id', 'workspace_members', ['user_id'])

    # Shared items table
    create_table_safe(
        'shared_items',
        sa.Column('item_id', sa.String(), nullable=False),
        sa.Column('item_type', sa.String(), nullable=False),
        sa.Column('item_reference', sa.String(), nullable=False),
        sa.Column('shared_by_user_id', sa.String(), nullable=False),
        sa.Column('shared_with_user_id', sa.String(), nullable=True),
        sa.Column('workspace_id', sa.String(), nullable=True),
        sa.Column('shared_at', sa.Float(), nullable=False),
        sa.PrimaryKeyConstraint('item_id')
    )
    create_index_safe('ix_shared_items_shared_with_user_id', 'shared_items', ['shared_with_user_id'])
    create_index_safe('ix_shared_items_workspace_id', 'shared_items', ['workspace_id'])
    create_index_safe('ix_shared_items_shared_by_user_id', 'shared_items', ['shared_by_user_id'])


def downgrade():
    try:
        op.drop_index('ix_shared_items_shared_by_user_id', table_name='shared_items')
        op.drop_index('ix_shared_items_workspace_id', table_name='shared_items')
        op.drop_index('ix_shared_items_shared_with_user_id', table_name='shared_items')
        op.drop_table('shared_items')
    except Exception:
        pass

    try:
        op.drop_index('ix_workspace_members_user_id', table_name='workspace_members')
        op.drop_index('ix_workspace_members_workspace_id', table_name='workspace_members')
        op.drop_table('workspace_members')
    except Exception:
        pass

    try:
        op.drop_index('ix_workspaces_created_at', table_name='workspaces')
        op.drop_index('ix_workspaces_created_by', table_name='workspaces')
        op.drop_table('workspaces')
    except Exception:
        pass
