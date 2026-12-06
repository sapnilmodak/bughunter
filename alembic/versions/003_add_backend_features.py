"""Add backend features tables

Revision ID: 003
Revises: 002_indexes
Create Date: 2024-01-01 00:00:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy import inspect
from sqlalchemy.exc import ProgrammingError, OperationalError


# revision identifiers, used by Alembic.
revision = '003'
down_revision = '002_indexes'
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
        # A table the application created itself (without Alembic) can have a different shape: an index on a column it does not have is skipped, not fatal.
        if table_exists(table_name) and not set(columns) <= {c['name'] for c in inspect(op.get_bind()).get_columns(table_name)}:
            print(f"skipping index {index_name}: {table_name} has no column {columns}")
            return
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


def upgrade():
    # Notifications table
    create_table_safe(
        'notifications',
        sa.Column('notification_id', sa.String(), nullable=False),
        sa.Column('user_id', sa.String(), nullable=False),
        sa.Column('type', sa.String(), nullable=False),
        sa.Column('title', sa.String(), nullable=False),
        sa.Column('message', sa.Text(), nullable=False),
        sa.Column('metadata', sa.Text(), nullable=True),
        sa.Column('created_at', sa.Float(), nullable=False),
        sa.Column('read', sa.Boolean(), nullable=False, server_default='0'),
        sa.PrimaryKeyConstraint('notification_id')
    )
    create_index_safe('ix_notifications_user_id', 'notifications', ['user_id'])
    create_index_safe('ix_notifications_created_at', 'notifications', ['created_at'])
    
    # Notification preferences table
    create_table_safe(
        'notification_preferences',
        sa.Column('user_id', sa.String(), nullable=False),
        sa.Column('preferences', sa.Text(), nullable=False),
        sa.Column('updated_at', sa.Float(), nullable=False),
        sa.PrimaryKeyConstraint('user_id')
    )
    
    # Webhooks table
    create_table_safe(
        'webhooks',
        sa.Column('webhook_id', sa.String(), nullable=False),
        sa.Column('user_id', sa.String(), nullable=False),
        sa.Column('url', sa.String(), nullable=False),
        sa.Column('events', sa.Text(), nullable=False),
        sa.Column('secret', sa.String(), nullable=True),
        sa.Column('active', sa.Boolean(), nullable=False, server_default='1'),
        sa.Column('created_at', sa.Float(), nullable=False),
        sa.Column('updated_at', sa.Float(), nullable=False),
        sa.Column('last_triggered', sa.Float(), nullable=True),
        sa.Column('failure_count', sa.Integer(), nullable=False, server_default='0'),
        sa.PrimaryKeyConstraint('webhook_id')
    )
    create_index_safe('ix_webhooks_user_id', 'webhooks', ['user_id'])
    create_index_safe('ix_webhooks_active', 'webhooks', ['active'])
    
    # Saved filters table
    create_table_safe(
        'saved_filters',
        sa.Column('filter_id', sa.String(), nullable=False),
        sa.Column('user_id', sa.String(), nullable=False),
        sa.Column('name', sa.String(), nullable=False),
        sa.Column('description', sa.Text(), nullable=True),
        sa.Column('filters', sa.Text(), nullable=False),
        sa.Column('created_at', sa.Float(), nullable=False),
        sa.Column('updated_at', sa.Float(), nullable=False),
        sa.PrimaryKeyConstraint('filter_id')
    )
    create_index_safe('ix_saved_filters_user_id', 'saved_filters', ['user_id'])
    
    # Finding statuses table
    create_table_safe(
        'finding_statuses',
        sa.Column('finding_id', sa.String(), nullable=False),
        sa.Column('scan_id', sa.String(), nullable=False),
        sa.Column('status', sa.String(), nullable=False),
        sa.Column('created_at', sa.Float(), nullable=False),
        sa.Column('updated_at', sa.Float(), nullable=False),
        sa.Column('created_by', sa.String(), nullable=False),
        sa.Column('updated_by', sa.String(), nullable=False),
        sa.PrimaryKeyConstraint('finding_id')
    )
    create_index_safe('ix_finding_statuses_scan_id', 'finding_statuses', ['scan_id'])
    create_index_safe('ix_finding_statuses_status', 'finding_statuses', ['status'])
    
    # Finding status history table
    create_table_safe(
        'finding_status_history',
        sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
        sa.Column('finding_id', sa.String(), nullable=False),
        sa.Column('status', sa.String(), nullable=False),
        sa.Column('comment', sa.Text(), nullable=True),
        sa.Column('changed_by', sa.String(), nullable=False),
        sa.Column('changed_at', sa.Float(), nullable=False),
        sa.PrimaryKeyConstraint('id')
    )
    create_index_safe('ix_finding_status_history_finding_id', 'finding_status_history', ['finding_id'])
    
    # Finding assignments table
    create_table_safe(
        'finding_assignments',
        sa.Column('finding_id', sa.String(), nullable=False),
        sa.Column('scan_id', sa.String(), nullable=False),
        sa.Column('assigned_to', sa.String(), nullable=False),
        sa.Column('assigned_by', sa.String(), nullable=False),
        sa.Column('created_at', sa.Float(), nullable=False),
        sa.Column('updated_at', sa.Float(), nullable=False),
        sa.PrimaryKeyConstraint('finding_id')
    )
    create_index_safe('ix_finding_assignments_assigned_to', 'finding_assignments', ['assigned_to'])
    create_index_safe('ix_finding_assignments_scan_id', 'finding_assignments', ['scan_id'])
    
    # Finding assignment history table
    create_table_safe(
        'finding_assignment_history',
        sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
        sa.Column('finding_id', sa.String(), nullable=False),
        sa.Column('assigned_to', sa.String(), nullable=False),
        sa.Column('assigned_by', sa.String(), nullable=False),
        sa.Column('comment', sa.Text(), nullable=True),
        sa.Column('changed_at', sa.Float(), nullable=False),
        sa.PrimaryKeyConstraint('id')
    )
    create_index_safe('ix_finding_assignment_history_finding_id', 'finding_assignment_history', ['finding_id'])
    
    # API keys table
    create_table_safe(
        'api_keys',
        sa.Column('key_id', sa.String(), nullable=False),
        sa.Column('user_id', sa.String(), nullable=False),
        sa.Column('name', sa.String(), nullable=False),
        sa.Column('key_hash', sa.String(), nullable=False),
        sa.Column('permissions', sa.Text(), nullable=True),
        sa.Column('created_at', sa.Float(), nullable=False),
        sa.Column('expires_at', sa.Float(), nullable=True),
        sa.Column('last_used', sa.Float(), nullable=True),
        sa.Column('usage_count', sa.Integer(), nullable=False, server_default='0'),
        sa.PrimaryKeyConstraint('key_id')
    )
    create_index_safe('ix_api_keys_user_id', 'api_keys', ['user_id'])
    create_index_safe('ix_api_keys_key_hash', 'api_keys', ['key_hash'])
    
    # Comments table (for future use)
    create_table_safe(
        'comments',
        sa.Column('comment_id', sa.String(), nullable=False),
        sa.Column('finding_id', sa.String(), nullable=False),
        sa.Column('user_id', sa.String(), nullable=False),
        sa.Column('content', sa.Text(), nullable=False),
        sa.Column('parent_comment_id', sa.String(), nullable=True),
        sa.Column('mentions', sa.Text(), nullable=True),
        sa.Column('created_at', sa.Float(), nullable=False),
        sa.Column('updated_at', sa.Float(), nullable=False),
        sa.PrimaryKeyConstraint('comment_id')
    )
    create_index_safe('ix_comments_finding_id', 'comments', ['finding_id'])
    create_index_safe('ix_comments_user_id', 'comments', ['user_id'])
    
    # Schedules table (for future use)
    create_table_safe(
        'schedules',
        sa.Column('schedule_id', sa.String(), nullable=False),
        sa.Column('user_id', sa.String(), nullable=False),
        sa.Column('name', sa.String(), nullable=False),
        sa.Column('cron_expression', sa.String(), nullable=False),
        sa.Column('scan_config', sa.Text(), nullable=False),
        sa.Column('active', sa.Boolean(), nullable=False, server_default='1'),
        sa.Column('created_at', sa.Float(), nullable=False),
        sa.Column('updated_at', sa.Float(), nullable=False),
        sa.Column('last_run', sa.Float(), nullable=True),
        sa.Column('next_run', sa.Float(), nullable=True),
        sa.PrimaryKeyConstraint('schedule_id')
    )
    create_index_safe('ix_schedules_user_id', 'schedules', ['user_id'])
    create_index_safe('ix_schedules_active', 'schedules', ['active'])
    
    # Templates table (for future use)
    create_table_safe(
        'templates',
        sa.Column('template_id', sa.String(), nullable=False),
        sa.Column('user_id', sa.String(), nullable=False),
        sa.Column('name', sa.String(), nullable=False),
        sa.Column('description', sa.Text(), nullable=True),
        sa.Column('config', sa.Text(), nullable=False),
        sa.Column('created_at', sa.Float(), nullable=False),
        sa.Column('updated_at', sa.Float(), nullable=False),
        sa.PrimaryKeyConstraint('template_id')
    )
    create_index_safe('ix_templates_user_id', 'templates', ['user_id'])
    
    # Activity feed table (for future use)
    create_table_safe(
        'activity_feed',
        sa.Column('activity_id', sa.String(), nullable=False),
        sa.Column('user_id', sa.String(), nullable=True),
        sa.Column('type', sa.String(), nullable=False),
        sa.Column('action', sa.String(), nullable=False),
        sa.Column('entity_type', sa.String(), nullable=False),
        sa.Column('entity_id', sa.String(), nullable=False),
        sa.Column('metadata', sa.Text(), nullable=True),
        sa.Column('created_at', sa.Float(), nullable=False),
        sa.PrimaryKeyConstraint('activity_id')
    )
    create_index_safe('ix_activity_feed_user_id', 'activity_feed', ['user_id'])
    create_index_safe('ix_activity_feed_created_at', 'activity_feed', ['created_at'])
    
    # User Sessions table (was previously incorrectly named sessions, clashing with scan sessions)
    try:
        bind = op.get_bind()
        inspector = inspect(bind)
        if 'user_sessions' in inspector.get_table_names():
            op.drop_table('user_sessions')
    except Exception:
        pass

    create_table_safe(
        'user_sessions',
        sa.Column('session_id', sa.String(), nullable=False),
        sa.Column('user_id', sa.String(), nullable=False),
        sa.Column('ip_address', sa.String(), nullable=True),
        sa.Column('user_agent', sa.String(), nullable=True),
        sa.Column('created_at', sa.Float(), nullable=False),
        sa.Column('last_activity', sa.Float(), nullable=False),
        sa.Column('expires_at', sa.Float(), nullable=False),
        sa.PrimaryKeyConstraint('session_id')
    )
    create_index_safe('ix_user_sessions_user_id', 'user_sessions', ['user_id'])
    create_index_safe('ix_user_sessions_expires_at', 'user_sessions', ['expires_at'])


def downgrade():
    op.drop_index('ix_user_sessions_expires_at', table_name='user_sessions')
    op.drop_index('ix_user_sessions_user_id', table_name='user_sessions')
    op.drop_table('user_sessions')
    
    op.drop_index('ix_activity_feed_created_at', table_name='activity_feed')
    op.drop_index('ix_activity_feed_user_id', table_name='activity_feed')
    op.drop_table('activity_feed')
    
    op.drop_index('ix_templates_user_id', table_name='templates')
    op.drop_table('templates')
    
    op.drop_index('ix_schedules_active', table_name='schedules')
    op.drop_index('ix_schedules_user_id', table_name='schedules')
    op.drop_table('schedules')
    
    op.drop_index('ix_comments_user_id', table_name='comments')
    op.drop_index('ix_comments_finding_id', table_name='comments')
    op.drop_table('comments')
    
    op.drop_index('ix_api_keys_key_hash', table_name='api_keys')
    op.drop_index('ix_api_keys_user_id', table_name='api_keys')
    op.drop_table('api_keys')
    
    op.drop_index('ix_finding_assignment_history_finding_id', table_name='finding_assignment_history')
    op.drop_table('finding_assignment_history')
    
    op.drop_index('ix_finding_assignments_scan_id', table_name='finding_assignments')
    op.drop_index('ix_finding_assignments_assigned_to', table_name='finding_assignments')
    op.drop_table('finding_assignments')
    
    op.drop_index('ix_finding_status_history_finding_id', table_name='finding_status_history')
    op.drop_table('finding_status_history')
    
    op.drop_index('ix_finding_statuses_status', table_name='finding_statuses')
    op.drop_index('ix_finding_statuses_scan_id', table_name='finding_statuses')
    op.drop_table('finding_statuses')
    
    op.drop_index('ix_saved_filters_user_id', table_name='saved_filters')
    op.drop_table('saved_filters')
    
    op.drop_index('ix_webhooks_active', table_name='webhooks')
    op.drop_index('ix_webhooks_user_id', table_name='webhooks')
    op.drop_table('webhooks')
    
    op.drop_table('notification_preferences')
    
    op.drop_index('ix_notifications_created_at', table_name='notifications')
    op.drop_index('ix_notifications_user_id', table_name='notifications')
    op.drop_table('notifications')

