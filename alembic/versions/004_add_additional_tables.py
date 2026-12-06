"""Add additional tables for remaining features

Revision ID: 004
Revises: 003
Create Date: 2024-01-01 00:00:00.000000

"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy import inspect
from sqlalchemy.exc import ProgrammingError, OperationalError


# revision identifiers, used by Alembic.
revision = '004'
down_revision = '003'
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
        # Check if error is about table already existing
        error_msg = str(e).lower()
        if 'already exists' in error_msg or 'duplicate' in error_msg:
            # Table already exists, which is fine
            pass
        else:
            # Re-raise if it's a different error
            raise


def create_index_safe(index_name: str, table_name: str, columns: list):
    """Safely create an index, ignoring if it already exists."""
    try:
        if not table_exists(table_name):
            return  # Table doesn't exist, skip index
        bind = op.get_bind()
        inspector = inspect(bind)
        existing_indexes = [idx['name'] for idx in inspector.get_indexes(table_name)]
        if index_name not in existing_indexes:
            op.create_index(index_name, table_name, columns)
    except Exception:
        # Index might already exist or table might not exist
        pass


def upgrade():
    # IP restrictions table
    create_table_safe(
        'ip_restrictions',
        sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
        sa.Column('user_id', sa.String(), nullable=False),
        sa.Column('ip_pattern', sa.String(), nullable=False),
        sa.Column('type', sa.String(), nullable=False),  # 'allow' or 'block'
        sa.Column('created_at', sa.Float(), nullable=False),
        sa.PrimaryKeyConstraint('id')
    )
    create_index_safe('ix_ip_restrictions_user_id', 'ip_restrictions', ['user_id'])
    
    # File versions table
    create_table_safe(
        'file_versions',
        sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
        sa.Column('file_id', sa.String(), nullable=False),
        sa.Column('version', sa.Integer(), nullable=False),
        sa.Column('content_hash', sa.String(), nullable=False),
        sa.Column('created_at', sa.Float(), nullable=False),
        sa.PrimaryKeyConstraint('id')
    )
    create_index_safe('ix_file_versions_file_id', 'file_versions', ['file_id'])
    
    # File shares table
    create_table_safe(
        'file_shares',
        sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
        sa.Column('file_id', sa.String(), nullable=False),
        sa.Column('shared_with_user_id', sa.String(), nullable=True),
        sa.Column('share_token', sa.String(), nullable=True),
        sa.Column('permission', sa.String(), nullable=False, server_default='read'),  # 'read' or 'write'
        sa.Column('expires_at', sa.Float(), nullable=True),
        sa.Column('created_at', sa.Float(), nullable=False),
        sa.PrimaryKeyConstraint('id')
    )
    create_index_safe('ix_file_shares_file_id', 'file_shares', ['file_id'])
    create_index_safe('ix_file_shares_share_token', 'file_shares', ['share_token'])
    
    # Custom payloads table
    create_table_safe(
        'custom_payloads',
        sa.Column('payload_id', sa.String(), nullable=False),
        sa.Column('user_id', sa.String(), nullable=False),
        sa.Column('category', sa.String(), nullable=False),
        sa.Column('payload', sa.Text(), nullable=False),
        sa.Column('description', sa.Text(), nullable=True),
        sa.Column('created_at', sa.Float(), nullable=False),
        sa.Column('updated_at', sa.Float(), nullable=False),
        sa.PrimaryKeyConstraint('payload_id')
    )
    create_index_safe('ix_custom_payloads_user_id', 'custom_payloads', ['user_id'])
    create_index_safe('ix_custom_payloads_category', 'custom_payloads', ['category'])
    
    # Custom rules table
    create_table_safe(
        'custom_rules',
        sa.Column('rule_id', sa.String(), nullable=False),
        sa.Column('user_id', sa.String(), nullable=False),
        sa.Column('name', sa.String(), nullable=False),
        sa.Column('pattern', sa.String(), nullable=False),
        sa.Column('priority', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('active', sa.Boolean(), nullable=False, server_default='1'),
        sa.Column('created_at', sa.Float(), nullable=False),
        sa.Column('updated_at', sa.Float(), nullable=False),
        sa.PrimaryKeyConstraint('rule_id')
    )
    create_index_safe('ix_custom_rules_user_id', 'custom_rules', ['user_id'])
    
    # Retention policies table
    create_table_safe(
        'retention_policies',
        sa.Column('policy_id', sa.String(), nullable=False),
        sa.Column('name', sa.String(), nullable=False),
        sa.Column('retention_days', sa.Integer(), nullable=False),
        sa.Column('scan_type', sa.String(), nullable=True),  # Optional filter by scan type
        sa.Column('archive_before_delete', sa.Boolean(), nullable=False, server_default='0'),
        sa.Column('active', sa.Boolean(), nullable=False, server_default='1'),
        sa.Column('created_at', sa.Float(), nullable=False),
        sa.Column('updated_at', sa.Float(), nullable=False),
        sa.PrimaryKeyConstraint('policy_id')
    )
    
    # Password history table
    create_table_safe(
        'password_history',
        sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
        sa.Column('user_id', sa.String(), nullable=False),
        sa.Column('password_hash', sa.String(), nullable=False),
        sa.Column('created_at', sa.Float(), nullable=False),
        sa.PrimaryKeyConstraint('id')
    )
    create_index_safe('ix_password_history_user_id', 'password_history', ['user_id'])
    
    # Add password_changed_at to users table if not exists
    if table_exists('users'):
        try:
            bind = op.get_bind()
            inspector = inspect(bind)
            columns = [col['name'] for col in inspector.get_columns('users')]
            if 'password_changed_at' not in columns:
                op.add_column('users', sa.Column('password_changed_at', sa.Float(), nullable=True))
        except Exception:
            pass  # Column might already exist
    
    # Finding metadata table (for JIRA/GitHub links)
    create_table_safe(
        'finding_metadata',
        sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
        sa.Column('finding_id', sa.String(), nullable=False),
        sa.Column('key', sa.String(), nullable=False),
        sa.Column('value', sa.String(), nullable=False),
        sa.Column('updated_at', sa.Float(), nullable=False),
        sa.PrimaryKeyConstraint('id')
    )
    create_index_safe('ix_finding_metadata_finding_id', 'finding_metadata', ['finding_id'])
    
    # Archives table
    create_table_safe(
        'archives',
        sa.Column('archive_id', sa.String(), nullable=False),
        sa.Column('scan_id', sa.String(), nullable=False),
        sa.Column('archive_path', sa.String(), nullable=False),
        sa.Column('created_at', sa.Float(), nullable=False),
        sa.PrimaryKeyConstraint('archive_id')
    )
    create_index_safe('ix_archives_scan_id', 'archives', ['scan_id'])
    
    # Backups table
    create_table_safe(
        'backups',
        sa.Column('backup_id', sa.String(), nullable=False),
        sa.Column('filename', sa.String(), nullable=False),
        sa.Column('path', sa.String(), nullable=False),
        sa.Column('size', sa.Integer(), nullable=False),
        sa.Column('created_at', sa.Float(), nullable=False),
        sa.PrimaryKeyConstraint('backup_id')
    )
    create_index_safe('ix_backups_created_at', 'backups', ['created_at'])


def downgrade():
    op.drop_index('ix_backups_created_at', table_name='backups')
    op.drop_table('backups')
    
    op.drop_index('ix_archives_scan_id', table_name='archives')
    op.drop_table('archives')
    
    op.drop_index('ix_finding_metadata_finding_id', table_name='finding_metadata')
    op.drop_table('finding_metadata')
    
    try:
        op.drop_column('users', 'password_changed_at')
    except:
        pass
    
    op.drop_index('ix_password_history_user_id', table_name='password_history')
    op.drop_table('password_history')
    
    op.drop_table('retention_policies')
    
    op.drop_index('ix_custom_rules_user_id', table_name='custom_rules')
    op.drop_table('custom_rules')
    
    op.drop_index('ix_custom_payloads_category', table_name='custom_payloads')
    op.drop_index('ix_custom_payloads_user_id', table_name='custom_payloads')
    op.drop_table('custom_payloads')
    
    op.drop_index('ix_file_shares_share_token', table_name='file_shares')
    op.drop_index('ix_file_shares_file_id', table_name='file_shares')
    op.drop_table('file_shares')
    
    op.drop_index('ix_file_versions_file_id', table_name='file_versions')
    op.drop_table('file_versions')
    
    op.drop_index('ix_ip_restrictions_user_id', table_name='ip_restrictions')
    op.drop_table('ip_restrictions')

