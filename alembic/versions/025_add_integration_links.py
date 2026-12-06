"""Add integration_links for bidirectional Jira/Slack sync

Revision ID: 025
Revises: 024
Create Date: 2026-09-22

"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy import inspect


revision = '025'
down_revision = '024'
branch_labels = None
depends_on = None


def _table_exists(table_name: str) -> bool:
    try:
        bind = op.get_bind()
        inspector = inspect(bind)
        return table_name in inspector.get_table_names()
    except Exception:
        return False


def upgrade():
    if not _table_exists('integration_links'):
        op.create_table(
            'integration_links',
            sa.Column('link_id', sa.String(), nullable=False),
            sa.Column('integration_id', sa.String(), nullable=True),
            sa.Column('provider', sa.String(), nullable=False),
            sa.Column('finding_fingerprint', sa.String(), nullable=True),
            sa.Column('scan_id', sa.String(), nullable=True),
            sa.Column('finding_index', sa.Integer(), nullable=True),
            sa.Column('external_id', sa.String(), nullable=False),
            sa.Column('external_url', sa.String(), nullable=True),
            sa.Column('external_status', sa.String(), nullable=True),
            sa.Column('sync_direction', sa.String(), nullable=False, server_default='outbound'),
            sa.Column('last_synced_at', sa.Float(), nullable=True),
            sa.Column('metadata_json', sa.Text(), nullable=True),
            sa.Column('created_at', sa.Float(), nullable=False),
            sa.Column('updated_at', sa.Float(), nullable=False),
            sa.PrimaryKeyConstraint('link_id'),
        )
        op.create_index('ix_integration_links_provider_ext', 'integration_links', ['provider', 'external_id'])
        op.create_index('ix_integration_links_fingerprint', 'integration_links', ['finding_fingerprint'])


def downgrade():
    try:
        op.drop_index('ix_integration_links_fingerprint', table_name='integration_links')
        op.drop_index('ix_integration_links_provider_ext', table_name='integration_links')
        op.drop_table('integration_links')
    except Exception:
        pass
