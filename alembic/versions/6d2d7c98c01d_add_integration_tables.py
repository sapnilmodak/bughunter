"""add_integration_tables

Revision ID: 6d2d7c98c01d
Revises: e0f79387c314
Create Date: 2026-03-16 12:41:54.973473

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = '6d2d7c98c01d'
down_revision: Union[str, None] = 'e0f79387c314'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # Tables the application may already have created itself (without Alembic) are left as they are.
    existing = set(sa.inspect(op.get_bind()).get_table_names())
    # Integrations table
    if 'integrations' not in existing:
        op.create_table(
            'integrations',
            sa.Column('integration_id', sa.String(), nullable=False),
            sa.Column('name', sa.String(), nullable=False),
            sa.Column('type', sa.String(), nullable=False),
            sa.Column('config', sa.Text(), nullable=True),
            sa.Column('enabled', sa.Boolean(), default=True),
            sa.Column('created_at', sa.Float(), nullable=False),
            sa.Column('updated_at', sa.Float(), nullable=False),
            sa.PrimaryKeyConstraint('integration_id')
        )
    
    # Integration logs table
    if 'integration_logs' not in existing:
        op.create_table(
            'integration_logs',
            sa.Column('log_id', sa.String(), nullable=False),
            sa.Column('integration_id', sa.String(), nullable=False),
            sa.Column('level', sa.String(), nullable=False),
            sa.Column('message', sa.Text(), nullable=False),
            sa.Column('created_at', sa.Float(), nullable=False),
            sa.PrimaryKeyConstraint('log_id'),
            sa.ForeignKeyConstraint(['integration_id'], ['integrations.integration_id'], ondelete='CASCADE')
        )
    
    # JIRA issues table
    if 'jira_issues' not in existing:
        op.create_table(
            'jira_issues',
            sa.Column('issue_id', sa.String(), nullable=False),
            sa.Column('issue_key', sa.String(), nullable=False),
            sa.Column('summary', sa.String(), nullable=False),
            sa.Column('status', sa.String(), nullable=False),
            sa.Column('created_at', sa.Float(), nullable=False),
            sa.PrimaryKeyConstraint('issue_id')
        )


def downgrade() -> None:
    op.drop_table('jira_issues')
    op.drop_table('integration_logs')
    op.drop_table('integrations')

