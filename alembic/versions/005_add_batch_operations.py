"""Add batch_operations table

Revision ID: 005
Revises: 004
Create Date: 2024-01-01 00:00:00.000000

"""
from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision = '005'
down_revision = '004'
branch_labels = None
depends_on = None


def upgrade():
    # Tables the application may already have created itself (without Alembic) are left as they are.
    existing = set(sa.inspect(op.get_bind()).get_table_names())
    # Batch operations table
    if 'batch_operations' not in existing:
        op.create_table(
            'batch_operations',
            sa.Column('batch_id', sa.String(), nullable=False),
            sa.Column('user_id', sa.String(), nullable=False),
            sa.Column('status', sa.String(), nullable=False),  # 'pending', 'running', 'completed', 'failed'
            sa.Column('operations', sa.Text(), nullable=False),  # JSON array
            sa.Column('results', sa.Text(), nullable=True),  # JSON array
            sa.Column('success_count', sa.Integer(), nullable=False, server_default='0'),
            sa.Column('error_count', sa.Integer(), nullable=False, server_default='0'),
            sa.Column('created_at', sa.Float(), nullable=False),
            sa.Column('updated_at', sa.Float(), nullable=False),
            sa.PrimaryKeyConstraint('batch_id')
        )
    if 'ix_batch_operations_user_id' not in {i['name'] for i in sa.inspect(op.get_bind()).get_indexes('batch_operations')}:
        op.create_index('ix_batch_operations_user_id', 'batch_operations', ['user_id'])
    if 'ix_batch_operations_status' not in {i['name'] for i in sa.inspect(op.get_bind()).get_indexes('batch_operations')}:
        op.create_index('ix_batch_operations_status', 'batch_operations', ['status'])
    if 'ix_batch_operations_created_at' not in {i['name'] for i in sa.inspect(op.get_bind()).get_indexes('batch_operations')}:
        op.create_index('ix_batch_operations_created_at', 'batch_operations', ['created_at'])


def downgrade():
    op.drop_index('ix_batch_operations_created_at', table_name='batch_operations')
    op.drop_index('ix_batch_operations_status', table_name='batch_operations')
    op.drop_index('ix_batch_operations_user_id', table_name='batch_operations')
    op.drop_table('batch_operations')

