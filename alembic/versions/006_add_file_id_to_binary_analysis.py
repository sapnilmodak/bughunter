"""Add file_id column to binary_analyses table

Revision ID: 006
Revises: 005
Create Date: 2024-01-01 00:00:00.000000

"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy import inspect


# revision identifiers, used by Alembic.
revision = '006'
down_revision = '005'
branch_labels = None
depends_on = None


def upgrade():
    bind = op.get_bind()
    inspector = inspect(bind)
    tables = inspector.get_table_names()

    # Older migration chains never created this table, while runtime code expects it.
    # Create a compatible baseline table before adding later columns/indexes.
    if 'binary_analyses' not in tables:
        op.create_table(
            'binary_analyses',
            sa.Column('analysis_id', sa.String(), nullable=False),
            sa.Column('file_path', sa.String(), nullable=False),
            sa.Column('file_hash', sa.String(), nullable=False),
            sa.Column('analysis_type', sa.String(), nullable=False),
            sa.Column('status', sa.String(), nullable=False),
            sa.Column('results', sa.Text(), nullable=True),
            sa.Column('progress', sa.Text(), nullable=True),
            sa.Column('created_at', sa.Float(), nullable=False),
            sa.Column('updated_at', sa.Float(), nullable=False),
            sa.PrimaryKeyConstraint('analysis_id')
        )
        tables = inspector.get_table_names()

    columns = {column['name'] for column in inspector.get_columns('binary_analyses')}
    if 'file_id' not in columns:
        op.add_column('binary_analyses', sa.Column('file_id', sa.String(), nullable=True))

    indexes = {index['name'] for index in inspector.get_indexes('binary_analyses')}
    if 'ix_binary_analyses_file_id' not in indexes:
        op.create_index('ix_binary_analyses_file_id', 'binary_analyses', ['file_id'])


def downgrade():
    op.drop_index('ix_binary_analyses_file_id', table_name='binary_analyses')
    op.drop_column('binary_analyses', 'file_id')

