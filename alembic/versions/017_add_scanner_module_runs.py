"""Add scanner module runs table

Revision ID: 017
Revises: 016
Create Date: 2026-07-16 00:00:00.000000

"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy import inspect


revision = '017'
down_revision = '016'
branch_labels = None
depends_on = None


def table_exists(table_name: str) -> bool:
    try:
        return table_name in inspect(op.get_bind()).get_table_names()
    except Exception:
        return False


def create_index_safe(index_name: str, table_name: str, columns: list):
    try:
        if not table_exists(table_name):
            return
        existing = [idx['name'] for idx in inspect(op.get_bind()).get_indexes(table_name)]
        if index_name not in existing:
            op.create_index(index_name, table_name, columns)
    except Exception:
        pass


def upgrade():
    if not table_exists('scanner_module_runs'):
        op.create_table(
            'scanner_module_runs',
            sa.Column('run_id', sa.String(), nullable=False),
            sa.Column('module_id', sa.String(), nullable=False),
            sa.Column('target', sa.String(), nullable=False),
            sa.Column('status', sa.String(), nullable=False),
            sa.Column('config', sa.Text(), nullable=True),
            sa.Column('results', sa.Text(), nullable=True),
            sa.Column('progress', sa.Text(), nullable=True),
            sa.Column('statistics', sa.Text(), nullable=True),
            sa.Column('created_at', sa.Float(), nullable=False),
            sa.Column('updated_at', sa.Float(), nullable=False),
            sa.PrimaryKeyConstraint('run_id')
        )
    create_index_safe('ix_scanner_module_runs_module_id', 'scanner_module_runs', ['module_id'])
    create_index_safe('ix_scanner_module_runs_status', 'scanner_module_runs', ['status'])


def downgrade():
    try:
        op.drop_index('ix_scanner_module_runs_status', table_name='scanner_module_runs')
        op.drop_index('ix_scanner_module_runs_module_id', table_name='scanner_module_runs')
        op.drop_table('scanner_module_runs')
    except Exception:
        pass
