"""Add ASM inventory, snapshots, and alerts

Revision ID: 018
Revises: 017
Create Date: 2026-07-16 00:00:00.000000

"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy import inspect


revision = '018'
down_revision = '017'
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
    if not table_exists('asm_assets'):
        op.create_table(
            'asm_assets',
            sa.Column('asset_id', sa.String(), nullable=False),
            sa.Column('asset_key', sa.String(), nullable=False),
            sa.Column('root_target', sa.String(), nullable=False),
            sa.Column('asset_type', sa.String(), nullable=False),
            sa.Column('value', sa.String(), nullable=False),
            sa.Column('status', sa.String(), nullable=False),
            sa.Column('severity', sa.String(), nullable=False),
            sa.Column('risk_score', sa.Integer(), nullable=False),
            sa.Column('evidence', sa.Text(), nullable=True),
            sa.Column('metadata', sa.Text(), nullable=True),
            sa.Column('source_scan_id', sa.String(), nullable=True),
            sa.Column('first_seen', sa.Float(), nullable=False),
            sa.Column('last_seen', sa.Float(), nullable=False),
            sa.Column('updated_at', sa.Float(), nullable=False),
            sa.PrimaryKeyConstraint('asset_id'),
            sa.UniqueConstraint('asset_key')
        )

    if not table_exists('asm_snapshots'):
        op.create_table(
            'asm_snapshots',
            sa.Column('snapshot_id', sa.String(), nullable=False),
            sa.Column('root_target', sa.String(), nullable=False),
            sa.Column('recon_scan_id', sa.String(), nullable=True),
            sa.Column('summary', sa.Text(), nullable=True),
            sa.Column('diff', sa.Text(), nullable=True),
            sa.Column('created_by', sa.String(), nullable=True),
            sa.Column('created_at', sa.Float(), nullable=False),
            sa.PrimaryKeyConstraint('snapshot_id')
        )

    if not table_exists('asm_alerts'):
        op.create_table(
            'asm_alerts',
            sa.Column('alert_id', sa.String(), nullable=False),
            sa.Column('asset_id', sa.String(), nullable=True),
            sa.Column('root_target', sa.String(), nullable=False),
            sa.Column('alert_type', sa.String(), nullable=False),
            sa.Column('severity', sa.String(), nullable=False),
            sa.Column('title', sa.String(), nullable=False),
            sa.Column('detail', sa.Text(), nullable=True),
            sa.Column('status', sa.String(), nullable=False),
            sa.Column('created_at', sa.Float(), nullable=False),
            sa.Column('updated_at', sa.Float(), nullable=False),
            sa.PrimaryKeyConstraint('alert_id')
        )

    create_index_safe('ix_asm_assets_root_target', 'asm_assets', ['root_target'])
    create_index_safe('ix_asm_assets_type', 'asm_assets', ['asset_type'])
    create_index_safe('ix_asm_assets_status', 'asm_assets', ['status'])
    create_index_safe('ix_asm_assets_severity', 'asm_assets', ['severity'])
    create_index_safe('ix_asm_snapshots_root_target', 'asm_snapshots', ['root_target'])
    create_index_safe('ix_asm_alerts_root_target', 'asm_alerts', ['root_target'])
    create_index_safe('ix_asm_alerts_status', 'asm_alerts', ['status'])


def downgrade():
    try:
        op.drop_index('ix_asm_alerts_status', table_name='asm_alerts')
        op.drop_index('ix_asm_alerts_root_target', table_name='asm_alerts')
        op.drop_index('ix_asm_snapshots_root_target', table_name='asm_snapshots')
        op.drop_index('ix_asm_assets_severity', table_name='asm_assets')
        op.drop_index('ix_asm_assets_status', table_name='asm_assets')
        op.drop_index('ix_asm_assets_type', table_name='asm_assets')
        op.drop_index('ix_asm_assets_root_target', table_name='asm_assets')
        op.drop_table('asm_alerts')
        op.drop_table('asm_snapshots')
        op.drop_table('asm_assets')
    except Exception:
        pass
