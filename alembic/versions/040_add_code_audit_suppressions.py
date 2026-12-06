"""Add code_audit_suppressions table (persistent false-positive suppression rules)

Revision ID: 040
Revises: 039
Create Date: 2026-11-24 00:00:00.000000

Lets an analyst mark a Code Audit finding as a false positive from the UI,
at one of three scopes: this exact finding (rule_id+file+line), this rule in
this file (rule_id+file), or this rule everywhere (rule_id only). Rules are
applied at READ time (GET /api/v1/code-audit/{audit_id}) over every audit's
findings, past and future, rather than mutating stored scan results - so
adding or removing a rule takes effect immediately with no re-scan needed.
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy import inspect
from sqlalchemy.exc import ProgrammingError, OperationalError


# revision identifiers, used by Alembic.
revision = '040'
down_revision = '039'
branch_labels = None
depends_on = None


def table_exists(table_name: str) -> bool:
    try:
        bind = op.get_bind()
        inspector = inspect(bind)
        return table_name in inspector.get_table_names()
    except Exception:
        return False


def create_table_safe(table_name: str, *args, **kwargs):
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
    create_table_safe(
        'code_audit_suppressions',
        sa.Column('suppression_id', sa.String(), nullable=False),
        sa.Column('scope', sa.String(), nullable=False),  # 'finding' | 'file' | 'rule'
        sa.Column('rule_id', sa.String(), nullable=False),
        sa.Column('file', sa.String(), nullable=True),
        sa.Column('line', sa.Integer(), nullable=True),
        sa.Column('reason', sa.Text(), nullable=False),
        sa.Column('created_by', sa.String(), nullable=True),
        sa.Column('created_at', sa.Float(), nullable=False),
        sa.PrimaryKeyConstraint('suppression_id')
    )
    create_index_safe('ix_code_audit_suppressions_rule_id', 'code_audit_suppressions', ['rule_id'])


def downgrade():
    try:
        op.drop_index('ix_code_audit_suppressions_rule_id', table_name='code_audit_suppressions')
        op.drop_table('code_audit_suppressions')
    except Exception:
        pass
