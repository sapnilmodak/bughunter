"""Add uploaded_by (owner) column to binary_analyses table

Fixes an IDOR: binary_analyses had no owner column, so every
/api/v1/binary-analysis/{analysis_id}/* endpoint could only gate access via a
role-level permission check, letting any operator read/download/delete any
other user's uploaded binary and its analysis results.

Revision ID: 021
Revises: 020
Create Date: 2026-08-10 00:00:00.000000

"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy import inspect
from sqlalchemy.exc import ProgrammingError, OperationalError


# revision identifiers, used by Alembic.
revision = '021'
down_revision = '020'
branch_labels = None
depends_on = None


def table_exists(table_name: str) -> bool:
    try:
        bind = op.get_bind()
        inspector = inspect(bind)
        return table_name in inspector.get_table_names()
    except Exception:
        return False


def upgrade():
    if not table_exists('binary_analyses'):
        return

    bind = op.get_bind()
    inspector = inspect(bind)
    columns = {column['name'] for column in inspector.get_columns('binary_analyses')}

    if 'uploaded_by' not in columns:
        try:
            op.add_column('binary_analyses', sa.Column('uploaded_by', sa.String(), nullable=True))
        except (ProgrammingError, OperationalError) as e:
            if 'already exists' not in str(e).lower() and 'duplicate' not in str(e).lower():
                raise

    indexes = {index['name'] for index in inspector.get_indexes('binary_analyses')}
    if 'ix_binary_analyses_uploaded_by' not in indexes:
        try:
            op.create_index('ix_binary_analyses_uploaded_by', 'binary_analyses', ['uploaded_by'])
        except (ProgrammingError, OperationalError) as e:
            if 'already exists' not in str(e).lower() and 'duplicate' not in str(e).lower():
                raise


def downgrade():
    if not table_exists('binary_analyses'):
        return
    try:
        op.drop_index('ix_binary_analyses_uploaded_by', table_name='binary_analyses')
    except Exception:
        pass
    try:
        op.drop_column('binary_analyses', 'uploaded_by')
    except Exception:
        pass
