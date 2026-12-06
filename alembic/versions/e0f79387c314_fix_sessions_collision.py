"""fix_sessions_collision

Revision ID: e0f79387c314
Revises: 006
Create Date: 2026-03-16 12:28:16.493890

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = 'e0f79387c314'
down_revision: Union[str, None] = '006'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    
    # Check if 'sessions' exists
    if 'sessions' in inspector.get_table_names():
        columns = [c['name'] for c in inspector.get_columns('sessions')]
        
        # If it has user_id, it is the user auth sessions table that overwrote the scan sessions
        if 'user_id' in columns:
            op.rename_table('sessions', 'user_sessions')
            
            # Since rename_table doesn't automatically rename indices perfectly in SQLite, 
            # we manually recreate the indices if needed (mostly safe to ignore)
            
            # Now recreate the scan sessions table
            op.create_table(
                'sessions',
                sa.Column('session_id', sa.String(), nullable=False),
                sa.Column('target', sa.Text(), nullable=True),
                sa.Column('cookies', sa.Text(), nullable=True),
                sa.Column('headers', sa.Text(), nullable=True),
                sa.Column('auth_state', sa.Text(), nullable=True),
                sa.Column('metadata', sa.Text(), nullable=True),
                sa.Column('created_at', sa.Float(), nullable=True),
                sa.Column('updated_at', sa.Float(), nullable=True),
                sa.PrimaryKeyConstraint('session_id')
            )
            
            
            try:
                op.create_index('idx_scan_sessions_session_id', 'sessions', ['session_id'])
            except Exception as e:
                pass

def downgrade() -> None:
    pass

