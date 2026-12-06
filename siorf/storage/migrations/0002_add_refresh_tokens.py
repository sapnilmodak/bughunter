"""
Add refresh_tokens table migration.

Ensures refresh_tokens table exists for JWT refresh token storage.
"""


async def up(db):
    """Add refresh_tokens table if it doesn't exist."""
    # Check if table already exists
    try:
        await db.fetchone("SELECT 1 FROM refresh_tokens LIMIT 1")
        # Table exists, nothing to do
        return
    except Exception:
        # Table doesn't exist, create it
        pass
    
    # Determine database type by checking for PostgreSQL pool
    # PostgreSQL has _pool attribute, SQLite has _conn
    is_postgres = hasattr(db, '_pool') and db._pool is not None
    
    # Create refresh_tokens table
    if is_postgres:
        # PostgreSQL - use ON DELETE CASCADE
        await db.execute("""
            CREATE TABLE IF NOT EXISTS refresh_tokens (
                token TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                expires_at REAL NOT NULL,
                created_at REAL NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users(user_id) ON DELETE CASCADE
            )
        """)
    else:
        # SQLite - no ON DELETE CASCADE in CREATE TABLE (handled by foreign key)
        await db.execute("""
            CREATE TABLE IF NOT EXISTS refresh_tokens (
                token TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                expires_at REAL NOT NULL,
                created_at REAL NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users(user_id)
            )
        """)


async def down(db):
    """Remove refresh_tokens table."""
    await db.execute("DROP TABLE IF EXISTS refresh_tokens")

