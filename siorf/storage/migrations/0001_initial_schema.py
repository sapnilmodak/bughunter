"""
Initial schema migration.

Creates all base tables for SIORF.
"""

from siorf.storage.exceptions import MigrationRollbackUnsupported


async def up(db):
    """Apply initial schema."""
    # All tables are created with CREATE TABLE IF NOT EXISTS in _init_schema
    # This migration is a placeholder to ensure schema_migrations table tracks version
    # The actual schema creation happens in database._init_schema()
    pass


async def down(db):
    """Rollback initial schema."""
    raise MigrationRollbackUnsupported(
        "0001",
        "Initial schema cannot be rolled back safely; restore from backup.",
    )

