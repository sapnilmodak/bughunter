"""
Migration Manager - Database schema versioning and migration execution.

Tracks applied migrations and executes pending migrations in order.
"""

import os
from typing import List, Dict, Any, Optional
from pathlib import Path
import importlib.util
import inspect

from siorf.utils.logger import Logger
from siorf.storage.exceptions import MigrationRollbackUnsupported

logger = Logger.get_logger(__name__)


class Migration:
    """Represents a database migration."""
    
    def __init__(self, version: str, name: str, up_func, down_func=None):
        """
        Initialize migration.
        
        Args:
            version: Migration version (e.g., "0001")
            name: Migration name
            up_func: Function to apply migration
            down_func: Optional function to rollback migration
        """
        self.version = version
        self.name = name
        self.up_func = up_func
        self.down_func = down_func
    
    async def up(self, db) -> None:
        """Apply migration."""
        await self.up_func(db)
    
    async def down(self, db) -> None:
        """Rollback migration."""
        if self.down_func:
            await self.down_func(db)
        else:
            raise MigrationRollbackUnsupported(self.version)


class MigrationManager:
    """Manages database migrations."""
    
    def __init__(self, db, migrations_dir: Optional[str] = None):
        """
        Initialize migration manager.
        
        Args:
            db: Database instance (Database or PostgreSQLDatabase)
            migrations_dir: Path to migrations directory
        """
        self.db = db
        self.logger = Logger.get_logger(__name__)
        
        if migrations_dir:
            self.migrations_dir = Path(migrations_dir)
        else:
            # Default to migrations directory relative to this file
            self.migrations_dir = Path(__file__).parent
        
        self.migrations: List[Migration] = []
        self._load_migrations()
    
    def _load_migrations(self) -> None:
        """Load all migration files from migrations directory."""
        if not self.migrations_dir.exists():
            self.logger.warning(f"Migrations directory not found: {self.migrations_dir}")
            return
        
        # Find all Python files matching migration pattern (0001_*.py)
        migration_files = sorted(self.migrations_dir.glob("[0-9][0-9][0-9][0-9]_*.py"))
        
        for migration_file in migration_files:
            try:
                # Extract version from filename (e.g., "0001_initial_schema.py" -> "0001")
                version = migration_file.stem.split("_", 1)[0]
                
                # Load module
                spec = importlib.util.spec_from_file_location(
                    f"migration_{version}",
                    migration_file
                )
                module = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(module)
                
                # Find up and down functions
                up_func = getattr(module, "up", None)
                down_func = getattr(module, "down", None)
                
                if not up_func:
                    self.logger.warning(f"Migration {migration_file.name} has no 'up' function")
                    continue
                
                # Get migration name from module docstring or filename
                name = getattr(module, "__doc__", migration_file.stem).strip().split("\n")[0] if hasattr(module, "__doc__") else migration_file.stem
                
                migration = Migration(version, name, up_func, down_func)
                self.migrations.append(migration)
                self.logger.debug(f"Loaded migration {version}: {name}")
                
            except Exception as e:
                self.logger.error(f"Failed to load migration {migration_file.name}: {e}")
                continue
        
        # Sort migrations by version
        self.migrations.sort(key=lambda m: m.version)
    
    async def _ensure_migrations_table(self) -> None:
        """Ensure schema_migrations table exists."""
        # Check if table exists by trying to query it
        try:
            await self.db.fetchone("SELECT * FROM schema_migrations LIMIT 1")
        except Exception:
            # Table doesn't exist, create it
            await self.db.execute("""
                CREATE TABLE IF NOT EXISTS schema_migrations (
                    version TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    applied_at REAL NOT NULL
                )
            """)
    
    async def get_applied_migrations(self) -> List[str]:
        """Get list of applied migration versions."""
        await self._ensure_migrations_table()
        rows = await self.db.fetchall("SELECT version FROM schema_migrations ORDER BY version")
        return [row["version"] for row in rows]
    
    def _is_postgres(self) -> bool:
        """Check if database is PostgreSQL."""
        return hasattr(self.db, '_pool') and self.db._pool is not None
    
    async def apply_migration(self, migration: Migration) -> None:
        """Apply a single migration."""
        self.logger.info(f"Applying migration {migration.version}: {migration.name}")
        
        try:
            import time
            await migration.up(self.db)
            
            # Record migration - use appropriate parameter style
            is_postgres = self._is_postgres()
            
            if is_postgres:
                # PostgreSQL uses $1, $2, etc.
                await self.db.execute(
                    """
                    INSERT INTO schema_migrations (version, name, applied_at)
                    VALUES ($1, $2, $3)
                    ON CONFLICT(version) DO NOTHING
                    """,
                    (migration.version, migration.name, time.time())
                )
            else:
                # SQLite uses ?
                await self.db.execute(
                    """
                    INSERT INTO schema_migrations (version, name, applied_at)
                    VALUES (?, ?, ?)
                    ON CONFLICT(version) DO NOTHING
                    """,
                    (migration.version, migration.name, time.time())
                )
            
            self.logger.info(f"Migration {migration.version} applied successfully")
            
        except Exception as e:
            self.logger.error(f"Failed to apply migration {migration.version}: {e}")
            raise
    
    async def migrate(self) -> None:
        """Apply all pending migrations."""
        await self._ensure_migrations_table()
        
        applied = await self.get_applied_migrations()
        pending = [m for m in self.migrations if m.version not in applied]
        
        if not pending:
            self.logger.info("No pending migrations")
            return
        
        self.logger.info(f"Found {len(pending)} pending migration(s)")
        
        for migration in pending:
            await self.apply_migration(migration)
        
        self.logger.info("All migrations applied successfully")

