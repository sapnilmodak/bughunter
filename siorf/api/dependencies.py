"""
FastAPI dependencies for database and common services.

Provides dependency injection for database connections,
ensuring proper lifecycle management and no connection leaks.
"""

from typing import Union
from fastapi import Depends
import asyncio

from siorf.storage.database_factory import create_database
from siorf.storage.database import Database
from siorf.storage.postgres import PostgreSQLDatabase


# Global database instance (singleton pattern)
_db_instance: Union[Database, PostgreSQLDatabase, None] = None
_db_lock = asyncio.Lock()


async def get_database() -> Union[Database, PostgreSQLDatabase]:
    """
    FastAPI dependency to get database instance.
    
    Returns a singleton database instance with proper connection management.
    For PostgreSQL, uses connection pooling (auto-managed).
    For SQLite, connection is persistent but properly managed.
    
    Returns:
        Database instance (SQLite or PostgreSQL)
    """
    global _db_instance
    
    if _db_instance is None:
        async with _db_lock:
            if _db_instance is None:
                db = create_database()
                await db.connect()
                _db_instance = db
    
    return _db_instance


def get_scan_service():
    """
    Get scan service instance.
    
    Returns:
        ScanService instance or None if not initialized
    """
    from .server import get_scan_service as _get_scan_service
    return _get_scan_service()
