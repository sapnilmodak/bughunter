"""
Database factory for creating database instances.

Supports both SQLite (development) and PostgreSQL (production).
"""

import os
from typing import Union
from .database import Database
from .postgres import PostgreSQLDatabase

from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)


def create_database() -> Union[Database, PostgreSQLDatabase]:
    """
    Create database instance based on configuration.
    
    Environment variables:
    - DATABASE_TYPE: "sqlite" or "postgresql" (default: "sqlite")
    - DATABASE_URL: PostgreSQL connection URL (required for PostgreSQL)
    - DATABASE_PATH: SQLite database path (default: "siorf.db")
    
    Returns:
        Database instance (SQLite or PostgreSQL)
    """
    database_type = os.getenv("DATABASE_TYPE", "sqlite").lower()
    
    if database_type == "postgresql":
        database_url = os.getenv("DATABASE_URL")
        if not database_url:
            raise ValueError(
                "DATABASE_URL environment variable is required when DATABASE_TYPE=postgresql"
            )
        
        min_pool_size = int(os.getenv("DATABASE_POOL_MIN", "5"))
        max_pool_size = int(os.getenv("DATABASE_POOL_MAX", "20"))
        
        logger.info(f"Creating PostgreSQL database connection (pool: {min_pool_size}-{max_pool_size})")
        return PostgreSQLDatabase(
            database_url=database_url,
            min_pool_size=min_pool_size,
            max_pool_size=max_pool_size
        )
    
    else:
        # Default to SQLite
        db_path = os.getenv("DATABASE_PATH", "siorf.db")
        logger.info(f"Creating SQLite database connection: {db_path}")
        return Database(db_path=db_path)

