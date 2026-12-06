"""
One database handle per process for routers that do not use ``Depends(get_database)``.

Calling ``create_database()`` inside every request builds a new PostgreSQL
connection pool each time and never closes it.
"""

from typing import Any, Dict

from siorf.storage import database_factory

_instances: Dict[Any, Any] = {}


def shared_database():
    """Return the cached database built by the current factory (it connects lazily)."""
    factory = database_factory.create_database
    db = _instances.get(factory)
    if db is None:
        db = _instances[factory] = factory()
    return db
