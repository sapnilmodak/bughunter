"""Alembic migration 051 (adds integrations.workspace_id, the tenant column the legacy
integrations module never had - see docs/phase6/PHASE_6_LEGACY_INTEGRATION_SECURITY_FIX.md)
applies cleanly and reverses cleanly, against a throwaway SQLite database created fresh in
a pytest tmp_path - never this repository's own siorf.db.

The migration module is loaded directly by file path and driven with its own
alembic.operations.Operations bound to a plain SQLAlchemy connection, instead of running
the full `alembic upgrade head` CLI against the project's configured revision chain: this
revision's down_revision ("050") is reserved by a parallel change and is not present in
this checkout, so the full chain cannot be walked here, but this revision's own
upgrade()/downgrade() are exercised directly and for real (no mocking of alembic itself).
"""
from __future__ import annotations

import importlib.util
import os
import sys

import pytest
import sqlalchemy as sa
from sqlalchemy import inspect

_PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
MIGRATION_PATH = os.path.join(_PROJECT_ROOT, "alembic", "versions", "051_integrations_encrypt_and_scope.py")


def _ensure_real_alembic_is_imported():
    """`python -m pytest` (and plain `python -m` in general) puts the current
    working directory on sys.path[0]. This repository's own migrations folder is
    ALSO a top-level package named `alembic` (the standard Alembic project layout),
    so when the real `alembic` distribution hasn't been imported yet, Python resolves
    `import alembic` to this repo's `alembic/__init__.py` instead of the installed
    library - which has no `op` attribute, breaking `from alembic import op` inside
    every migration file. This only ever happens when migrations are loaded this way
    (directly, for a unit test); `alembic upgrade head` never hits it, because the
    real package is already imported before the CLI ever touches a migration file.
    Fixed here by deprioritizing the project root in sys.path for one import.
    """
    cached = sys.modules.get("alembic")
    if cached is not None and not os.path.abspath(getattr(cached, "__file__", "") or "").startswith(_PROJECT_ROOT):
        return  # the real one is already cached; nothing to do
    for name in [m for m in list(sys.modules) if m == "alembic" or m.startswith("alembic.")]:
        del sys.modules[name]
    original = sys.path[:]
    try:
        sys.path = [p for p in original if os.path.abspath(p or ".") != _PROJECT_ROOT] + \
                   [p for p in original if os.path.abspath(p or ".") == _PROJECT_ROOT]
        import alembic.operations  # noqa: F401
        import alembic.runtime.migration  # noqa: F401
    finally:
        sys.path = original


def _load_migration():
    _ensure_real_alembic_is_imported()
    spec = importlib.util.spec_from_file_location("migration_051_under_test", MIGRATION_PATH)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def _bind_op(module, connection):
    from alembic.operations import Operations
    from alembic.runtime.migration import MigrationContext
    module.op = Operations(MigrationContext.configure(connection))


@pytest.fixture()
def engine(tmp_path):
    db_path = tmp_path / "migration_051.db"
    eng = sa.create_engine(f"sqlite:///{db_path}")
    with eng.begin() as conn:
        conn.execute(sa.text(
            """
            CREATE TABLE integrations (
                integration_id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                type TEXT NOT NULL,
                config TEXT,
                enabled INTEGER DEFAULT 1,
                created_at REAL NOT NULL,
                updated_at REAL NOT NULL
            )
            """
        ))
        conn.execute(sa.text(
            "INSERT INTO integrations (integration_id,name,type,config,enabled,created_at,updated_at) "
            "VALUES ('i1','n','jira','{}',1,1.0,1.0)"
        ))
    yield eng
    eng.dispose()


def test_upgrade_adds_a_nullable_workspace_id_and_never_guesses_existing_rows(engine):
    module = _load_migration()
    with engine.connect() as conn:
        _bind_op(module, conn)
        module.upgrade()
        conn.commit()

    cols = {c["name"] for c in inspect(engine).get_columns("integrations")}
    assert "workspace_id" in cols

    with engine.connect() as conn:
        row = conn.execute(sa.text("SELECT workspace_id FROM integrations WHERE integration_id='i1'")).fetchone()
    assert row[0] is None, "a pre-existing row must stay unscoped (admin-only), never assigned a guessed workspace"


def test_upgrade_is_idempotent(engine):
    module = _load_migration()
    for _ in range(2):
        with engine.connect() as conn:
            _bind_op(module, conn)
            module.upgrade()
            conn.commit()
    cols = [c["name"] for c in inspect(engine).get_columns("integrations")]
    assert cols.count("workspace_id") == 1


def test_downgrade_reverses_cleanly_and_data_survives(engine):
    module = _load_migration()
    with engine.connect() as conn:
        _bind_op(module, conn)
        module.upgrade()
        conn.commit()
    with engine.connect() as conn:
        conn.execute(sa.text("UPDATE integrations SET workspace_id='ws-1' WHERE integration_id='i1'"))
        conn.commit()

    with engine.connect() as conn:
        _bind_op(module, conn)
        module.downgrade()
        conn.commit()

    cols = {c["name"] for c in inspect(engine).get_columns("integrations")}
    assert "workspace_id" not in cols

    with engine.connect() as conn:
        row = conn.execute(sa.text("SELECT integration_id, name, type FROM integrations WHERE integration_id='i1'")).fetchone()
    assert tuple(row) == ("i1", "n", "jira"), "downgrade must not drop or corrupt the row itself"
