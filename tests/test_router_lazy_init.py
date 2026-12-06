"""Routers that build their repository on first use must serve requests that arrive together: none may see a half-initialised router."""
import asyncio

import pytest

from siorf.api.routers import cve_templates, exploitdb

pytestmark = pytest.mark.asyncio


class SlowDatabase:
    async def connect(self) -> None:
        await asyncio.sleep(0.02)                            # long enough for the other requests to arrive


@pytest.mark.parametrize("module, parts", [(cve_templates, ("_repo",)), (exploitdb, ("_exploitdb_repo", "_authorized_targets_repo", "_poc_runner"))])
async def test_first_requests_arriving_together_all_get_a_ready_router(monkeypatch, module, parts):
    db = SlowDatabase()
    monkeypatch.setattr(module, "shared_database", lambda: db)
    for name in ("_db", *parts):
        monkeypatch.setattr(module, name, None)

    async def request():
        got = await module._get_db()
        assert got is db and all(getattr(module, name) is not None for name in parts)

    await asyncio.gather(*(request() for _ in range(5)))
