import pytest_asyncio

from siorf.blast_radius.service import BlastRadiusService
from siorf.storage.database import Database
from tests.intelligence.helpers import AuditSink, add_workspace, make_sources


@pytest_asyncio.fixture
async def db(tmp_path):
    d = Database(str(tmp_path / "bz.db"))
    await d.connect()
    await make_sources(d)
    for ws in ("w1", "w2"):
        await add_workspace(d, ws)
    yield d


@pytest_asyncio.fixture
async def audit():
    return AuditSink()


@pytest_asyncio.fixture
async def svc(db, audit):
    s = BlastRadiusService(db, audit=audit)
    await s.ensure_schema()
    return s
