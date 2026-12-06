import pytest_asyncio

from siorf.campaigns.governance import Actor
from siorf.digital_twin.platform import DigitalTwinPlatform
from siorf.storage.database import Database
from tests.intelligence.helpers import add_workspace, make_sources


@pytest_asyncio.fixture
async def db(tmp_path):
    d = Database(str(tmp_path / "dt.db"))
    await d.connect()
    await make_sources(d)
    for ws in ("w1", "w2"):
        await add_workspace(d, ws)
    yield d


@pytest_asyncio.fixture
async def plat(db):
    p = DigitalTwinPlatform(db)
    await p.ensure_schema()
    return p


@pytest_asyncio.fixture
def actor():
    return Actor("alice", False, frozenset(), "alice")
