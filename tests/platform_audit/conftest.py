import pytest_asyncio

from siorf.storage.database import Database


@pytest_asyncio.fixture
async def db(tmp_path):
    d = Database(str(tmp_path / "audit.db"))
    await d.connect()
    yield d
