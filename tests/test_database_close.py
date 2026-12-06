"""Closing the SQLite database must wait for work that is still using the connection (closing under it crashed the interpreter)."""
import asyncio

import pytest

from siorf.storage.database import Database

pytestmark = pytest.mark.asyncio


async def test_close_waits_for_a_running_transaction(tmp_path):
    path = str(tmp_path / "close.db")
    db = Database(path)
    await db.connect()
    await db.execute("CREATE TABLE t (n INTEGER)")
    inside, finish = asyncio.Event(), asyncio.Event()

    async def writer():
        async with db.transaction():
            await db.execute("INSERT INTO t (n) VALUES (?)", (1,))
            inside.set()
            await finish.wait()
            await db.execute("INSERT INTO t (n) VALUES (?)", (2,))

    task = asyncio.create_task(writer())
    await inside.wait()
    closing = asyncio.create_task(db.close())
    await asyncio.sleep(0.05)
    assert not closing.done(), "close must not take the connection away from the transaction"
    finish.set()
    await asyncio.gather(task, closing)

    again = Database(path)
    await again.connect()
    assert [r["n"] for r in await again.fetchall("SELECT n FROM t ORDER BY n")] == [1, 2]
    await again.close()
    await again.close()                                      # closing twice is harmless
