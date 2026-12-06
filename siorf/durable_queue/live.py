"""Cross-process delivery of WebSocket messages and of the OOB listener state (PostgreSQL).

Every process publishes what it would send to its own sockets with NOTIFY; every other
process hands it to its own ConnectionManager, which applies the same channel subscription
and per-user ownership filtering as for a local message. Delivery is best effort, like the
socket itself: clients re-read state over REST after a gap.
"""

import asyncio
import json
import time
import uuid
from typing import Any, Dict, Optional

from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)

CHANNEL = "siorf_live"
_INLINE_LIMIT = 7000  # NOTIFY payloads must stay under 8000 bytes
_EVENT_TTL = 300.0
_BACKLOG = 2000


class LiveRelay:
    def __init__(self, db: Any, manager: Any, origin: str):
        self.db, self.manager, self.origin = db, manager, origin
        self._out: asyncio.Queue = asyncio.Queue(_BACKLOG)
        self._in: asyncio.Queue = asyncio.Queue(_BACKLOG)
        self._tasks: list = []
        self._pruned = 0.0
        self.listening = asyncio.Event()

    async def start(self) -> None:
        self._tasks = [asyncio.create_task(t()) for t in (self._send, self._listen, self._deliver)]
        self.manager.relay = self

    async def stop(self) -> None:
        if self.manager.relay is self:
            self.manager.relay = None
        # Flush what is already queued (a final "completed" message) before stopping.
        deadline = time.monotonic() + 2.0
        while not self._out.empty() and time.monotonic() < deadline:
            await asyncio.sleep(0.05)
        for task in self._tasks:
            task.cancel()
        await asyncio.gather(*self._tasks, return_exceptions=True)
        self._tasks = []

    @staticmethod
    def _put(queue: asyncio.Queue, item: Any) -> None:
        if queue.full():
            queue.get_nowait()  # drop the oldest rather than block a scan
        queue.put_nowait(item)

    def publish(self, kind: str, channel: Optional[str], message: Dict[str, Any]) -> None:
        self._put(self._out, {"o": self.origin, "k": kind, "c": channel, "m": message})

    async def _send(self) -> None:
        while True:
            item = await self._out.get()
            try:
                text = json.dumps(item, default=str)
                if len(text.encode("utf-8")) > _INLINE_LIMIT:
                    event_id = uuid.uuid4().hex
                    await self.db.execute(
                        "INSERT INTO queue_live_events (event_id, body, created_at) VALUES (?, ?, ?)",
                        (event_id, text, time.time()))
                    text = json.dumps({"o": self.origin, "ref": event_id})
                await self.db.execute("SELECT pg_notify(?, ?)", (CHANNEL, text))
                if time.time() - self._pruned > _EVENT_TTL:
                    self._pruned = time.time()
                    await self.db.execute(
                        "DELETE FROM queue_live_events WHERE created_at < ?", (self._pruned - _EVENT_TTL,))
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001
                logger.warning(f"Live update not published: {exc}")

    async def _listen(self) -> None:
        import asyncpg

        while True:
            connection = None
            try:
                connection = await asyncpg.connect(self.db.database_url, timeout=10)
                await connection.add_listener(
                    CHANNEL, lambda _c, _pid, _channel, text: self._put(self._in, text))
                self.listening.set()
                while True:
                    await asyncio.sleep(15)
                    await connection.execute("SELECT 1")
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001
                logger.warning(f"Live update listener reconnecting: {exc}")
                await asyncio.sleep(2)
            finally:
                self.listening.clear()
                if connection is not None and not connection.is_closed():
                    connection.terminate()

    async def _deliver(self) -> None:
        while True:
            text = await self._in.get()
            try:
                item = json.loads(text)
                if item.get("o") == self.origin:
                    continue
                if "ref" in item:
                    row = await self.db.fetchone(
                        "SELECT body FROM queue_live_events WHERE event_id = ?", (item["ref"],))
                    if not row:
                        continue
                    item = json.loads(row["body"])
                if item["k"] == "broadcast":
                    await self.manager.deliver_broadcast(item["m"])
                else:
                    await self.manager.deliver_to_channel(item["c"], item["m"])
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001
                logger.warning(f"Live update not delivered: {exc}")


class OOBStatusShare:
    """The listeners run in one process; the others report that process' state."""

    KEY = "oob_listeners"

    def __init__(self, db: Any, interval: float = 5.0):
        self.db, self.interval = db, interval
        self._task: Optional[asyncio.Task] = None

    async def start(self) -> None:
        await self.tick()
        self._task = asyncio.create_task(self._loop())

    async def stop(self) -> None:
        if self._task:
            self._task.cancel()
            await asyncio.gather(self._task, return_exceptions=True)

    async def tick(self) -> None:
        from siorf.attack_engine import oob_listener

        local = oob_listener.local_listener_status()
        if local is not None:
            await self.db.execute(
                "INSERT INTO queue_runtime_state (state_key, body, updated_at) VALUES (?, ?, ?) "
                "ON CONFLICT (state_key) DO UPDATE SET body = excluded.body, updated_at = excluded.updated_at",
                (self.KEY, json.dumps(local), time.time()))
            return
        row = await self.db.fetchone(
            "SELECT body, updated_at FROM queue_runtime_state WHERE state_key = ?", (self.KEY,))
        fresh = row and time.time() - float(row["updated_at"]) < self.interval * 4
        oob_listener.set_remote_status(json.loads(row["body"]) if fresh else None)

    async def _loop(self) -> None:
        while True:
            await asyncio.sleep(self.interval)
            try:
                await self.tick()
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001
                logger.debug(f"OOB listener status not shared: {exc}")
