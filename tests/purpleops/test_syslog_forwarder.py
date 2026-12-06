import asyncio
import gzip
import os
import signal
import socket

import pytest
from aiohttp import web

from siorf.purpleops.telemetry import syslog_forwarder as sf


@pytest.mark.parametrize("url", [
    "https://host.example/ingest",
    "http://127.0.0.1:8000/ingest",
    "http://localhost/ingest",
    "http://[::1]:8000/ingest",
])
def test_allowed_urls(url):
    sf.Forwarder(url, "t")


@pytest.mark.parametrize("url", [
    "http://127.0.0.1.evil.example/ingest",
    "http://localhost.evil.example/ingest",
    "http://localhost@evil.example/ingest",
    "http://127.0.0.1:80@evil.example/ingest",
    "http://evil.example\\@localhost/ingest",
    "http://host.example/ingest",
    "ftp://localhost/x",
    "https:///nohost",
])
def test_rejected_urls(url, monkeypatch):
    monkeypatch.delenv("ANAVESHAK_INGEST_ALLOW_HTTP", raising=False)
    with pytest.raises(ValueError):
        sf.Forwarder(url, "t")


def test_batch_never_exceeds_the_server_record_limit():
    assert sf.Forwarder("http://localhost/x", "t", batch=5000).batch == 1000


def test_line_separators_cannot_multiply_records():
    f = sf.Forwarder("http://localhost/x", "t")
    f.accept("<13>a\rb c\x0cd".encode())
    assert f.queue.get_nowait().splitlines() == ["<13>a b c d"]


class Platform:
    def __init__(self, delay=0.0):
        self.bodies, self.delay = [], delay

    async def handle(self, request):
        await asyncio.sleep(self.delay)
        raw = await request.read()        # aiohttp undoes Content-Encoding itself
        self.bodies.append(gzip.decompress(raw) if raw[:2] == b"\x1f\x8b" else raw)
        return web.json_response({})

    async def __aenter__(self):
        app = web.Application(client_max_size=20 * 1024 * 1024)
        app.router.add_post("/ingest", self.handle)
        self.runner = web.AppRunner(app, shutdown_timeout=0.1)
        await self.runner.setup()
        site = web.TCPSite(self.runner, "127.0.0.1", 0)
        await site.start()
        self.url = f"http://127.0.0.1:{site._server.sockets[0].getsockname()[1]}/ingest"
        return self

    async def __aexit__(self, *exc):
        await self.runner.cleanup()

    def lines(self):
        return [line for body in self.bodies for line in body.decode().splitlines()]


@pytest.mark.asyncio
async def test_batches_are_capped_by_bytes():
    async with Platform() as platform:
        f = sf.Forwarder(platform.url, "t", batch=1000, interval=0.2)
        # invalid UTF-8 triples in size when decoded, the worst case
        for i in range(250):
            f.accept(b"<13>%03d " % i + b"\xff" * (sf.MAX_LINE - 8))
        stop = asyncio.Event()
        stop.set()
        await asyncio.wait_for(f.run(stop), 30)
        assert all(len(body) <= sf.MAX_BATCH_BYTES for body in platform.bodies)
        assert len(platform.bodies) > 1
        assert [line[4:7] for line in platform.lines()] == ["%03d" % i for i in range(250)]
        assert f.sent == 250 and f.in_flight == 0


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.mark.asyncio
@pytest.mark.skipif(os.name == "nt", reason="POSIX signals")
@pytest.mark.parametrize("signum", ["SIGTERM", "SIGINT"])
async def test_exit_signal_drains_queue_and_partial_tcp_line(signum):
    previous = {s: signal.getsignal(s) for s in (signal.SIGINT, signal.SIGTERM)}
    try:
        async with Platform() as platform:
            f = sf.Forwarder(platform.url, "t", interval=60)    # nothing is flushed on a timer
            stop = asyncio.Event()
            sf.install_signal_handlers(asyncio.get_running_loop(), stop)
            port = _free_port()
            task = asyncio.create_task(sf.serve(f, "127.0.0.1", port, stop, drain_timeout=10))
            await asyncio.sleep(0.2)
            _, writer = await asyncio.open_connection("127.0.0.1", port)
            writer.write(b"<13>first\n<13>unterminated")
            await writer.drain()
            await asyncio.sleep(0.3)
            os.kill(os.getpid(), getattr(signal, signum))
            # the connection stays open: shutdown must not wait for the peer
            await asyncio.wait_for(task, 10)
            writer.close()
            assert platform.lines() == ["<13>first", "<13>unterminated"]
    finally:
        for s, handler in previous.items():
            signal.signal(s, handler)


@pytest.mark.asyncio
async def test_drain_is_bounded_and_reports_undelivered(caplog):
    f = sf.Forwarder(f"http://127.0.0.1:{_free_port()}/ingest", "t", interval=0.1)
    f.accept(b"<13>lost")
    stop = asyncio.Event()
    task = asyncio.create_task(sf.serve(f, "127.0.0.1", _free_port(), stop, drain_timeout=0.5))
    await asyncio.sleep(0.3)
    stop.set()
    await asyncio.wait_for(task, 5)
    assert "1 messages were not delivered" in caplog.text
