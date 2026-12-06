"""Syslog listener that forwards to the platform: receives UDP and TCP (newline or RFC 6587 octet-counted) messages, batches them and posts them to a push source of format `syslog`.

  ANAVESHAK_INGEST_URL=https://host/api/v1/purple-ingest/<source id> ANAVESHAK_INGEST_TOKEN=... python -m siorf.purpleops.telemetry.syslog_forwarder --port 5514

Run it next to the log producers: syslog itself is neither authenticated nor encrypted, so bind it to a trusted interface (the default is 127.0.0.1). The token travels only in the HTTPS request.
Bounded queue: when the platform is unreachable and the queue is full, new messages are dropped AND counted; nothing is silently lost without a log line.
On SIGINT/SIGTERM it stops listening, sends what is queued for up to --drain-timeout seconds and logs what could not be delivered. See docs/syslog-forwarder.md."""
from __future__ import annotations

import argparse
import asyncio
import gzip
import hashlib
import hmac
import logging
import os
import signal
import time
from typing import List, Optional
from urllib.parse import urlsplit

import aiohttp

log = logging.getLogger("anaveshak.syslog_forwarder")
MAX_LINE = 16 * 1024
SERVER_MAX_RECORDS = 1000               # purple-ingest refuses larger batches
MAX_BATCH_BYTES = 4 * 1024 * 1024 + 512 * 1024     # uncompressed; the server limit is 5 MB
LOOPBACK_HOSTS = ("127.0.0.1", "localhost", "::1")


def _url_allowed(url: str) -> bool:
    """https anywhere; plain http only when the hostname is exactly a loopback name (or explicitly allowed)."""
    try:
        parts = urlsplit(url)
        host = parts.hostname
    except ValueError:
        return False
    # "@" and "\\" make different URL parsers disagree about which host is meant
    if not host or "@" in parts.netloc or "\\" in url:
        return False
    if parts.scheme == "https":
        return True
    return parts.scheme == "http" and (host in LOOPBACK_HOSTS or os.getenv("ANAVESHAK_INGEST_ALLOW_HTTP") == "true")


class Forwarder:
    def __init__(self, url: str, token: str, signing_secret: Optional[str] = None, batch: int = 500, interval: float = 2.0, queue_size: int = 50_000, retries: int = 5):
        if not _url_allowed(url):
            raise ValueError("the ingest URL must be https (set ANAVESHAK_INGEST_ALLOW_HTTP=true only on an isolated network)")
        self.url, self.token, self.secret = url, token, signing_secret
        self.batch, self.interval, self.retries = max(1, min(batch, SERVER_MAX_RECORDS)), interval, retries
        self.in_flight = 0                       # taken from the queue, not yet sent or given up
        self.queue: "asyncio.Queue[str]" = asyncio.Queue(queue_size)
        self.sent = self.dropped = self.failed = 0

    def accept(self, data: bytes) -> None:
        line = data[:MAX_LINE].decode("utf-8", "replace").strip("\r\n\x00 ")
        # the server splits the body with str.splitlines(), so no separator it knows may survive inside a message
        line = " ".join(line.splitlines())
        if not line:
            return
        try:
            self.queue.put_nowait(line)
        except asyncio.QueueFull:
            self.dropped += 1
            if self.dropped % 1000 == 1:
                log.warning("queue full: %d messages dropped so far", self.dropped)

    async def post(self, session: aiohttp.ClientSession, lines: List[str]) -> bool:
        body = gzip.compress("\n".join(lines).encode())
        delay = 1.0
        for attempt in range(self.retries):
            headers = {"X-Ingest-Token": self.token, "Content-Type": "text/plain", "Content-Encoding": "gzip"}
            if self.secret:
                ts = str(int(time.time()))
                headers.update({"X-Ingest-Timestamp": ts, "X-Ingest-Signature": "sha256=" + hmac.new(self.secret.encode(), f"{ts}.".encode() + body, hashlib.sha256).hexdigest()})
            try:
                async with session.post(self.url, data=body, headers=headers, allow_redirects=False, skip_auto_headers=("Accept-Encoding",)) as r:
                    if r.status == 200:
                        self.sent += len(lines)
                        return True
                    if r.status not in (429, 502, 503, 504):
                        log.error("the platform refused a batch: HTTP %d", r.status)
                        break
            except (aiohttp.ClientError, asyncio.TimeoutError) as exc:
                log.warning("cannot reach the platform: %s", type(exc).__name__)
            await asyncio.sleep(delay)
            delay = min(delay * 2, 30.0)
        self.failed += len(lines)
        log.error("gave up on %d messages (%d failed in total)", len(lines), self.failed)
        return False

    async def run(self, stop: asyncio.Event) -> None:
        async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=30), auto_decompress=True) as session:
            carry: Optional[str] = None          # did not fit in the previous batch
            while not (stop.is_set() and carry is None and self.queue.empty()):
                lines: List[str] = []
                size = 0
                deadline = time.monotonic() + self.interval
                while len(lines) < self.batch and (time.monotonic() < deadline):
                    if carry is not None:
                        line, carry = carry, None
                    else:
                        try:
                            line = await asyncio.wait_for(self.queue.get(), max(0.05, min(0.25, deadline - time.monotonic())))
                        except asyncio.TimeoutError:
                            if stop.is_set():
                                break
                            continue
                        self.in_flight += 1
                    n = len(line.encode()) + 1
                    if lines and size + n > MAX_BATCH_BYTES:
                        carry = line
                        break
                    lines.append(line)
                    size += n
                if lines:
                    await self.post(session, lines)
                    self.in_flight -= len(lines)

    async def tcp(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        buf = b""
        try:
            while True:
                chunk = await reader.read(65536)
                if not chunk:
                    break
                buf += chunk
                while buf:
                    head, sep, rest = buf.partition(b" ")
                    if sep and head.isdigit() and 0 < int(head) <= MAX_LINE and rest[:1] == b"<":    # octet counting
                        n = int(head)
                        if len(rest) < n:
                            break
                        self.accept(rest[:n])
                        buf = rest[n:]
                    else:
                        line, nl, rest = buf.partition(b"\n")
                        if not nl:
                            break
                        self.accept(line)
                        buf = rest
                if len(buf) > MAX_LINE + 16:                         # a peer that never ends a line cannot grow memory
                    self.accept(buf)
                    buf = b""
            self.accept(buf)
        finally:
            writer.close()


class _UDP(asyncio.DatagramProtocol):
    def __init__(self, f: Forwarder):
        self.f = f

    def datagram_received(self, data: bytes, addr) -> None:
        self.f.accept(data)


async def serve(f: Forwarder, host: str, port: int, stop: asyncio.Event, drain_timeout: float = 30.0) -> None:
    loop = asyncio.get_running_loop()
    connections: dict = {}                    # handler task -> writer

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        task = asyncio.current_task()
        connections[task] = writer
        try:
            await f.tcp(reader, writer)
        finally:
            connections.pop(task, None)

    transport, _ = await loop.create_datagram_endpoint(lambda: _UDP(f), local_addr=(host, port))
    server = await asyncio.start_server(handle, host, port)
    log.info("listening on %s:%d (udp and tcp)", host, port)
    finish = asyncio.Event()                  # set once nothing new can arrive
    sender = asyncio.create_task(f.run(finish))
    stopping = asyncio.create_task(stop.wait())
    try:
        await asyncio.wait({sender, stopping}, return_when=asyncio.FIRST_COMPLETED)
        server.close()
        transport.close()
        for writer in list(connections.values()):
            writer.close()
        if connections:                       # let handlers queue their last partial line
            await asyncio.wait(list(connections), timeout=2.0)
        finish.set()
        done, _ = await asyncio.wait({sender}, timeout=drain_timeout)
        if done:
            sender.result()
        else:
            log.error("drain timed out after %.0fs: %d messages were not delivered", drain_timeout, f.queue.qsize() + f.in_flight)
    finally:
        server.close()
        transport.close()
        for task in (sender, stopping):
            task.cancel()
        await asyncio.gather(sender, stopping, return_exceptions=True)


def install_signal_handlers(loop: asyncio.AbstractEventLoop, stop: asyncio.Event) -> None:
    """First SIGINT/SIGTERM (SIGBREAK on Windows) starts the drain; a second one aborts it."""
    def on_signal(signum, frame=None) -> None:
        if stop.is_set():
            raise KeyboardInterrupt
        log.info("signal %d received: draining the queue", signum)
        loop.call_soon_threadsafe(stop.set)

    for name in ("SIGINT", "SIGTERM", "SIGBREAK"):
        if hasattr(signal, name):
            signal.signal(getattr(signal, name), on_signal)     # works on every platform, unlike loop.add_signal_handler


def main() -> None:                                                  # pragma: no cover (thin CLI around tested code)
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=5514)
    ap.add_argument("--drain-timeout", type=float, default=30.0, help="seconds to keep sending after an exit signal")
    a = ap.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    f = Forwarder(os.environ["ANAVESHAK_INGEST_URL"], os.environ["ANAVESHAK_INGEST_TOKEN"], os.getenv("ANAVESHAK_INGEST_SIGNING_SECRET"))

    async def run() -> None:
        stop = asyncio.Event()
        install_signal_handlers(asyncio.get_running_loop(), stop)
        await serve(f, a.host, a.port, stop, a.drain_timeout)

    try:
        asyncio.run(run())
    except KeyboardInterrupt:
        log.warning("aborted: %d messages were not delivered", f.queue.qsize() + f.in_flight)
    log.info("stopped: %d sent, %d dropped, %d failed", f.sent, f.dropped, f.failed)


if __name__ == "__main__":
    main()
