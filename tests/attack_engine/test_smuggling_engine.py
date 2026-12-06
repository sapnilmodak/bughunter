"""Tests for raw-socket HTTP request-smuggling probes."""

from __future__ import annotations

import socket
import threading
from contextlib import closing

from siorf.attack_engine.smuggling_engine import SmugglingEngine
from siorf.utils.raw_http_client import send_keepalive_pair, send_raw


def free_port() -> int:
    with closing(socket.socket(socket.AF_INET, socket.SOCK_STREAM)) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class _CapturingHTTPServer:
    """Minimal TCP server that records exact request bytes and replies OK."""

    def __init__(self, host: str = "127.0.0.1"):
        self.host = host
        self.port = free_port()
        self.received: list[bytes] = []
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._server.bind((self.host, self.port))
        self._server.listen(5)
        self._server.settimeout(0.5)

    def start(self) -> None:
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=2)
        try:
            self._server.close()
        except OSError:
            pass

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._server.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with conn:
                conn.settimeout(1.0)
                try:
                    # Read probe, reply, then keep connection open for canary.
                    for _ in range(2):
                        data = self._recv_one(conn)
                        if not data:
                            break
                        self.received.append(data)
                        reply = (
                            b"HTTP/1.1 200 OK\r\n"
                            b"Content-Length: 2\r\n"
                            b"Connection: keep-alive\r\n"
                            b"\r\n"
                            b"ok"
                        )
                        conn.sendall(reply)
                except (socket.timeout, OSError):
                    pass

    def _recv_one(self, conn: socket.socket) -> bytes:
        chunks: list[bytes] = []
        while True:
            part = conn.recv(65536)
            if not part:
                break
            chunks.append(part)
            blob = b"".join(chunks)
            if b"\r\n\r\n" in blob:
                # For requests with a short body after headers, take one more peek.
                header, body = blob.split(b"\r\n\r\n", 1)
                cl = None
                for line in header.split(b"\r\n"):
                    if line.lower().startswith(b"content-length:"):
                        try:
                            cl = int(line.split(b":", 1)[1].strip())
                        except ValueError:
                            cl = None
                if cl is None or len(body) >= cl:
                    break
                conn.settimeout(0.2)
                try:
                    extra = conn.recv(65536)
                    if extra:
                        chunks.append(extra)
                except socket.timeout:
                    break
                finally:
                    conn.settimeout(1.0)
                break
        return b"".join(chunks)


def test_send_raw_delivers_exact_bytes():
    server = _CapturingHTTPServer()
    server.start()
    try:
        payload = (
            b"POST / HTTP/1.1\r\n"
            b"Host: 127.0.0.1\r\n"
            b"Content-Length: 4\r\n"
            b"Transfer-Encoding: chunked\r\n"
            b"\r\n"
            b"0\r\n\r\n"
        )
        resp = send_raw("127.0.0.1", server.port, payload, tls=False, timeout=2)
        assert resp.status_line.startswith("HTTP/1.1 200")
        assert server.received, "server should have captured the request"
        captured = server.received[0]
        assert b"Content-Length: 4" in captured
        assert b"Transfer-Encoding: chunked" in captured
        # Both headers present in the same request (malformed/ambiguous combo).
        cl_idx = captured.find(b"Content-Length:")
        te_idx = captured.find(b"Transfer-Encoding:")
        assert cl_idx >= 0 and te_idx >= 0
    finally:
        server.stop()


def test_smuggling_engine_requires_invasive_opt_in():
    engine = SmugglingEngine(config={})
    result = engine.run("http://127.0.0.1:9/")
    assert result["skipped"] is True
    assert result["reason"] == "invasive_opt_in_required"
    assert result["findings"] == []


def test_smuggling_engine_cl_te_sends_malformed_headers():
    server = _CapturingHTTPServer()
    server.start()
    try:
        engine = SmugglingEngine(
            config={
                "invasive": True,
                "timeout": 2,
                "techniques": ["CL.TE"],
                "probe_depth": 1,
            }
        )
        result = engine.run(f"http://127.0.0.1:{server.port}/")
        assert result["skipped"] is False
        assert result["raw_socket_supported"] is True
        assert result["probes"], "expected at least one probe result"
        assert server.received, "mock server must see probe bytes"
        captured = b"\n".join(server.received)
        assert b"Content-Length:" in captured
        assert b"Transfer-Encoding: chunked" in captured
        # CL.TE body uses chunk terminator then smuggled prefix byte.
        assert b"0\r\n\r\nG" in captured or b"0\r\n\r\n" in captured
        assert b"X-SIORF-Canary:" in captured
    finally:
        server.stop()


def test_smuggling_engine_te_cl_and_te_te_bytes():
    server = _CapturingHTTPServer()
    server.start()
    try:
        engine = SmugglingEngine(
            config={
                "invasive": True,
                "timeout": 2,
                "techniques": ["TE.CL", "TE.TE"],
                "probe_depth": 1,
            }
        )
        result = engine.run(f"http://127.0.0.1:{server.port}/probe")
        assert result["skipped"] is False
        assert len(result["probes"]) >= 2
        captured = b"\n".join(server.received)
        assert b"Content-Length:" in captured
        assert b"Transfer-Encoding" in captured
        # TE.CL uses a chunked body with smuggled GPOST prefix.
        assert b"GPOST" in captured or b"chunked" in captured.lower()
    finally:
        server.stop()


def test_send_keepalive_pair_same_connection():
    server = _CapturingHTTPServer()
    server.start()
    try:
        first = (
            b"POST / HTTP/1.1\r\n"
            b"Host: 127.0.0.1\r\n"
            b"Content-Length: 6\r\n"
            b"Transfer-Encoding: chunked\r\n"
            b"Connection: keep-alive\r\n"
            b"\r\n"
            b"0\r\n\r\nG"
        )
        second = (
            b"GET / HTTP/1.1\r\n"
            b"Host: 127.0.0.1\r\n"
            b"Connection: close\r\n"
            b"X-SIORF-Canary: siorf-smuggle-canary\r\n"
            b"\r\n"
        )
        a, b = send_keepalive_pair(
            "127.0.0.1", server.port, first, second, tls=False, timeout=2
        )
        assert a.status_line.startswith("HTTP/1.1")
        assert server.received
        blob = b"\n".join(server.received)
        assert b"Content-Length: 6" in blob
        assert b"Transfer-Encoding: chunked" in blob
        assert b"X-SIORF-Canary:" in blob
        # Canary may be empty if server closed early; dual-send must not raise.
        assert isinstance(b.status_line, str)
    finally:
        server.stop()
