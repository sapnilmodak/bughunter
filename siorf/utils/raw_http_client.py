"""Raw-socket HTTP/1.1 client for intentionally malformed requests.

Bypasses aiohttp/httpx header normalization so scanners can send ambiguous
Content-Length / Transfer-Encoding combinations used in request-smuggling
probes. Built on ``socket`` / ``ssl`` only.
"""

from __future__ import annotations

import socket
import ssl
import time
from dataclasses import dataclass
from typing import Optional, Tuple

from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)


@dataclass
class RawHttpResponse:
    """Parsed view of an unvalidated raw HTTP response."""

    status_line: str
    headers_raw: bytes
    body: bytes
    elapsed: float
    raw: bytes = b""


def _wrap_tls(sock: socket.socket, host: str) -> ssl.SSLSocket:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx.wrap_socket(sock, server_hostname=host)


def _split_header_body(data: bytes) -> Tuple[bytes, bytes]:
    for sep in (b"\r\n\r\n", b"\n\n"):
        idx = data.find(sep)
        if idx >= 0:
            return data[:idx], data[idx + len(sep) :]
    return data, b""


def _parse_status_line(header_block: bytes) -> str:
    first = header_block.split(b"\r\n", 1)[0].split(b"\n", 1)[0]
    return first.decode("latin-1", errors="replace")


def _content_length(header_block: bytes) -> Optional[int]:
    for line in header_block.replace(b"\r\n", b"\n").split(b"\n"):
        if b":" not in line:
            continue
        name, _, value = line.partition(b":")
        if name.strip().lower() == b"content-length":
            try:
                return int(value.strip())
            except ValueError:
                return None
    return None


def _recv_response(sock: socket.socket, timeout: float) -> bytes:
    """Read one HTTP response (headers + body if Content-Length is known)."""
    sock.settimeout(timeout)
    chunks: list[bytes] = []
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            remaining = max(0.05, deadline - time.monotonic())
            sock.settimeout(remaining)
            part = sock.recv(65536)
            if not part:
                break
            chunks.append(part)
            data = b"".join(chunks)
            header_block, body = _split_header_body(data)
            if header_block != data:  # headers complete
                cl = _content_length(header_block)
                if cl is None:
                    # No CL — return whatever we have (chunked / connection close).
                    if len(body) > 0 or b"transfer-encoding" in header_block.lower():
                        # Try a short extra read for chunked bodies.
                        sock.settimeout(min(0.5, remaining))
                        try:
                            extra = sock.recv(65536)
                            if extra:
                                chunks.append(extra)
                        except (socket.timeout, OSError):
                            pass
                    break
                if len(body) >= cl:
                    break
        except socket.timeout:
            break
        except OSError:
            break
    return b"".join(chunks)


def _to_response(raw: bytes, elapsed: float) -> RawHttpResponse:
    header_block, body = _split_header_body(raw)
    return RawHttpResponse(
        status_line=_parse_status_line(header_block) if header_block else "",
        headers_raw=header_block,
        body=body,
        elapsed=elapsed,
        raw=raw,
    )


def _open_socket(host: str, port: int, tls: bool, timeout: float) -> socket.socket:
    sock = socket.create_connection((host, port), timeout=timeout)
    if tls:
        sock = _wrap_tls(sock, host)
    return sock


def send_raw(
    host: str,
    port: int,
    raw_bytes: bytes,
    tls: bool = False,
    timeout: float = 10,
    body_delay: float = 0.0,
) -> RawHttpResponse:
    """Send exact ``raw_bytes`` and return the raw response.

    No parsing or validation is applied to the request bytes. When
    ``body_delay`` > 0 and the payload contains a header/body separator,
    headers are flushed first, then the body after the delay (timing desync).
    """
    started = time.monotonic()
    sock: Optional[socket.socket] = None
    try:
        sock = _open_socket(host, port, tls, timeout)
        if body_delay > 0:
            header_block, body = _split_header_body(raw_bytes)
            if body or header_block != raw_bytes:
                # Reconstruct with the same separator that was present.
                sep = b"\r\n\r\n" if b"\r\n\r\n" in raw_bytes else b"\n\n"
                sock.sendall(header_block + sep)
                time.sleep(body_delay)
                if body:
                    sock.sendall(body)
            else:
                sock.sendall(raw_bytes)
        else:
            sock.sendall(raw_bytes)
        raw = _recv_response(sock, timeout)
        return _to_response(raw, time.monotonic() - started)
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


def send_keepalive_pair(
    host: str,
    port: int,
    first_bytes: bytes,
    second_bytes: bytes,
    tls: bool = False,
    timeout: float = 10,
    inter_send_delay: float = 0.0,
) -> Tuple[RawHttpResponse, RawHttpResponse]:
    """Send two requests on one keep-alive connection (probe + canary).

    Used by request-smuggling differential tests: the first request may
    poison the connection; the second (canary) response reveals desync.
    """
    started = time.monotonic()
    sock: Optional[socket.socket] = None
    first: Optional[RawHttpResponse] = None
    empty = RawHttpResponse(status_line="", headers_raw=b"", body=b"", elapsed=0.0, raw=b"")
    try:
        sock = _open_socket(host, port, tls, timeout)
        sock.sendall(first_bytes)
        first_raw = _recv_response(sock, timeout)
        first = _to_response(first_raw, time.monotonic() - started)

        if inter_send_delay > 0:
            time.sleep(inter_send_delay)

        second_started = time.monotonic()
        sock.sendall(second_bytes)
        second_raw = _recv_response(sock, timeout)
        second = _to_response(second_raw, time.monotonic() - second_started)
        return first, second
    except (socket.timeout, OSError) as exc:
        logger.debug("keep-alive dual-send failed for %s:%s: %s", host, port, exc)
        timed_out = RawHttpResponse(
            status_line="",
            headers_raw=b"",
            body=b"",
            elapsed=timeout,
            raw=b"",
        )
        return first or empty, timed_out
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass
