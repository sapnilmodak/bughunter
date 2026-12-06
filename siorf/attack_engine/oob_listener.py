"""
Live OOB (out-of-band) listener quartet - HTTP, best-effort DNS, and
minimal SMTP/LDAP callback capture.

AirgappedCollaborator (oob_collaborator.py) generates canary metadata (a
dns_label and an http_path) and lets observations be recorded, but nothing
actually listens on those addresses - the only way an observation used to
get recorded was pasting external log text via import_log_text(). This
module adds real, opt-in local listeners that receive live callbacks and
call AirgappedCollaborator.record_observation() directly, so blind
SSRF/XXE/OOB-RCE probes can be confirmed without a manual log-import step.

All four listeners are off by default and degrade to "did not start"
(logged, never raised) on port conflicts or missing permissions - this must
never crash the server. DNS delegation to make the DNS listener reachable
from the public internet is the operator's own responsibility (this module
only answers whatever queries actually reach it); the HTTP/SMTP/LDAP
listeners work the moment their port is reachable from the target, no
delegation needed.

SMTP and LDAP are intentionally minimal - just enough wire-level dialogue
to capture a canary token from a callback (a blind SSRF probe that tries
to relay mail, or a JNDI/LDAP-injection probe like a Log4Shell-style
lookup), not functioning protocol servers. Neither ever executes, stores,
or forwards anything the connecting client sends beyond scanning it for a
known token.
"""

from __future__ import annotations

import asyncio
import ipaddress
import re
import socket
import socketserver
import struct
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, Optional, Tuple
from urllib.parse import urlparse, parse_qs

from siorf.attack_engine.oob_collaborator import AirgappedCollaborator
from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)


def _validate_bind(host: str, port: int, what: str) -> Tuple[str, int]:
    """Validate LISTENER INFRASTRUCTURE settings (bind address + port).

    These are infrastructure, owned by the server deployment, not per-request
    user input. An invalid value fails closed (ValueError) rather than silently
    binding somewhere unexpected. A bind host must be a literal IP address
    (0.0.0.0/:: for all interfaces, or a specific interface IP); hostnames are
    rejected so the bind target is never ambiguous.
    """
    h = (host or "").strip()
    try:
        ipaddress.ip_address(h)
    except ValueError:
        raise ValueError(f"OOB {what} bind host must be an IP literal, got {host!r}")
    p = int(port)
    if not (0 < p < 65536):
        raise ValueError(f"OOB {what} bind port out of range: {port!r}")
    return h, p


def _validate_dns_answer_ip(answer_ip: str) -> str:
    """Validate the DNS RESPONSE setting independently of the listener bind.

    `dns_answer_ip` is the A-record value this collaborator answers queries
    with; it is packed into the wire response as four octets, so it must be a
    valid IPv4 literal. Validated separately from, and never conflated with,
    the DNS listener's bind address.
    """
    a = (answer_ip or "").strip()
    try:
        ip = ipaddress.ip_address(a)
    except ValueError:
        raise ValueError(f"OOB dns_answer_ip must be an IPv4 literal, got {answer_ip!r}")
    if ip.version != 4:
        raise ValueError(f"OOB dns_answer_ip must be IPv4 (packed as 4 octets), got {answer_ip!r}")
    return str(ip)

# Canary tokens are always shaped like AirgappedCollaborator.create_canary
# produces them: f"siorf-{family}-{uuid4().hex[:16]}" - searching raw text
# for this shape works regardless of which protocol/encoding carried it
# (an SMTP dialogue line, or a JNDI/LDAP DN/filter that stays ASCII-
# readable within its BER encoding), without needing per-protocol parsing.
_TOKEN_PATTERN = re.compile(r"siorf-[a-z0-9_]+-[0-9a-f]{16}")


def _extract_token_from_path(path: str, http_path_prefix: str = "/__siorf_oob/") -> Optional[str]:
    parsed = urlparse(path)
    if not parsed.path.startswith(http_path_prefix):
        return None
    token = parsed.path[len(http_path_prefix):].strip("/").split("/", 1)[0]
    return token or None


def _extract_token_from_text(text: str) -> Optional[str]:
    match = _TOKEN_PATTERN.search(text)
    return match.group(0) if match else None


class OOBHTTPListener:
    """Real HTTP server that records a live observation for any request
    hitting a canary's http_path. Works everywhere: no privileged port,
    no DNS delegation - just needs its port reachable from the target
    (e.g. via port-forwarding or a public IP the operator controls)."""

    def __init__(self, collaborator: AirgappedCollaborator, host: str, port: int):
        self.collaborator = collaborator
        self.host = host
        self.port = port
        self._server: Optional[ThreadingHTTPServer] = None
        self._thread: Optional[Any] = None

    @property
    def running(self) -> bool:
        return self._server is not None

    def start(self) -> bool:
        if self._server is not None:
            return True
        collaborator = self.collaborator

        class _Handler(BaseHTTPRequestHandler):
            def _handle(self) -> None:
                token = _extract_token_from_path(self.path)
                if token:
                    parsed = urlparse(self.path)
                    collaborator.record_callback(
                        token,
                        source="live_http_listener",
                        raw_event={
                            "method": self.command,
                            "path": self.path,
                            "headers": dict(self.headers.items()),
                            "remote_addr": self.client_address[0] if self.client_address else None,
                            "query": parse_qs(parsed.query),
                        },
                    )
                # Generic response either way - never reveal whether a
                # request landed on a live capture point.
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.end_headers()
                self.wfile.write(b"OK")

            def do_GET(self) -> None:  # noqa: N802
                self._handle()

            def do_POST(self) -> None:  # noqa: N802
                self._handle()

            def log_message(self, *args) -> None:  # noqa: A003
                pass  # silence default per-request stderr logging

        try:
            self._server = ThreadingHTTPServer((self.host, self.port), _Handler)
        except OSError as exc:
            logger.warning(f"OOB HTTP listener failed to bind {self.host}:{self.port}: {exc}")
            self._server = None
            return False

        import threading
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        logger.info(f"OOB HTTP listener started on {self.host}:{self.port}")
        return True

    def stop(self) -> None:
        if self._server is None:
            return
        self._server.shutdown()
        self._server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=5)
        self._server = None
        self._thread = None


class OOBDNSListener:
    """Best-effort DNS server: answers any query under the configured
    suffix with a fixed IP and records a live observation. Not a general
    resolver - just enough hand-rolled wire-format parsing to pull the
    queried name out of the fixed-size header + question section.

    Uses a plain blocking UDP socket in a background thread rather than
    asyncio.DatagramProtocol - asyncio's datagram transport has known
    reliability problems on some Windows/sandboxed setups (confirmed:
    create_datagram_endpoint() binds fine but datagram_received() never
    fires), while a blocking socket + thread works reliably everywhere,
    matching the same threading approach OOBHTTPListener already uses.
    """

    def __init__(self, collaborator: AirgappedCollaborator, suffix: str, answer_ip: str):
        self.collaborator = collaborator
        self.suffix = suffix.lower().strip(".")
        self.answer_ip = answer_ip
        self._sock: Optional[socket.socket] = None
        self._thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()
        self.bound_port: Optional[int] = None

    @property
    def running(self) -> bool:
        return self._sock is not None

    def start(self, host: str, port: int) -> bool:
        if self._sock is not None:
            return True
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.bind((host, port))
        except OSError as exc:
            logger.warning(f"OOB DNS listener failed to bind {host}:{port}: {exc}")
            return False

        sock.settimeout(1.0)  # periodic wake-up so stop() can be observed
        self._sock = sock
        self.bound_port = sock.getsockname()[1]
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._serve_loop, daemon=True)
        self._thread.start()
        logger.info(f"OOB DNS listener started on {host}:{self.bound_port} (suffix={self.suffix})")
        return True

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread is not None:
            self._thread.join(timeout=5)
        if self._sock is not None:
            self._sock.close()
        self._sock = None
        self._thread = None
        self.bound_port = None

    def _serve_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                data, addr = self._sock.recvfrom(512)
            except socket.timeout:
                continue
            except OSError:
                break
            self._handle_datagram(data, addr)

    def _handle_datagram(self, data: bytes, addr: tuple) -> None:
        try:
            qname, qtype = self._parse_query(data)
        except Exception as exc:  # noqa: BLE001
            logger.debug(f"OOB DNS listener: failed to parse query from {addr}: {exc}")
            return

        if qname and qname.lower().rstrip(".").endswith(self.suffix):
            token = qname.split(".")[0].lower()  # resolvers may randomise case
            self.collaborator.record_callback(
                token,
                source="live_dns_listener",
                raw_event={"qname": qname, "qtype": qtype, "remote_addr": addr[0]},
            )

        try:
            response = self._build_response(data, qname or "")
            self._sock.sendto(response, addr)
        except Exception as exc:  # noqa: BLE001
            logger.debug(f"OOB DNS listener: failed to respond to {addr}: {exc}")

    @staticmethod
    def _parse_query(data: bytes) -> tuple:
        """Parse just enough of the DNS header + question section to get
        the queried name and type. Not a general-purpose parser."""
        if len(data) < 12:
            raise ValueError("packet too short for a DNS header")
        qdcount = struct.unpack("!H", data[4:6])[0]
        if qdcount < 1:
            return None, None

        offset = 12
        labels = []
        while offset < len(data):
            length = data[offset]
            if length == 0:
                offset += 1
                break
            offset += 1
            labels.append(data[offset:offset + length].decode("ascii", errors="ignore"))
            offset += length
        qname = ".".join(labels)
        qtype = struct.unpack("!H", data[offset:offset + 2])[0] if offset + 2 <= len(data) else None
        return qname, qtype

    def _build_response(self, query: bytes, qname: str) -> bytes:
        """Build a minimal A-record response reusing the query's question
        section verbatim (simplest way to stay wire-format-correct)."""
        transaction_id = query[:2]
        flags = struct.pack("!H", 0x8180)  # standard response, no error
        counts = struct.pack("!HHHH", 1, 1, 0, 0)  # qdcount=1, ancount=1

        # Reconstruct the question section boundaries from the parsed name.
        question_end = 12
        for label in qname.split("."):
            question_end += 1 + len(label)
        question_end += 1 + 4  # terminating zero byte + qtype/qclass
        question_section = query[12:question_end]

        answer = (
            b"\xc0\x0c"  # name: pointer back to the question's name
            + struct.pack("!HHIH", 1, 1, 60, 4)  # TYPE=A, CLASS=IN, TTL=60, RDLENGTH=4
            + bytes(int(part) for part in self.answer_ip.split("."))
        )
        return transaction_id + flags + counts + question_section + answer


class OOBSMTPListener:
    """Minimal TCP listener that plays just enough of the SMTP dialogue
    (greeting, OK replies to HELO/MAIL FROM/RCPT TO, DATA terminator) for a
    real SMTP client to complete an attempted delivery rather than erroring
    out immediately, while scanning everything it receives for a canary
    token. Not a functioning mail server or relay - nothing received is
    stored, forwarded, or executed beyond the token scan."""

    def __init__(self, collaborator: AirgappedCollaborator, host: str, port: int):
        self.collaborator = collaborator
        self.host = host
        self.port = port
        self._server: Optional[socketserver.ThreadingTCPServer] = None
        self._thread: Optional[threading.Thread] = None

    @property
    def running(self) -> bool:
        return self._server is not None

    def start(self) -> bool:
        if self._server is not None:
            return True
        collaborator = self.collaborator

        class _Handler(socketserver.BaseRequestHandler):
            def handle(self) -> None:  # noqa: C901
                self.request.settimeout(5.0)
                buffer = b""
                try:
                    self.request.sendall(b"220 siorf-oob SMTP ready\r\n")
                    # Bounded read loop - never trust a connecting client to
                    # close cleanly on its own; cap both iterations and
                    # total bytes so this can't be used to hang a worker
                    # thread or exhaust memory.
                    for _ in range(50):
                        try:
                            chunk = self.request.recv(4096)
                        except socket.timeout:
                            break
                        if not chunk:
                            break
                        buffer += chunk
                        if len(buffer) > 65536:
                            break
                        line = chunk.decode("utf-8", errors="ignore").strip().upper()
                        if line.startswith("QUIT"):
                            self.request.sendall(b"221 Bye\r\n")
                            break
                        if line.startswith("DATA"):
                            self.request.sendall(b"354 End data with <CR><LF>.<CR><LF>\r\n")
                            continue
                        if line == "." or line.endswith("\r\n.\r\n"):
                            self.request.sendall(b"250 OK\r\n")
                            break
                        self.request.sendall(b"250 OK\r\n")
                except Exception as exc:  # noqa: BLE001
                    logger.debug(f"OOB SMTP listener dialogue error: {exc}")

                text = buffer.decode("utf-8", errors="ignore")
                token = _extract_token_from_text(text)
                if token:
                    collaborator.record_callback(
                        token,
                        source="live_smtp_listener",
                        raw_event={
                            "remote_addr": self.client_address[0] if self.client_address else None,
                            "dialogue_sample": text[:1000],
                        },
                    )

        try:
            self._server = socketserver.ThreadingTCPServer((self.host, self.port), _Handler)
        except OSError as exc:
            logger.warning(f"OOB SMTP listener failed to bind {self.host}:{self.port}: {exc}")
            self._server = None
            return False

        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        logger.info(f"OOB SMTP listener started on {self.host}:{self.port}")
        return True

    def stop(self) -> None:
        if self._server is None:
            return
        self._server.shutdown()
        self._server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=5)
        self._server = None
        self._thread = None


class OOBLDAPListener:
    """Minimal TCP listener that accepts a connection and reads the
    initial bind/search request far enough to extract a canary token
    embedded in the search DN/filter - covers the common JNDI/LDAP-
    injection callback confirmation case (e.g. a Log4Shell-style lookup).
    Not a functioning LDAP directory: it never decodes or responds with
    valid BER, just reads raw bytes and scans them as text (a DN/filter
    carrying an ASCII canary token stays text-readable within its BER
    encoding regardless of full protocol correctness) and then closes."""

    def __init__(self, collaborator: AirgappedCollaborator, host: str, port: int):
        self.collaborator = collaborator
        self.host = host
        self.port = port
        self._server: Optional[socketserver.ThreadingTCPServer] = None
        self._thread: Optional[threading.Thread] = None

    @property
    def running(self) -> bool:
        return self._server is not None

    def start(self) -> bool:
        if self._server is not None:
            return True
        collaborator = self.collaborator

        class _Handler(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                self.request.settimeout(5.0)
                data = b""
                try:
                    data = self.request.recv(65536)
                except Exception as exc:  # noqa: BLE001
                    logger.debug(f"OOB LDAP listener read error: {exc}")

                text = data.decode("utf-8", errors="ignore")
                token = _extract_token_from_text(text)
                if token:
                    collaborator.record_callback(
                        token,
                        source="live_ldap_listener",
                        raw_event={
                            "remote_addr": self.client_address[0] if self.client_address else None,
                            "raw_sample": text[:1000],
                        },
                    )
                # No valid LDAP bind/search response is sent - closing the
                # connection is sufficient for detection purposes; a real
                # reply would require full BER encoding this listener
                # deliberately doesn't implement.

        try:
            self._server = socketserver.ThreadingTCPServer((self.host, self.port), _Handler)
        except OSError as exc:
            logger.warning(f"OOB LDAP listener failed to bind {self.host}:{self.port}: {exc}")
            self._server = None
            return False

        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        logger.info(f"OOB LDAP listener started on {self.host}:{self.port}")
        return True

    def stop(self) -> None:
        if self._server is None:
            return
        self._server.shutdown()
        self._server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=5)
        self._server = None
        self._thread = None


class _OOBListenerManager:
    """Owns all listener instances; started/stopped as a group from server.py's lifespan."""

    def __init__(self, config: Dict[str, Any]):
        self.config = config or {}
        self.collaborator = AirgappedCollaborator(self.config.get("storage_path"))
        self.http_listener: Optional[OOBHTTPListener] = None
        self.dns_listener: Optional[OOBDNSListener] = None
        self.smtp_listener: Optional[OOBSMTPListener] = None
        self.ldap_listener: Optional[OOBLDAPListener] = None

    async def start(self) -> None:
        # ---- Listener INFRASTRUCTURE config (bind addresses + ports) --------
        # Validated as infrastructure and independently of the DNS response
        # config below. Invalid infrastructure fails closed rather than binding
        # somewhere unexpected.
        http_host, http_port = _validate_bind(
            self.config.get("http_bind_host", "0.0.0.0"), self.config.get("http_bind_port", 8888), "http")
        dns_host, dns_port = _validate_bind(
            self.config.get("dns_bind_host", "0.0.0.0"), self.config.get("dns_bind_port", 15353), "dns")
        smtp_host, smtp_port = _validate_bind(
            self.config.get("smtp_bind_host", "0.0.0.0"), self.config.get("smtp_bind_port", 2525), "smtp")
        ldap_host, ldap_port = _validate_bind(
            self.config.get("ldap_bind_host", "0.0.0.0"), self.config.get("ldap_bind_port", 3890), "ldap")

        # ---- DNS RESPONSE config (validated separately from the bind) -------
        suffix = self.config.get("dns_suffix", "oob.local")
        answer_ip = _validate_dns_answer_ip(self.config.get("dns_answer_ip", "127.0.0.1"))

        self.http_listener = OOBHTTPListener(self.collaborator, http_host, http_port)
        await asyncio.to_thread(self.http_listener.start)

        self.dns_listener = OOBDNSListener(self.collaborator, suffix, answer_ip)
        await asyncio.to_thread(self.dns_listener.start, dns_host, dns_port)

        self.smtp_listener = OOBSMTPListener(self.collaborator, smtp_host, smtp_port)
        await asyncio.to_thread(self.smtp_listener.start)

        self.ldap_listener = OOBLDAPListener(self.collaborator, ldap_host, ldap_port)
        await asyncio.to_thread(self.ldap_listener.start)

    async def stop(self) -> None:
        if self.http_listener is not None:
            await asyncio.to_thread(self.http_listener.stop)
            self.http_listener = None
        if self.dns_listener is not None:
            await asyncio.to_thread(self.dns_listener.stop)
            self.dns_listener = None
        if self.smtp_listener is not None:
            await asyncio.to_thread(self.smtp_listener.stop)
            self.smtp_listener = None
        if self.ldap_listener is not None:
            await asyncio.to_thread(self.ldap_listener.stop)
            self.ldap_listener = None

    def status(self) -> Dict[str, Any]:
        return {
            "http_listener": {
                "enabled": self.http_listener is not None,
                "host": self.config.get("http_bind_host", "0.0.0.0"),
                "port": int(self.config.get("http_bind_port", 8888)),
                "running": bool(self.http_listener and self.http_listener.running),
            },
            "dns_listener": {
                "enabled": self.dns_listener is not None,
                "host": self.config.get("dns_bind_host", "0.0.0.0"),
                "port": int(self.config.get("dns_bind_port", 15353)),
                "suffix": self.config.get("dns_suffix", "oob.local"),
                "running": bool(self.dns_listener and self.dns_listener.running),
            },
            "smtp_listener": {
                "enabled": self.smtp_listener is not None,
                "host": self.config.get("smtp_bind_host", "0.0.0.0"),
                "port": int(self.config.get("smtp_bind_port", 2525)),
                "running": bool(self.smtp_listener and self.smtp_listener.running),
            },
            "ldap_listener": {
                "enabled": self.ldap_listener is not None,
                "host": self.config.get("ldap_bind_host", "0.0.0.0"),
                "port": int(self.config.get("ldap_bind_port", 3890)),
                "running": bool(self.ldap_listener and self.ldap_listener.running),
            },
        }


_manager: Optional[_OOBListenerManager] = None


async def start_oob_listeners(config: Optional[Dict[str, Any]] = None) -> _OOBListenerManager:
    global _manager
    if _manager is None:
        _manager = _OOBListenerManager(config or {})
        await _manager.start()
    return _manager


async def stop_oob_listeners() -> None:
    global _manager
    if _manager is not None:
        await _manager.stop()
        _manager = None


# Status published by the process that runs the listeners (see durable_queue.live).
_remote_status: Optional[Dict[str, Any]] = None


def local_listener_status() -> Optional[Dict[str, Any]]:
    """This process' listeners, or None when it runs none."""
    return None if _manager is None else _manager.status()


def set_remote_status(status: Optional[Dict[str, Any]]) -> None:
    global _remote_status
    _remote_status = status


def oob_listener_status() -> Dict[str, Any]:
    if _manager is None:
        if _remote_status is not None:
            return _remote_status
        return {
            "http_listener": {"enabled": False, "running": False},
            "dns_listener": {"enabled": False, "running": False},
        }
    return _manager.status()
