"""
Network Port Scanner - async TCP connect-scan (never raw/SYN, matching
siorf/recon/port_scanner.py's no-elevated-privileges, no-new-dependency
approach) plus lightweight banner grabbing on top of it.

Reuses siorf.recon.port_scanner's port list / service-guess table rather
than duplicating it. Concurrency is bounded by a single semaphore shared
across every host in the sweep (passed in by the engine), since this module
fans out over many hosts at once rather than one host at a time.
"""

import asyncio
import ssl
from typing import Any, Dict, List, Optional

from siorf.network_discovery.models import NetworkPortResult
from siorf.recon.port_scanner import _SERVICE_GUESS, _TOP_100_PORTS
from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)

# Ports where the server sends a banner unprompted shortly after connect.
_PASSIVE_BANNER_PORTS = {21, 22, 23, 25, 110, 143, 3306, 5432, 6379, 27017}
# Ports where a minimal HTTP HEAD request elicits a Server header / status line.
_HTTP_PROBE_PORTS = {80, 81, 3000, 5000, 8000, 8008, 8080, 8081, 8888, 9000, 9090}
_HTTPS_PROBE_PORTS = {443, 8443}

_MAX_BANNER_BYTES = 256
_MAX_BANNER_CHARS = 200


def _resolve_port_list(port_list: str) -> List[int]:
    if port_list == "top100":
        return _TOP_100_PORTS
    try:
        return [int(p.strip()) for p in str(port_list).split(",") if p.strip()]
    except ValueError:
        return _TOP_100_PORTS


def _sanitize_banner(raw: bytes) -> str:
    text = raw.decode("utf-8", errors="ignore")
    text = "".join(ch for ch in text if ch.isprintable() or ch in "\r\n").strip()
    text = text.replace("\r\n", " ").replace("\n", " ")
    return text[:_MAX_BANNER_CHARS]


class NetworkPortScanner:
    """Bounded-concurrency async TCP connect-scan with optional banner grab."""

    def __init__(self, config: Optional[Dict[str, Any]] = None, semaphore: Optional[asyncio.Semaphore] = None):
        self.config = config or {}
        self.connect_timeout = float(self.config.get("port_connect_timeout", 2.0))
        self.banner_timeout = float(self.config.get("banner_grab_timeout", 1.5))
        self.banner_grab_enabled = bool(self.config.get("banner_grab_enabled", True))
        self.ports = _resolve_port_list(self.config.get("port_list", "top100"))
        self.semaphore = semaphore or asyncio.Semaphore(int(self.config.get("port_scan_concurrency", 50)))

    async def scan_host(self, ip: str) -> List[NetworkPortResult]:
        results: List[NetworkPortResult] = []

        async def check_port(port: int) -> None:
            async with self.semaphore:
                banner = ""
                try:
                    reader, writer = await asyncio.wait_for(
                        asyncio.open_connection(ip, port), timeout=self.connect_timeout
                    )
                except Exception:
                    return

                if self.banner_grab_enabled:
                    banner = await self._grab_banner(ip, port, reader, writer)

                try:
                    writer.close()
                    await writer.wait_closed()
                except Exception:
                    pass

                results.append(NetworkPortResult(
                    ip=ip,
                    port=port,
                    protocol="tcp",
                    state="open",
                    service_guess=_SERVICE_GUESS.get(port, ""),
                    banner=banner,
                ))

        await asyncio.gather(*(check_port(port) for port in self.ports))
        results.sort(key=lambda r: r.port)
        return results

    async def _grab_banner(self, ip: str, port: int, reader, writer) -> str:
        try:
            if port in _HTTPS_PROBE_PORTS:
                return await self._grab_https_banner(ip, port)
            if port in _HTTP_PROBE_PORTS:
                writer.write(f"HEAD / HTTP/1.0\r\nHost: {ip}\r\nConnection: close\r\n\r\n".encode())
                await writer.drain()
                data = await asyncio.wait_for(reader.read(_MAX_BANNER_BYTES), timeout=self.banner_timeout)
                return _sanitize_banner(data)
            if port in _PASSIVE_BANNER_PORTS:
                data = await asyncio.wait_for(reader.read(_MAX_BANNER_BYTES), timeout=self.banner_timeout)
                return _sanitize_banner(data)
        except Exception:
            return ""
        return ""

    async def _grab_https_banner(self, ip: str, port: int) -> str:
        # Internal/authorized network targets very commonly present
        # self-signed or internal-CA certificates, so certificate
        # verification is deliberately disabled here - this connection is
        # only ever used to read a Server header for a banner, never to
        # trust or relay any data.
        ssl_context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ssl_context.check_hostname = False
        ssl_context.verify_mode = ssl.CERT_NONE
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(ip, port, ssl=ssl_context), timeout=self.connect_timeout
            )
        except Exception:
            return ""
        try:
            writer.write(f"HEAD / HTTP/1.0\r\nHost: {ip}\r\nConnection: close\r\n\r\n".encode())
            await writer.drain()
            data = await asyncio.wait_for(reader.read(_MAX_BANNER_BYTES), timeout=self.banner_timeout)
            return _sanitize_banner(data)
        except Exception:
            return ""
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass
