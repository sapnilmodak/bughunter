"""
Port Scanner - Async TCP connect-scan over a bounded port list.

Uses asyncio.open_connection (stdlib sockets), never raw/SYN scanning, so it
requires no elevated privileges and no new dependency. Concurrency and the
port list are both config-bounded to keep this a lightweight recon signal,
not an aggressive full-range scan.
"""

import asyncio
from typing import Any, Dict, List, Optional

from siorf.recon.models import PortResult
from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)

_TOP_100_PORTS = [
    21, 22, 23, 25, 53, 80, 81, 110, 111, 113, 119, 135, 139, 143, 179, 199,
    389, 427, 443, 444, 445, 465, 513, 514, 515, 543, 544, 548, 554, 587,
    631, 646, 873, 990, 993, 995, 1025, 1026, 1027, 1028, 1029, 1110, 1433,
    1720, 1723, 1755, 1900, 2000, 2001, 2049, 2121, 2717, 3000, 3128, 3306,
    3389, 3986, 4899, 5000, 5009, 5051, 5060, 5101, 5190, 5357, 5432, 5631,
    5666, 5800, 5900, 6000, 6001, 6379, 6646, 7070, 8000, 8008, 8009, 8080,
    8081, 8443, 8888, 9000, 9090, 9100, 9200, 9999, 10000, 32768, 49152,
    49153, 49154, 49155, 49156, 49157,
]

_SERVICE_GUESS = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http",
    110: "pop3", 111: "rpcbind", 135: "msrpc", 139: "netbios", 143: "imap",
    389: "ldap", 443: "https", 445: "smb", 465: "smtps", 587: "smtp-submission",
    993: "imaps", 995: "pop3s", 1433: "mssql", 3000: "http-alt", 3306: "mysql",
    3389: "rdp", 5432: "postgresql", 5900: "vnc", 6379: "redis", 8000: "http-alt",
    8080: "http-alt", 8443: "https-alt", 9200: "elasticsearch", 27017: "mongodb",
}


class PortScanner:
    """Bounded-concurrency async TCP connect-scan."""

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.concurrency = int(self.config.get("port_scan_concurrency", 50))
        self.connect_timeout = float(self.config.get("port_connect_timeout", 2.0))
        port_list = self.config.get("port_list", "top100")
        self.ports = self._resolve_port_list(port_list)

    def _resolve_port_list(self, port_list: str) -> List[int]:
        if port_list == "top100":
            return _TOP_100_PORTS
        try:
            return [int(p.strip()) for p in str(port_list).split(",") if p.strip()]
        except ValueError:
            return _TOP_100_PORTS

    async def scan(self, ip: str, host: str = "") -> List[PortResult]:
        semaphore = asyncio.Semaphore(self.concurrency)
        results: List[PortResult] = []

        async def check_port(port: int) -> None:
            async with semaphore:
                if await self._is_open(ip, port):
                    results.append(PortResult(
                        ip=ip,
                        port=port,
                        state="open",
                        service_guess=_SERVICE_GUESS.get(port, ""),
                        host=host,
                    ))

        await asyncio.gather(*(check_port(port) for port in self.ports))
        results.sort(key=lambda r: r.port)
        return results

    async def _is_open(self, ip: str, port: int) -> bool:
        try:
            _, writer = await asyncio.wait_for(
                asyncio.open_connection(ip, port), timeout=self.connect_timeout
            )
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
            return True
        except Exception:
            return False
