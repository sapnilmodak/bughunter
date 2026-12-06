"""
Virtual-host enumerator - finds websites served on an IP that are NOT reachable
by name through DNS, by sending candidate Host: headers to the IP and keeping
only the ones whose response differs from a random-host baseline.

Shared hosting and reverse proxies often serve staging/admin/internal vhosts
that never appear in DNS or CT logs, so name-based subdomain enumeration misses
them entirely. No network here is hard-coded: the HTTP client is injectable and
mocked in tests.
"""

import asyncio
import secrets as _secrets
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set

from siorf.utils.http_client import HTTPClient
from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)


@dataclass
class VhostResult:
    ip: str
    hostname: str
    status_code: int = 0
    content_length: int = 0
    reason: str = ""  # why it was judged a distinct vhost


def _signature(status: int, length: int) -> tuple:
    # Bucket content length so trivial dynamic jitter (timestamps, CSRF tokens)
    # does not read as a different page.
    return (status, length // 64)


class VhostScanner:
    """Probes candidate Host headers against an IP and reports distinct vhosts."""

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.concurrency = int(self.config.get("subdomain_concurrency", 20))
        self.http_client = HTTPClient(config={"timeout": 10.0, "max_retries": 1})

    async def scan(self, ip: str, hostnames: List[str], scheme: str = "http") -> List[VhostResult]:
        base_url = f"{scheme}://{ip}/"
        baseline = await self._baseline(base_url)
        if baseline is None:
            await self.http_client.close()
            return []
        base_sig, base_body_len = baseline

        results: List[VhostResult] = []
        seen: Set[str] = set()
        sem = asyncio.Semaphore(self.concurrency)

        async def probe(host: str) -> None:
            host = host.strip().lower()
            if not host or host in seen:
                return
            seen.add(host)
            async with sem:
                try:
                    resp = await self.http_client.get(base_url, headers={"Host": host}, allow_redirects=False)
                except Exception:
                    return
            if resp.status_code in (0, 404):
                return
            length = len(resp.body or b"")
            sig = _signature(resp.status_code, length)
            if sig == base_sig:
                return  # same as catch-all baseline -> not a real vhost
            # A redirect to the host's own name is a strong vhost signal, as is a
            # materially different body size or status.
            reason = "distinct response vs baseline"
            if resp.status_code in (301, 302, 307, 308):
                reason = f"redirect ({resp.status_code}) for Host"
            elif abs(length - base_body_len) > 64:
                reason = f"body size {length} vs baseline {base_body_len}"
            results.append(VhostResult(
                ip=ip, hostname=host, status_code=resp.status_code,
                content_length=length, reason=reason,
            ))

        await asyncio.gather(*(probe(h) for h in hostnames))
        await self.http_client.close()
        return results

    async def _baseline(self, base_url: str):
        """Fingerprint the IP's answer to a Host that cannot be configured, so a
        default/catch-all vhost is detected and filtered out."""
        random_host = f"{_secrets.token_hex(8)}.invalid"
        try:
            resp = await self.http_client.get(base_url, headers={"Host": random_host}, allow_redirects=False)
        except Exception as exc:  # noqa: BLE001
            logger.debug("vhost baseline failed for %s: %s", base_url, exc)
            return None
        length = len(resp.body or b"")
        return _signature(resp.status_code, length), length
