"""
Host Discovery - expands a CIDR/IP-range target into a bounded host list,
then determines liveness via two independent, unprivileged signals:

1. ICMP echo via the OS `ping` binary (asyncio subprocess) - gives a real
   ICMP liveness signal and a TTL for OS fingerprinting, without needing
   raw sockets or elevated privileges (unlike scapy/raw-socket ARP or ICMP,
   which this deliberately avoids - see siorf/recon/port_scanner.py for the
   same "no raw sockets, no new dependency" philosophy applied to ports).
2. A TCP connect probe against a handful of very common ports - catches
   hosts behind a firewall that drops ICMP but still answers TCP. Only a
   *successful* connect counts as alive here - see _tcp_probe_any's
   docstring for why a bare ConnectionRefusedError is deliberately not
   trusted (host-side firewall/security software can synthesize refusals
   for unreachable destinations too, and a live incident on this exact
   codebase proved that in practice).

TTL-based OS guessing is a well-known but inherently approximate heuristic
(initial TTL 64 for Linux/BSD/macOS, 128 for Windows, 255 for many network
appliances/Cisco/Solaris) - every result is labeled with a "low" confidence
and must never be reported as an authoritative OS identification.
"""

import asyncio
import ipaddress
import platform
import re
from typing import Any, Dict, List, Optional, Tuple

from siorf.network_discovery.models import NetworkHost
from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)

_LIVENESS_PROBE_PORTS = [80, 443, 22, 445, 3389, 21, 23, 25, 53]

_TTL_GUESS_TABLE = [
    (64, "linux/unix/macos"),
    (128, "windows"),
    (255, "network-appliance (cisco/solaris/embedded)"),
]

_TTL_RE = re.compile(r"ttl[=\s]+(\d+)", re.IGNORECASE)


def guess_os_from_ttl(ttl: Optional[int]) -> Tuple[str, str]:
    """Return (os_guess, confidence). Heuristic only - see module docstring."""
    if not ttl or ttl <= 0:
        return "", "low"
    for initial_ttl, label in _TTL_GUESS_TABLE:
        if ttl <= initial_ttl:
            return label, "low"
    return "", "low"


def expand_cidr(target: str, max_hosts: int) -> Tuple[List[str], bool]:
    """
    Expand a CIDR (e.g. "192.168.1.0/24"), a bare IP, or a comma-separated
    list of either into a bounded list of host IPs. Returns (ips, truncated).
    Raises ValueError for anything that doesn't parse as an IP/network.
    """
    ips: List[str] = []
    seen = set()
    truncated = False

    for chunk in str(target).split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        if "/" in chunk:
            network = ipaddress.ip_network(chunk, strict=False)
            hosts_iter = network.hosts() if network.num_addresses > 2 else [network.network_address]
            for addr in hosts_iter:
                if len(ips) >= max_hosts:
                    truncated = True
                    break
                s = str(addr)
                if s not in seen:
                    seen.add(s)
                    ips.append(s)
        else:
            addr = ipaddress.ip_address(chunk)
            s = str(addr)
            if s not in seen:
                seen.add(s)
                ips.append(s)
        if truncated:
            break

    return ips, truncated


class HostDiscovery:
    """Bounded-concurrency liveness sweep over a pre-expanded IP list."""

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.concurrency = int(self.config.get("discovery_concurrency", 100))
        self.ping_timeout_seconds = float(self.config.get("ping_timeout_seconds", 1.0))
        self.tcp_probe_timeout_seconds = float(self.config.get("tcp_probe_timeout_seconds", 1.0))
        self._is_windows = platform.system().lower().startswith("win")

    async def sweep(self, ips: List[str], output: Optional[List[NetworkHost]] = None) -> List[NetworkHost]:
        """
        `output`, when provided, is appended to in place rather than built as
        a fresh local list - so a caller that wraps this call in
        asyncio.wait_for() and hits its deadline still sees every host found
        before cancellation (via the same list object it passed in), instead
        of losing the whole in-progress sweep to whatever was still
        collecting in this function's now-discarded local scope.
        """
        semaphore = asyncio.Semaphore(self.concurrency)
        hosts: List[NetworkHost] = output if output is not None else []

        async def probe(ip: str) -> None:
            async with semaphore:
                alive_via: List[str] = []
                ttl: Optional[int] = None

                icmp_alive, icmp_ttl = await self._ping(ip)
                if icmp_alive:
                    alive_via.append("icmp")
                    ttl = icmp_ttl

                if not alive_via:
                    tcp_alive = await self._tcp_probe_any(ip)
                    if tcp_alive:
                        alive_via.append("tcp_probe")

                if alive_via:
                    os_guess, confidence = guess_os_from_ttl(ttl)
                    hosts.append(NetworkHost(
                        ip=ip,
                        alive=True,
                        discovered_via=alive_via,
                        ttl=ttl,
                        os_guess=os_guess,
                        os_guess_confidence=confidence,
                    ))

        await asyncio.gather(*(probe(ip) for ip in ips))
        hosts.sort(key=lambda h: tuple(int(part) for part in h.ip.split(".")) if h.ip.count(".") == 3 else (0,))
        return hosts

    async def _ping(self, ip: str) -> Tuple[bool, Optional[int]]:
        timeout_ms = max(1, int(self.ping_timeout_seconds * 1000))
        if self._is_windows:
            args = ["ping", "-n", "1", "-w", str(timeout_ms), ip]
        else:
            args = ["ping", "-c", "1", "-W", str(max(1, int(self.ping_timeout_seconds))), ip]

        try:
            proc = await asyncio.create_subprocess_exec(
                *args,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.DEVNULL,
            )
            try:
                stdout, _ = await asyncio.wait_for(
                    proc.communicate(), timeout=self.ping_timeout_seconds + 2.0
                )
            except asyncio.TimeoutError:
                try:
                    proc.kill()
                except Exception:
                    pass
                return False, None

            if proc.returncode != 0:
                return False, None

            text = stdout.decode(errors="ignore")
            match = _TTL_RE.search(text)
            ttl = int(match.group(1)) if match else None
            return True, ttl
        except (FileNotFoundError, OSError) as exc:
            logger.debug("ping unavailable for %s: %s", ip, exc)
            return False, None
        except Exception as exc:  # noqa: BLE001
            logger.debug("ping failed for %s: %s", ip, exc)
            return False, None

    async def _tcp_probe_any(self, ip: str) -> bool:
        """
        Probes every liveness port concurrently, not sequentially - a
        sequential loop can take up to len(_LIVENESS_PROBE_PORTS) *
        tcp_probe_timeout_seconds in the worst case (8s for 8 ports at the
        1s default) if none respond.

        Also bounded by an explicit hard ceiling independent of each
        individual asyncio.wait_for's own timeout: a genuinely black-holed
        destination (no RST, no ICMP-unreachable - e.g. a container trying
        to reach its host's real LAN, which some Docker network backends
        silently drop rather than reject) has been observed to leave
        connect attempts in TCP SYN_SENT well past their nominal per-connect
        timeout on some platform/network combinations. Any task still
        pending once the ceiling is hit is cancelled here rather than left
        to leak - the earlier version of this function had no equivalent
        cleanup and could accumulate stuck sockets across a whole sweep.

        Only a *successful* connect counts as "alive" - a bare
        ConnectionRefusedError is deliberately NOT trusted here anymore.
        The reasoning ("a closed port on a real host still proves the host
        exists") holds in a clean lab network, but a live incident on this
        exact codebase proved it unsafe in practice: scanning an unreachable
        subnet from behind host-side firewall/security software produced a
        mass-refusal false-positive flood (127 of 254 addresses on a truly
        unreachable /24 falsely marked "alive"), because that software
        synthesized immediate connection-refused responses for well-known
        ports (80/443/22/445/3389/...) regardless of whether the
        destination was even reachable. A successful connect (or the
        already-more-trustworthy ICMP echo reply, tried first) can't be
        faked the same way - it requires an actual TCP handshake to
        complete somewhere. This trades away detecting a real host whose
        every liveness port is closed-but-RST-responsive, which is a much
        smaller practical loss than polluting an asset inventory with
        phantom hosts.
        """
        async def probe_one(port: int) -> bool:
            try:
                _, writer = await asyncio.wait_for(
                    asyncio.open_connection(ip, port), timeout=self.tcp_probe_timeout_seconds
                )
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass
                return True
            except Exception:
                return False

        tasks = [asyncio.ensure_future(probe_one(port)) for port in _LIVENESS_PROBE_PORTS]
        alive = False
        try:
            for coro in asyncio.as_completed(tasks, timeout=self.tcp_probe_timeout_seconds + 2.0):
                try:
                    if await coro:
                        alive = True
                        break
                except asyncio.TimeoutError:
                    break
        except asyncio.TimeoutError:
            pass
        finally:
            for task in tasks:
                if not task.done():
                    task.cancel()
        return alive
