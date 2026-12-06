"""
Network Discovery Engine - orchestrates CIDR/IP-range host discovery,
TCP port scanning + banner grab, optional UDP protocol probes, and
TTL-based OS guessing.

Stages (reported via progress_callback): authorizing -> expanding ->
host_discovery -> port_scan -> aggregating -> complete.

Gate 1 (non-negotiable, checked before any network I/O): the requested
CIDR/IP range must fall entirely inside an active authorized_targets row
that is itself an IP/CIDR (see AuthorizedTargetsRepository.is_network_authorized).
This mirrors siorf/recon/engine.py's authorization gate, adapted from
hostname matching to IP/CIDR containment.
"""

import asyncio
from typing import Any, Callable, Dict, List, Optional

from siorf.network_discovery.host_discovery import HostDiscovery, expand_cidr
from siorf.network_discovery.models import NetworkDiscoveryResult, NetworkHost
from siorf.network_discovery.port_scanner import NetworkPortScanner
from siorf.network_discovery.udp_prober import UdpProber
from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)

ProgressCallback = Optional[Callable[[str, float], None]]


class NetworkDiscoveryError(Exception):
    """Raised when a network discovery run cannot proceed (authorization, disabled, etc.)."""

    def __init__(self, code: str, message: str):
        self.code = code
        super().__init__(message)


class NetworkDiscoveryEngine:
    """
    Runs host discovery + port/service scanning against a single authorized
    CIDR/IP range. Never touches an address that isn't contained in an
    active IP/CIDR row in authorized_targets.
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None, authorized_targets_repo=None):
        self.config = config or {}
        self.logger = Logger.get_logger(__name__)
        self.authorized_targets_repo = authorized_targets_repo

        self.enabled = bool(self.config.get("enabled", False))
        self.max_hosts = int(self.config.get("max_hosts", 256))
        self.port_scan_enabled = bool(self.config.get("port_scan_enabled", True))

        # Hard per-stage ceilings, independent of any individual connect's
        # own timeout. A destination that's routable-but-silently-dropped
        # (no RST, no ICMP-unreachable - e.g. a container reaching toward
        # its host's real LAN through a network backend that swallows the
        # packets) has been observed to leave connections outliving their
        # nominal per-connect timeout on some platform/network combinations.
        # Without this, one such range can wedge a scan indefinitely instead
        # of failing fast or completing with partial results.
        self.host_discovery_stage_timeout = float(self.config.get("host_discovery_stage_timeout_seconds", 120.0))
        self.port_scan_stage_timeout = float(self.config.get("port_scan_stage_timeout_seconds", 180.0))

    async def run_discovery(
        self,
        target: str,
        progress_callback: ProgressCallback = None,
    ) -> Dict[str, Any]:
        def report(stage: str, pct: float) -> None:
            if progress_callback:
                try:
                    progress_callback(stage, pct)
                except Exception:  # noqa: BLE001
                    pass

        report("authorizing", 0.02)

        if not self.enabled:
            raise NetworkDiscoveryError(
                "network_discovery_disabled",
                "Network discovery is disabled on this instance (NETWORK_SCAN_EXECUTION_ENABLED)",
            )

        target = (target or "").strip()
        if not target:
            raise NetworkDiscoveryError("invalid_target", "Target must not be empty")

        if self.authorized_targets_repo is None:
            raise NetworkDiscoveryError("no_authorization_repo", "Authorized targets repository not configured")

        is_authorized, authorized_row = await self.authorized_targets_repo.is_network_authorized(target)
        if not is_authorized:
            self.logger.warning("Network discovery denied: %s is not an authorized network range", target)
            raise NetworkDiscoveryError(
                "target_not_authorized",
                f"{target} is not fully contained in an authorized IP/CIDR range",
            )

        report("expanding", 0.05)
        try:
            ips, truncated = expand_cidr(target, self.max_hosts)
        except ValueError as exc:
            raise NetworkDiscoveryError("invalid_target", f"Could not parse {target} as an IP or CIDR range: {exc}")

        result = NetworkDiscoveryResult(target=target, hosts_swept=len(ips), truncated=truncated)

        report("host_discovery", 0.15)
        discovery = HostDiscovery(config=self.config)
        try:
            result.hosts = await asyncio.wait_for(
                discovery.sweep(ips, output=result.hosts), timeout=self.host_discovery_stage_timeout
            )
        except asyncio.TimeoutError:
            self.logger.warning(
                "Host discovery stage for %s hit its %ss ceiling with %d host(s) found so far; "
                "continuing with a partial, truncated result instead of hanging.",
                target, self.host_discovery_stage_timeout, len(result.hosts),
            )
            result.truncated = True

        if self.port_scan_enabled and result.hosts:
            report("port_scan", 0.4)
            try:
                await asyncio.wait_for(self._scan_hosts(result.hosts), timeout=self.port_scan_stage_timeout)
            except asyncio.TimeoutError:
                self.logger.warning(
                    "Port scan stage for %s hit its %ss ceiling; continuing with whatever ports were "
                    "found on already-completed hosts instead of hanging.",
                    target, self.port_scan_stage_timeout,
                )
                result.truncated = True

        report("aggregating", 0.9)
        open_ports = sum(len(h.ports) for h in result.hosts)
        result.counts = {
            "hosts_swept": result.hosts_swept,
            "hosts_alive": len(result.hosts),
            "open_ports": open_ports,
        }
        result.summary = self._build_summary(result)

        report("complete", 1.0)

        return {
            "target": result.target,
            "hosts_swept": result.hosts_swept,
            "truncated": result.truncated,
            "hosts": [
                {
                    "ip": h.ip,
                    "alive": h.alive,
                    "discovered_via": h.discovered_via,
                    "ttl": h.ttl,
                    "os_guess": h.os_guess,
                    "os_guess_confidence": h.os_guess_confidence,
                    "ports": [
                        {
                            "ip": p.ip, "port": p.port, "protocol": p.protocol,
                            "state": p.state, "service_guess": p.service_guess, "banner": p.banner,
                        }
                        for p in h.ports
                    ],
                }
                for h in result.hosts
            ],
            "counts": result.counts,
            "summary": result.summary,
        }

    async def _scan_hosts(self, hosts: List[NetworkHost]) -> None:
        semaphore = asyncio.Semaphore(int(self.config.get("port_scan_concurrency", 50)))
        scanner = NetworkPortScanner(config=self.config, semaphore=semaphore)
        udp_prober = UdpProber(config=self.config)

        async def scan_one(host: NetworkHost) -> None:
            host.ports = await scanner.scan_host(host.ip)
            host.ports.extend(await udp_prober.probe_host(host.ip))

        await asyncio.gather(*(scan_one(h) for h in hosts))

    def _build_summary(self, result: NetworkDiscoveryResult) -> str:
        parts = []
        if result.counts.get("hosts_alive"):
            parts.append(f"{result.counts['hosts_alive']} live host(s) of {result.hosts_swept} swept")
        if result.counts.get("open_ports"):
            parts.append(f"{result.counts['open_ports']} open port(s)")
        if not parts:
            return f"Network discovery complete for {result.target}: no live hosts found."
        return f"Network discovery complete for {result.target}: " + ", ".join(parts) + "."
