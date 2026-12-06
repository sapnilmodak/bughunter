"""
Network Discovery Models - data structures for the CIDR/IP-range host
discovery, port/service scan, and TTL-based OS-guess results.
"""

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


@dataclass
class NetworkPortResult:
    """An open (or, for UDP, open|filtered) port found on a live host."""
    ip: str
    port: int
    protocol: str = "tcp"  # "tcp" | "udp"
    state: str = "open"     # "open" | "open|filtered"
    service_guess: str = ""
    banner: str = ""


@dataclass
class NetworkHost:
    """A live host discovered on the swept CIDR/IP range."""
    ip: str
    alive: bool = True
    discovered_via: List[str] = field(default_factory=list)  # "icmp", "tcp_probe"
    ttl: Optional[int] = None
    os_guess: str = ""
    os_guess_confidence: str = "low"  # TTL-based heuristic only, never authoritative
    ports: List[NetworkPortResult] = field(default_factory=list)


@dataclass
class NetworkDiscoveryResult:
    """Aggregate result of a network discovery run."""
    target: str = ""
    hosts: List[NetworkHost] = field(default_factory=list)
    hosts_swept: int = 0
    counts: Dict[str, int] = field(default_factory=dict)
    truncated: bool = False
    summary: str = ""
    evidence: Dict[str, Any] = field(default_factory=dict)
