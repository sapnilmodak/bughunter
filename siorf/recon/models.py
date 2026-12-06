"""
Recon Models - Data structures for the subdomain/IP/port/endpoint/directory
discovery scan.
"""

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


@dataclass
class Subdomain:
    """A subdomain discovered during (possibly recursive) enumeration."""
    name: str
    ips: List[str] = field(default_factory=list)
    discovered_via: str = "wordlist"  # "wordlist", "crt.sh", "recursive"
    depth: int = 0
    parent: Optional[str] = None


@dataclass
class PortResult:
    """An open TCP port found on a resolved IP."""
    ip: str
    port: int
    state: str = "open"
    service_guess: str = ""
    host: str = ""  # the subdomain/root target this IP was resolved from


@dataclass
class EndpointResult:
    """A discovered API endpoint / crawled path."""
    url: str
    method: str = "GET"
    status_code: int = 0
    content_length: int = 0
    source: str = "wordlist"  # "wordlist", "crawl"


@dataclass
class DirectoryResult:
    """A discovered directory/path via brute-force."""
    url: str
    status_code: int = 0
    source: str = "wordlist"


@dataclass
class VhostFinding:
    """A virtual host served on an IP but not (necessarily) resolvable by DNS."""
    ip: str
    hostname: str
    status_code: int = 0
    content_length: int = 0
    reason: str = ""


@dataclass
class SecretFinding:
    """A leaked secret / credential found while parsing a site's JS bundles."""
    kind: str                       # e.g. "google_api_key", "jwt", "generic:apikey"
    redacted: str                   # masked value, never the full secret
    source: str = ""                # URL of the JS bundle it was found in
    confidence: str = "medium"      # high | medium | low
    context: str = ""               # short surrounding snippet


@dataclass
class ReconResult:
    """Aggregate result of a recon run."""
    target: str = ""
    root_ips: List[str] = field(default_factory=list)
    subdomains: List[Subdomain] = field(default_factory=list)
    ports: List[PortResult] = field(default_factory=list)
    endpoints: List[EndpointResult] = field(default_factory=list)
    directories: List[DirectoryResult] = field(default_factory=list)
    # Secrets leaked in the target's own JS bundles (API keys, tokens, etc.).
    secrets: List[SecretFinding] = field(default_factory=list)
    # Request parameter names mined from JS bundles (hidden-param testing).
    parameters: List[str] = field(default_factory=list)
    # Virtual hosts found on root IPs that are not exposed via DNS.
    vhosts: List[VhostFinding] = field(default_factory=list)
    # Normalized nuclei findings (dicts from nuclei_adapter) across web hosts.
    nuclei_findings: List[Dict[str, Any]] = field(default_factory=list)
    counts: Dict[str, int] = field(default_factory=dict)
    truncated: bool = False
    summary: str = ""
    evidence: Dict[str, Any] = field(default_factory=dict)
    # Passive recon (siorf/recon/passive_sources.py) - never touches the
    # target itself, only queries independent third-party registries.
    asn_ranges: List[Dict[str, Any]] = field(default_factory=list)
    whois_info: Optional[Dict[str, Any]] = None
    dns_history: Optional[Dict[str, Any]] = None
    certificate_transparency: Optional[Dict[str, Any]] = None
