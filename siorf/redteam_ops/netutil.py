"""Client address handling for the agent gateway. The socket peer is trusted by default. Only when the peer is a configured trusted proxy (REDTEAM_TRUSTED_PROXIES, comma separated
CIDRs) is X-Forwarded-For consulted, and then it is walked from the right: the first address that is NOT a trusted proxy is the client. Anything an attacker prepends to the header
is therefore ignored, and a header sent by a non-proxy peer is ignored entirely."""
from __future__ import annotations

import ipaddress
import os
from typing import List, Optional


def parse_trusted(value: Optional[str] = None) -> List[ipaddress._BaseNetwork]:
    out = []
    for part in (value if value is not None else os.getenv("REDTEAM_TRUSTED_PROXIES", "")).split(","):
        part = part.strip()
        if part:
            try:
                out.append(ipaddress.ip_network(part, strict=False))
            except ValueError:
                continue                                           # a typo must not widen trust
    return out


def client_ip(peer: Optional[str], xff: Optional[str], trusted: Optional[List[ipaddress._BaseNetwork]] = None) -> str:
    trusted = parse_trusted() if trusted is None else trusted
    peer = peer or "unknown"
    try:
        peer_ip = ipaddress.ip_address(peer)
    except ValueError:
        return peer
    if not trusted or not any(peer_ip in n for n in trusted) or not xff:
        return str(peer_ip)
    for raw in reversed([x.strip() for x in xff.split(",") if x.strip()]):
        try:
            ip = ipaddress.ip_address(raw)
        except ValueError:
            return str(peer_ip)                                    # malformed header: do not guess
        if not any(ip in n for n in trusted):
            return str(ip)
    return str(peer_ip)
