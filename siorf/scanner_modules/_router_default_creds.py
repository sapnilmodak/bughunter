"""
Default-credential HTTP Basic-Auth check for network device management UIs
(routers/switches/firewalls), used by network_device_posture in p1_handlers.py.

Deliberately a small, curated list (not a 5,000-entry brute-force list):
this only ever runs against a target that already passed the
authorized_targets IP/CIDR gate, and a large automated login-attempt list
against real infrastructure risks account lockouts and looks identical to
an actual attack to any monitoring on the target. A handful of the most
common vendor defaults, with a stop-on-first-success policy and a small
delay between attempts, gives a genuinely useful "is the front door still on
the factory default" signal without that risk.

SSH/Telnet credential checking is deliberately out of scope for this first
pass - those are stateful, session-based protocols where a naive per-attempt
retry is far more likely to trip a lockout policy than a single stateless
HTTP request, and doing it safely needs its own dedicated review.
"""

import asyncio
from typing import Any, Dict, List, Optional, Tuple

import aiohttp

# (username, password) - common vendor/appliance defaults only.
DEFAULT_HTTP_CREDENTIALS: List[Tuple[str, str]] = [
    ("admin", "admin"),
    ("admin", "password"),
    ("admin", ""),
    ("root", "root"),
    ("cisco", "cisco"),
]

_DELAY_BETWEEN_ATTEMPTS_SECONDS = 0.3


async def check_http_default_credentials(
    session: aiohttp.ClientSession, url: str
) -> Optional[Dict[str, Any]]:
    """
    Returns {"username": ..., "password": ...} for the first credential pair
    that successfully authenticates, or None if the endpoint doesn't require
    HTTP Basic Auth or none of the defaults work. Never tries a credential
    pair unless an unauthenticated request first confirmed the endpoint
    actually challenges for auth (401/403) - avoids false positives on
    open/public pages.
    """
    try:
        async with session.get(url, allow_redirects=True, ssl=False) as baseline:
            if baseline.status not in (401, 403):
                return None
    except Exception:
        return None

    for username, password in DEFAULT_HTTP_CREDENTIALS:
        await asyncio.sleep(_DELAY_BETWEEN_ATTEMPTS_SECONDS)
        try:
            auth = aiohttp.BasicAuth(username, password)
            async with session.get(url, auth=auth, allow_redirects=True, ssl=False) as response:
                if 200 <= response.status < 300:
                    return {"username": username, "password": password}
        except Exception:
            continue

    return None
