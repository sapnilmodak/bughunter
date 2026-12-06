"""
Default-credential SSH check for servers - mirrors
_router_default_creds.py's HTTP check: a small curated credential list,
stop-on-first-success, a delay between attempts. See that module's
docstring for the full reasoning (account lockout risk, and a large
automated login-attempt list looking identical to an actual attack to any
monitoring on the target) - it applies here without change.
"""

import asyncio
from typing import Dict, List, Optional, Tuple

DEFAULT_SSH_CREDENTIALS: List[Tuple[str, str]] = [
    ("root", "root"),
    ("root", "toor"),
    ("admin", "admin"),
    ("ubuntu", "ubuntu"),
    ("pi", "raspberry"),
]

_DELAY_BETWEEN_ATTEMPTS_SECONDS = 0.5  # SSH auth is heavier than a single HTTP request
_CONNECT_TIMEOUT_SECONDS = 5.0


def _try_login_sync(host: str, port: int, username: str, password: str) -> bool:
    import paramiko

    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        client.connect(
            hostname=host, port=port, username=username, password=password,
            timeout=_CONNECT_TIMEOUT_SECONDS, banner_timeout=_CONNECT_TIMEOUT_SECONDS,
            auth_timeout=_CONNECT_TIMEOUT_SECONDS, look_for_keys=False, allow_agent=False,
        )
        return True
    except Exception:
        return False
    finally:
        client.close()


async def check_ssh_default_credentials(host: str, port: int = 22) -> Optional[Dict[str, str]]:
    """Returns {"username": ..., "password": ...} for the first credential
    pair that successfully authenticates, or None if none of the defaults
    work (or the host isn't reachable / doesn't speak SSH)."""
    for username, password in DEFAULT_SSH_CREDENTIALS:
        await asyncio.sleep(_DELAY_BETWEEN_ATTEMPTS_SECONDS)
        success = await asyncio.to_thread(_try_login_sync, host, port, username, password)
        if success:
            return {"username": username, "password": password}
    return None
