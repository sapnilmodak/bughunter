"""Authentication events for the hash-chained audit log, and the client address recorded with them."""

import os
from typing import Any, Dict

from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)


def client_ip(request: Any) -> str:
    """Caller address: forwarding headers count only when the peer is a trusted proxy."""
    from siorf.api.middleware.rate_limit import (
        DEFAULT_TRUSTED_PROXIES, _client_ip_from_forwarded_for, _parse_csv, _parse_networks,
    )

    client = getattr(request, "client", None)
    peer = client.host if client else "unknown"
    headers = getattr(request, "headers", None) or {}
    trusted = _parse_networks(_parse_csv(os.getenv("RATE_LIMIT_TRUSTED_PROXIES"), DEFAULT_TRUSTED_PROXIES))
    return _client_ip_from_forwarded_for(headers.get("x-forwarded-for", ""), peer, trusted) or peer


async def record_auth_event(db: Any, actor: str, action: str, detail: Dict[str, Any]) -> None:
    """Append to the audit chain. An audit failure is logged loudly but does not fail the request."""
    try:
        await db.add_audit(str(actor)[:100] or "anonymous", action, detail)
    except Exception as exc:  # noqa: BLE001
        logger.error("Audit write failed for %s: %s", action, exc)
