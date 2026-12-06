"""Outbound HTTP for URLs that come from SETTINGS (webhooks, integrations, connectors): protection against server-side request forgery.

NOT for the scanner: `siorf.utils.http_client.HTTPClient` is deliberately able to reach any target an authorized scan names. Use this client whenever a user-configured URL is contacted.

* http/https only; the host is resolved once, EVERY resolved address must be allowed, and the connection is pinned to those addresses (no DNS rebinding between check and connect);
* only public (globally routable) addresses by default. Private networks, where self-hosted Jira/SIEM instances live, must be listed in OUTBOUND_ALLOWED_PRIVATE_NETWORKS (comma-separated CIDRs).
  Link-local (cloud metadata), multicast and unspecified addresses are never allowed;
* redirects are not followed; proxies from the environment are ignored; responses are size capped; timeouts are bounded."""
from __future__ import annotations

import asyncio
import base64
import ipaddress
import json as _json
import os
import socket
import ssl
from typing import Any, Dict, List, Optional
from urllib.parse import urlsplit

import aiohttp
from aiohttp.abc import AbstractResolver

MAX_RESPONSE = 2 * 1024 * 1024
ALLOW_ENV = "OUTBOUND_ALLOWED_PRIVATE_NETWORKS"


class OutboundBlocked(ValueError):
    """The destination is not allowed. The message never contains the URL's path or query (they may hold tokens)."""


def allowed_networks() -> List[Any]:
    out = []
    for item in os.getenv(ALLOW_ENV, "").split(","):
        if item.strip():
            try:
                out.append(ipaddress.ip_network(item.strip(), strict=False))
            except ValueError:
                continue                                       # a malformed entry allows nothing
    return out


def address_allowed(address: str, networks: Optional[List[Any]] = None) -> bool:
    try:
        ip = ipaddress.ip_address(address.split("%")[0])
    except ValueError:
        return False
    mapped = getattr(ip, "ipv4_mapped", None) or (ip.sixtofour if ip.version == 6 else None)
    if mapped is not None:
        ip = mapped
    if ip.is_link_local or ip.is_multicast or ip.is_unspecified:
        return False
    if ip.is_global:
        return True
    return any(ip.version == n.version and ip in n for n in (allowed_networks() if networks is None else networks))


def check_url(url: str) -> tuple:
    """(host, port) of a syntactically acceptable URL; a literal IP address is checked immediately."""
    try:
        u = urlsplit(url)
        port = u.port or (443 if u.scheme == "https" else 80)
    except ValueError:
        raise OutboundBlocked("the URL is malformed")
    if u.scheme not in ("http", "https") or not u.hostname:
        raise OutboundBlocked("only http and https URLs with a host are allowed")
    host = u.hostname
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return host, port
    if not address_allowed(host):
        raise OutboundBlocked(f"the destination address {host} is not allowed (private networks need {ALLOW_ENV})")
    return host, port


async def resolve_allowed(host: str, port: int) -> List[tuple]:
    try:
        infos = await asyncio.get_running_loop().getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError):
        raise OutboundBlocked(f"cannot resolve {host}")
    addresses = list(dict.fromkeys((i[0], i[4][0]) for i in infos))
    if not addresses or not all(address_allowed(a) for _, a in addresses):
        raise OutboundBlocked(f"{host} resolves to an address that is not allowed (private networks need {ALLOW_ENV})")
    return addresses


class _Pinned(AbstractResolver):
    def __init__(self, addresses: List[tuple]):
        self.addresses = addresses

    async def resolve(self, host: str, port: int = 0, family: int = socket.AF_INET) -> List[Dict[str, Any]]:
        return [{"hostname": host, "host": a, "port": port, "family": fam, "proto": 0, "flags": socket.AI_NUMERICHOST} for fam, a in self.addresses]

    async def close(self) -> None:
        return None


class SafeResponse:
    def __init__(self, status_code: int, headers: Dict[str, str], body: bytes, url: str):
        self.status_code, self.headers, self.body, self.url = status_code, headers, body, url

    def text(self) -> str:
        return self.body.decode(errors="replace")

    def json(self) -> Any:
        return _json.loads(self.body or b"null")


class SafeHTTPClient:
    """Drop-in for the `get`/`post` calls integrations make. `config`: {"timeout": seconds, "base_url": "...", "auth": {"type": "basic", "username": ..., "password": ...}}.
    Paths starting with "/" are joined to base_url; the basic credentials are sent only to base_url."""

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        cfg = config or {}
        self.timeout = min(max(float(cfg.get("timeout") or 15), 1.0), 60.0)
        self.base_url = str(cfg.get("base_url") or "").rstrip("/")
        self.max_response = min(int(cfg.get("max_response") or MAX_RESPONSE), 16 * 1024 * 1024)
        # a private CA (self-hosted services) is ADDED to verification; certificate checking is never turned off
        # ALWAYS pass an SSLContext: in aiohttp 3.9, `ssl=True` selects an UNVERIFIED context.
        self._ssl = ssl.create_default_context()
        if cfg.get("ca_pem"):
            self._ssl.load_verify_locations(cadata=cfg["ca_pem"])
        auth = cfg.get("auth") or {}
        self._basic = None
        if auth.get("type") == "basic" and auth.get("username") and auth.get("password"):
            self._basic = "Basic " + base64.b64encode(f"{auth['username']}:{auth['password']}".encode()).decode()

    async def request(self, method: str, url: str, *, headers: Optional[Dict[str, str]] = None, json: Any = None, data: Any = None) -> SafeResponse:
        if url.startswith("/") and not url.startswith("//") and self.base_url:
            url = self.base_url + url
        if self._basic and self.base_url and url.startswith(self.base_url + "/"):
            headers = {"Authorization": self._basic, **(headers or {})}
        host, port = check_url(url)
        addresses = await resolve_allowed(host, port)
        connector = aiohttp.TCPConnector(resolver=_Pinned(addresses), use_dns_cache=False, force_close=True)
        async with aiohttp.ClientSession(connector=connector, timeout=aiohttp.ClientTimeout(total=self.timeout), trust_env=False) as session:
            async with session.request(method, url, headers=headers, json=json, data=data, allow_redirects=False, ssl=self._ssl) as r:
                body = bytearray()
                async for chunk in r.content.iter_chunked(65536):
                    body += chunk
                    if len(body) > self.max_response:
                        raise OutboundBlocked("the response exceeds the size limit")
                return SafeResponse(r.status, {k: v for k, v in r.headers.items()}, bytes(body), str(r.url))

    async def get(self, url: str, headers: Optional[Dict[str, str]] = None) -> SafeResponse:
        return await self.request("GET", url, headers=headers)

    async def post(self, url: str, data: Any = None, json: Any = None, headers: Optional[Dict[str, str]] = None) -> SafeResponse:
        return await self.request("POST", url, headers=headers, json=json, data=data)

    async def close(self) -> None:
        return None
