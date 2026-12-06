"""
Tests for siorf.recon.subdomain_enum.SubdomainEnumerator.

Network boundaries mocked:
- DNS resolution: asyncio.get_event_loop().getaddrinfo (patched via
  asyncio.BaseEventLoop.getaddrinfo so every loop instance picks it up).
- crt.sh HTTP lookup: siorf.utils.http_client.HTTPClient.get / .close.
"""
import asyncio
import json
from unittest.mock import AsyncMock, patch

import pytest

from siorf.recon.subdomain_enum import SubdomainEnumerator
from siorf.utils.http_client import HTTPResponse
from siorf.utils.scope_validator import ScopeValidator


def _open_scope():
    """A ScopeValidator with no rules loaded allows everything by default."""
    return ScopeValidator(config={"hackerone_mode": False, "allow_subdomains": True})


def _fake_getaddrinfo(resolvable):
    """
    Build a getaddrinfo replacement. `resolvable` maps hostname -> list of IPs.
    Anything not in the map raises socket.gaierror (NXDOMAIN-equivalent).
    """
    import socket

    async def _fake(name, port, family=None, **kwargs):
        if name in resolvable:
            return [
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 0))
                for ip in resolvable[name]
            ]
        raise socket.gaierror("nodename nor servname provided, or not known")

    return _fake


@pytest.mark.asyncio
async def test_enumerate_resolves_wordlist_hits_and_skips_nxdomain():
    """Successful path: only candidates that actually resolve become Subdomains."""
    enumerator = SubdomainEnumerator(config={"max_recursion_depth": 0, "subdomain_concurrency": 5})

    resolvable = {"www.example.com": ["1.2.3.4"], "api.example.com": ["5.6.7.8"]}

    with patch("asyncio.BaseEventLoop.getaddrinfo", side_effect=_fake_getaddrinfo(resolvable)):
        with patch.object(SubdomainEnumerator, "_crt_sh_candidates", new=AsyncMock(return_value=set())):
            with patch.object(enumerator.http_client, "close", new=AsyncMock()):
                results = await enumerator.enumerate("example.com", _open_scope())

    names = {s.name: s for s in results}
    assert names.keys() == {"www.example.com", "api.example.com"}
    assert names["www.example.com"].ips == ["1.2.3.4"]
    assert names["www.example.com"].discovered_via == "wordlist"
    assert names["www.example.com"].depth == 0


@pytest.mark.asyncio
async def test_enumerate_handles_total_dns_failure_gracefully():
    """Every candidate NXDOMAINs -> empty result, no unhandled exception."""
    enumerator = SubdomainEnumerator(config={"max_recursion_depth": 0})

    with patch("asyncio.BaseEventLoop.getaddrinfo", side_effect=_fake_getaddrinfo({})):
        with patch.object(SubdomainEnumerator, "_crt_sh_candidates", new=AsyncMock(return_value=set())):
            with patch.object(enumerator.http_client, "close", new=AsyncMock()):
                results = await enumerator.enumerate("example.com", _open_scope())

    assert results == []


@pytest.mark.asyncio
async def test_enumerate_respects_scope_validator_denial():
    """A subdomain that resolves but fails scope validation must be excluded."""
    enumerator = SubdomainEnumerator(config={"max_recursion_depth": 0})
    resolvable = {"www.example.com": ["1.2.3.4"], "api.example.com": ["5.6.7.8"]}

    scope = ScopeValidator(config={"hackerone_mode": False, "allow_subdomains": False})
    scope.add_domain("www.example.com")  # exact-match only; api.example.com is denied

    with patch("asyncio.BaseEventLoop.getaddrinfo", side_effect=_fake_getaddrinfo(resolvable)):
        with patch.object(SubdomainEnumerator, "_crt_sh_candidates", new=AsyncMock(return_value=set())):
            with patch.object(enumerator.http_client, "close", new=AsyncMock()):
                results = await enumerator.enumerate("example.com", scope)

    names = {s.name for s in results}
    assert names == {"www.example.com"}


@pytest.mark.asyncio
async def test_enumerate_recurses_into_discovered_subdomain():
    """depth > 0 candidates come from wordlist-under-subdomain, marked 'recursive'."""
    enumerator = SubdomainEnumerator(config={"max_recursion_depth": 1, "subdomain_concurrency": 5})

    resolvable = {
        "www.example.com": ["1.2.3.4"],
        "dev.www.example.com": ["9.9.9.9"],
    }

    with patch("asyncio.BaseEventLoop.getaddrinfo", side_effect=_fake_getaddrinfo(resolvable)):
        with patch.object(SubdomainEnumerator, "_crt_sh_candidates", new=AsyncMock(return_value=set())):
            with patch.object(enumerator.http_client, "close", new=AsyncMock()):
                results = await enumerator.enumerate("example.com", _open_scope())

    names = {s.name: s for s in results}
    assert "dev.www.example.com" in names
    recursed = names["dev.www.example.com"]
    assert recursed.discovered_via == "recursive"
    assert recursed.depth == 1
    assert recursed.parent == "www.example.com"


@pytest.mark.asyncio
async def test_enumerate_stops_at_max_subdomains_total():
    """max_subdomains_total caps the found-set size even if more would resolve."""
    enumerator = SubdomainEnumerator(config={"max_recursion_depth": 0, "max_subdomains_total": 2})

    # All wordlist candidates under example.com resolve.
    from siorf.recon.subdomain_enum import _WORDLIST
    resolvable = {f"{w}.example.com": ["1.1.1.1"] for w in _WORDLIST}

    with patch("asyncio.BaseEventLoop.getaddrinfo", side_effect=_fake_getaddrinfo(resolvable)):
        with patch.object(SubdomainEnumerator, "_crt_sh_candidates", new=AsyncMock(return_value=set())):
            with patch.object(enumerator.http_client, "close", new=AsyncMock()):
                results = await enumerator.enumerate("example.com", _open_scope())

    assert len(results) <= 2


@pytest.mark.asyncio
async def test_crt_sh_candidates_parses_successful_json_response():
    enumerator = SubdomainEnumerator()
    body = json.dumps([
        {"name_value": "www.example.com\n*.dev.example.com"},
        {"name_value": "api.example.com"},
        {"name_value": "unrelated.other.com"},
    ]).encode()
    fake_response = HTTPResponse(status_code=200, headers={}, body=body, url="", elapsed_time=0.01)

    with patch.object(enumerator.http_client, "get", new=AsyncMock(return_value=fake_response)):
        names = await enumerator._crt_sh_candidates("example.com")

    assert names == {"www.example.com", "dev.example.com", "api.example.com"}


@pytest.mark.asyncio
async def test_crt_sh_candidates_handles_non_200_response():
    enumerator = SubdomainEnumerator()
    fake_response = HTTPResponse(status_code=503, headers={}, body=b"", url="", elapsed_time=0.01)

    with patch.object(enumerator.http_client, "get", new=AsyncMock(return_value=fake_response)):
        names = await enumerator._crt_sh_candidates("example.com")

    assert names == set()


@pytest.mark.asyncio
async def test_crt_sh_candidates_handles_malformed_json_body():
    enumerator = SubdomainEnumerator()
    fake_response = HTTPResponse(status_code=200, headers={}, body=b"not json{{{", url="", elapsed_time=0.01)

    with patch.object(enumerator.http_client, "get", new=AsyncMock(return_value=fake_response)):
        names = await enumerator._crt_sh_candidates("example.com")

    assert names == set()


@pytest.mark.asyncio
async def test_crt_sh_candidates_handles_request_exception():
    enumerator = SubdomainEnumerator()
    with patch.object(enumerator.http_client, "get", new=AsyncMock(side_effect=asyncio.TimeoutError())):
        names = await enumerator._crt_sh_candidates("example.com")

    assert names == set()


@pytest.mark.asyncio
async def test_resolve_returns_sorted_unique_ips():
    enumerator = SubdomainEnumerator()
    resolvable = {"dup.example.com": ["2.2.2.2", "1.1.1.1", "2.2.2.2"]}

    with patch("asyncio.BaseEventLoop.getaddrinfo", side_effect=_fake_getaddrinfo(resolvable)):
        ips = await enumerator._resolve("dup.example.com")

    assert ips == ["1.1.1.1", "2.2.2.2"]


@pytest.mark.asyncio
async def test_resolve_handles_timeout():
    """
    _resolve wraps loop.getaddrinfo in asyncio.wait_for(timeout=5.0); a
    resolver that never returns in time must yield [] rather than propagate
    TimeoutError. real_wait_for is used (not a bare AsyncMock replacement)
    so the underlying getaddrinfo coroutine is actually awaited/cancelled
    cleanly instead of being left as an unawaited coroutine at GC time.
    """
    enumerator = SubdomainEnumerator()
    real_wait_for = asyncio.wait_for

    async def _immediate_timeout(coro, timeout):
        awaitable = asyncio.ensure_future(coro)
        try:
            return await real_wait_for(awaitable, timeout=0.001)
        except asyncio.TimeoutError:
            raise

    async def _hang(*args, **kwargs):
        await asyncio.sleep(10)

    with patch("asyncio.BaseEventLoop.getaddrinfo", side_effect=_hang):
        with patch("asyncio.wait_for", side_effect=_immediate_timeout):
            ips = await enumerator._resolve("slow.example.com")

    assert ips == []
