"""
Tests for siorf.scanner_modules._router_default_creds.check_http_default_credentials.

Uses a hand-rolled fake aiohttp session (duck-typed async context manager)
rather than a mocking library, since the function only ever calls
session.get(url, ..., auth=...) and reads response.status.
"""
import aiohttp
import pytest

from siorf.scanner_modules._router_default_creds import (
    DEFAULT_HTTP_CREDENTIALS,
    check_http_default_credentials,
)


class _FakeResponse:
    def __init__(self, status: int):
        self.status = status

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        return False


class _FakeSession:
    """Maps (username, password) or None (no-auth baseline) -> HTTP status."""

    def __init__(self, status_by_auth, raise_on_baseline: bool = False):
        self.status_by_auth = status_by_auth
        self.raise_on_baseline = raise_on_baseline
        self.calls = []

    def get(self, url, allow_redirects=True, ssl=False, auth=None):
        key = (auth.login, auth.password) if auth else None
        self.calls.append(key)
        if key is None and self.raise_on_baseline:
            raise aiohttp.ClientConnectionError("unreachable")
        status = self.status_by_auth.get(key, 404)
        return _FakeResponse(status)


@pytest.mark.asyncio
async def test_no_check_when_baseline_does_not_require_auth():
    """If the unauthenticated request isn't 401/403, never try any credentials (avoids false positives)."""
    session = _FakeSession(status_by_auth={None: 200})

    result = await check_http_default_credentials(session, "https://10.0.1.1/")

    assert result is None
    assert session.calls == [None]  # only the baseline call, no credentials tried


@pytest.mark.asyncio
async def test_returns_none_when_no_default_credential_works():
    session = _FakeSession(status_by_auth={None: 401})

    result = await check_http_default_credentials(session, "https://10.0.1.1/")

    assert result is None
    # baseline + every credential pair attempted
    assert len(session.calls) == 1 + len(DEFAULT_HTTP_CREDENTIALS)


@pytest.mark.asyncio
async def test_stops_on_first_successful_credential():
    third_pair = DEFAULT_HTTP_CREDENTIALS[2]
    session = _FakeSession(status_by_auth={None: 401, third_pair: 200})

    result = await check_http_default_credentials(session, "https://10.0.1.1/")

    assert result == {"username": third_pair[0], "password": third_pair[1]}
    # baseline + attempts up to and including the successful third pair, nothing after
    assert len(session.calls) == 1 + 3


@pytest.mark.asyncio
async def test_returns_none_when_baseline_request_fails():
    session = _FakeSession(status_by_auth={}, raise_on_baseline=True)

    result = await check_http_default_credentials(session, "https://10.0.1.1/")

    assert result is None
    assert session.calls == [None]
