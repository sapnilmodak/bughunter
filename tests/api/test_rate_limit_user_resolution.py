from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from siorf.api.auth.jwt_handler import create_access_token
from siorf.api.middleware.rate_limit import RateLimitMiddleware


async def _app(scope, receive, send):
    pass


def _make_request(headers=None, cookies=None):
    """Build a minimal object with the .headers/.cookies surface
    RateLimitMiddleware._resolve_user_id reads — a full Starlette Request is
    unnecessary for this pure resolution logic."""
    return SimpleNamespace(
        headers=headers or {},
        cookies=cookies or {},
    )


def test_resolves_user_id_from_valid_bearer_token():
    token = create_access_token({"sub": "user-123", "role": "operator"})
    request = _make_request(headers={"authorization": f"Bearer {token}"})

    user_id = RateLimitMiddleware._resolve_user_id(request)

    assert user_id == "user-123"


def test_resolves_user_id_from_cookie_when_no_bearer_header():
    token = create_access_token({"sub": "user-456", "role": "viewer"})
    request = _make_request(cookies={"access_token": token})

    user_id = RateLimitMiddleware._resolve_user_id(request)

    assert user_id == "user-456"


def test_returns_none_for_missing_token():
    request = _make_request()

    assert RateLimitMiddleware._resolve_user_id(request) is None


def test_returns_none_for_malformed_token_without_raising():
    request = _make_request(headers={"authorization": "Bearer not-a-real-jwt"})

    # Must not raise — an invalid token just means fall back to IP-only limiting.
    assert RateLimitMiddleware._resolve_user_id(request) is None


def test_returns_none_for_refresh_token_used_as_access_token():
    """get_current_user requires token_type='access'; a refresh token must
    not be accepted here either."""
    from siorf.api.auth.jwt_handler import create_refresh_token

    token = create_refresh_token({"sub": "user-789"})
    request = _make_request(headers={"authorization": f"Bearer {token}"})

    assert RateLimitMiddleware._resolve_user_id(request) is None


@pytest.mark.asyncio
async def test_dispatch_sets_request_state_user_id_for_downstream_middleware():
    """Regression test: request.state.user_id used to never be set by
    anything, so per-user rate limiting (and RequestLoggingMiddleware's
    user_id log field) silently never activated. dispatch() must populate it
    when a valid token is present, before calling downstream middleware."""
    middleware = RateLimitMiddleware(
        _app,
        per_user_limit=100,
        per_ip_limit=200,
        trusted_proxies=("127.0.0.1",),
        exempt_paths=(),
    )
    middleware.redis_limiter.check_rate_limit = AsyncMock(return_value=(True, 99))

    token = create_access_token({"sub": "user-abc", "role": "operator"})
    seen_state = {}

    class FakeRequest:
        method = "GET"
        headers = {"authorization": f"Bearer {token}"}
        cookies = {}
        client = SimpleNamespace(host="127.0.0.1")
        url = SimpleNamespace(path="/api/v1/scans")
        state = SimpleNamespace()

    async def call_next(request):
        seen_state["user_id"] = getattr(request.state, "user_id", None)
        return SimpleNamespace(headers={})

    await middleware.dispatch(FakeRequest(), call_next)

    assert seen_state["user_id"] == "user-abc"
