from unittest.mock import AsyncMock

import pytest

from siorf.attack_engine.csrf_engine import CSRFEngine
from siorf.utils.http_client import HTTPResponse


def _response(status_code=200, body=b"success"):
    return HTTPResponse(status_code=status_code, headers={}, body=body, url="https://example.test/action", elapsed_time=0.01)


def _make_engine():
    engine = CSRFEngine(config={})
    engine.http_client = AsyncMock()
    return engine


@pytest.mark.asyncio
async def test_headers_dict_not_mutated_across_calls():
    """Regression test: _make_request did `request_headers = headers or {}`
    (a reference, not a copy) then mutated it by adding X-CSRF-Token
    headers. Reusing the same headers dict object across two calls — one
    with a token, one without — leaked the first call's CSRF token headers
    into the second call, which should have had none."""
    engine = _make_engine()
    engine.http_client.post = AsyncMock(return_value=_response())

    shared_headers = {"Origin": "null"}

    await engine._make_request(
        endpoint="https://example.test/action",
        method="POST",
        csrf_token="real-token-123",
        headers=shared_headers,
    )
    # The caller's dict must be untouched after the call.
    assert shared_headers == {"Origin": "null"}

    await engine._make_request(
        endpoint="https://example.test/action",
        method="POST",
        csrf_token=None,
        headers=shared_headers,
    )

    # Inspect what was actually sent on the second (token-less) call.
    second_call_headers = engine.http_client.post.call_args.kwargs["headers"]
    assert "X-CSRF-Token" not in second_call_headers
    assert "X-CSRFToken" not in second_call_headers
    assert "CSRF-Token" not in second_call_headers


VALID_TOKEN = "real-token-123"


def _sent_token(headers):
    """Extract exactly what token value (if any) _make_request attached,
    distinguishing the real valid token from Test 3's null-byte-corrupted
    variant (which also sets X-CSRF-Token, just to a different value)."""
    return (headers or {}).get("X-CSRF-Token")


@pytest.mark.asyncio
async def test_origin_bypass_with_valid_token_labeled_distinctly():
    """A server that ignores the CSRF token check entirely whenever
    Origin: null is present — even with the exact valid token still
    attached — should be labeled '..._with_valid_token', not conflated
    with plain token removal (Test 1) or a corrupted token (Test 3)."""
    engine = _make_engine()

    async def fake_post(url, data=None, headers=None, session_id=None):
        token = _sent_token(headers)
        origin_null = (headers or {}).get("Origin") == "null"

        if token == VALID_TOKEN:
            # Valid token alone always succeeds (this is the baseline, and
            # also the "valid token + Origin: null" variant — both should
            # succeed here since the point of this fake server is that
            # Origin doesn't add any extra restriction when the token is
            # genuinely correct; the interesting bypass is elsewhere).
            return _response(200, b"same body content for similarity match")
        if token is None and origin_null:
            # No token at all, but Origin: null present -> also accepted.
            # This makes Test 1 (no token, no headers) fail, since it has
            # no Origin header, but the Origin-header variant of "no token"
            # succeeds, which is the token-removed case, not this test's target.
            return _response(200, b"same body content for similarity match")
        return _response(403, b"forbidden")

    engine.http_client.post = fake_post

    result = await engine._test_csrf_protection(
        endpoint="https://example.test/action",
        method="POST",
        csrf_token=VALID_TOKEN,
    )

    # Given this fake server's rule, the token-removed+Origin variant
    # ("no token, Origin: null") is reached and succeeds only if it's tried
    # before, or the valid-token+Origin variant doesn't preempt it. Since
    # the loop tries "valid token + header" before "token removed + header"
    # for each header in turn, and valid-token-alone already succeeds as
    # baseline-equivalent, the valid-token+Origin variant is what actually
    # gets hit and matched first.
    assert result["vulnerable"] is True
    assert result["bypass_technique"] == "origin_bypass_with_valid_token"


@pytest.mark.asyncio
async def test_origin_bypass_with_token_removed_labeled_distinctly():
    """A server that requires the exact valid token normally (so Test 1's
    plain removal, Test 2's empty token, and Test 3's corrupted token all
    correctly fail), but which also accepts a request with NO token at all
    as long as Origin: null is present — a bypass that only shows up once
    the token is removed, not with a valid token attached."""
    engine = _make_engine()

    async def fake_post(url, data=None, headers=None, session_id=None):
        token = _sent_token(headers)
        origin_null = (headers or {}).get("Origin") == "null"

        if token == VALID_TOKEN and not origin_null:
            # Baseline only: valid token, no Origin spoof.
            return _response(200, b"same body content for similarity match")
        if token is None and origin_null:
            # The bypass this test targets: token removed AND Origin spoofed.
            return _response(200, b"same body content for similarity match")
        # Valid token + Origin spoof is REJECTED here (unlike the previous
        # test), so the valid-token variant fails and the loop falls
        # through to the token-removed variant for Origin.
        return _response(403, b"forbidden")

    engine.http_client.post = fake_post

    result = await engine._test_csrf_protection(
        endpoint="https://example.test/action",
        method="POST",
        csrf_token=VALID_TOKEN,
    )

    assert result["vulnerable"] is True
    assert result["bypass_technique"] == "origin_bypass_with_token_removed"
