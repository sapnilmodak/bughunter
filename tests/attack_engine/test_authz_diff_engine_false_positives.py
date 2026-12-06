"""Cases the authorization diff must not report, and the ones it still must."""

import pytest

from siorf.attack_engine.authz_diff_engine import AuthzDiffEngine, RoleContext
from siorf.utils.http_client import HTTPResponse

LOGIN_PAGE = '<title>Sign in</title><form><input name="p" type="password"></form>'


async def run_diff(url, responder, anonymous=(401, "")):
    """Run the real engine over canned responses: responder(role, url) -> (status, body[, final_url])."""
    engine = AuthzDiffEngine()

    def build(requested, status, body, final_url=None):
        return HTTPResponse(status, {}, body.encode(), final_url or requested, 0.0)

    async def request(method, target, headers):
        return build(target, *responder(headers["X-Role"], target))

    async def anonymous_request(target):
        return build(target, *anonymous)

    engine._request = request
    engine._anonymous_request = anonymous_request
    try:
        return await engine.run(
            [{"url": url}],
            [RoleContext("low", {"X-Role": "low"}), RoleContext("admin", {"X-Role": "admin"})],
        )
    finally:
        await engine.close()


@pytest.mark.asyncio
async def test_login_page_served_to_every_role_is_not_access():
    result = await run_diff("http://t.test/account", lambda role, url: (200, LOGIN_PAGE))
    assert result["findings"] == []


@pytest.mark.asyncio
async def test_redirect_that_ends_on_login_path_is_not_access():
    result = await run_diff(
        "http://t.test/account", lambda role, url: (200, "welcome", "http://t.test/login?next=/account")
    )
    assert result["findings"] == []


@pytest.mark.asyncio
async def test_unfollowed_redirect_is_not_access():
    result = await run_diff("http://t.test/account", lambda role, url: (302, ""))
    assert result["findings"] == []


@pytest.mark.asyncio
async def test_public_page_is_not_reported():
    page = "About our company"
    result = await run_diff("http://t.test/about", lambda role, url: (200, page), anonymous=(200, page))
    assert result["findings"] == []
    assert result["evidence"][0]["public_content"] is True


@pytest.mark.asyncio
async def test_object_swap_with_different_data_per_role_is_not_reported():
    result = await run_diff(
        "http://t.test/orders/100", lambda role, url: (200, ("A" if role == "low" else "z") * 200)
    )
    assert result["findings"] == []


@pytest.mark.asyncio
async def test_private_content_shared_across_roles_is_still_reported():
    result = await run_diff("http://t.test/payroll", lambda role, url: (200, "salary: 90000"))
    assert len(result["findings"]) == 1


@pytest.mark.asyncio
async def test_swapped_object_shared_across_roles_is_still_reported():
    result = await run_diff(
        "http://t.test/orders/100", lambda role, url: (200, f"order record for {url}")
    )
    assert any(finding["evidence"]["object_swap"] for finding in result["findings"])


@pytest.mark.asyncio
async def test_records_mentioning_password_fields_are_not_mistaken_for_login_pages():
    body = '{"last_login": "2026-01-01", "password_hash": "x"}'
    result = await run_diff("http://t.test/users", lambda role, url: (200, body))
    assert len(result["findings"]) == 1
