"""A protection bypass is only reported when a protection was observed and then got past."""
import asyncio
from types import SimpleNamespace

import pytest

from siorf.attack_engine.ddos_bypass_engine import DDoSProtectionBypassEngine


def _run(respond):
    engine = DDoSProtectionBypassEngine(config={})

    async def get(_url, headers=None, session_id=None):
        return SimpleNamespace(status_code=respond(headers or {}), elapsed_time=0.01)

    async def in_scope(_endpoint):
        return True, ""

    engine.http_client = SimpleNamespace(get=get)
    engine.base = SimpleNamespace(validate_scope=in_scope)
    return asyncio.run(engine.test("http://target.test/"))


@pytest.mark.parametrize("status", [200, 301, 404, 500])
def test_unprotected_server_is_not_reported(status):
    assert _run(lambda headers: status) is None


@pytest.mark.parametrize("status", [403, 429, 503])
def test_protection_that_holds_is_not_reported(status):
    assert _run(lambda headers: status) is None


def test_changing_an_unprotected_response_is_not_a_bypass():
    assert _run(lambda headers: 404 if headers else 200) is None


@pytest.mark.parametrize("blocked", [403, 429, 503])
def test_spoofed_header_that_gets_through_is_reported(blocked):
    finding = _run(lambda headers: 200 if "X-Forwarded-For" in headers else blocked)
    assert finding["vulnerability"] == "ddos_protection_bypass"
    assert finding["evidence"]["baseline_status"] == blocked
    assert finding["evidence"]["status_code"] == 200
