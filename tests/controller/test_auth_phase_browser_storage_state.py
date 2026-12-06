"""BrowserCrawler only authenticates via storage_state (siorf/discovery/browser_crawler.py never reads
discovery_config["http"]["auth_cookies"/"auth_headers"], which is HTMLCrawler's mechanism). _run_discovery
auto-selects BrowserCrawler whenever Playwright is installed, so a "steps"-mode login that produced only
plain cookies used to leave the browser crawl silently unauthenticated. Covers the fix: _run_auth_phase's
"steps" branch must also populate job.browser_storage_state."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict
from unittest.mock import AsyncMock, patch

import pytest

from siorf.controller.models import ScanJob, ScanState
from siorf.controller.orchestrator import Orchestrator, _cookies_to_storage_state
from siorf.discovery.auth_handler import AuthRole
from siorf.storage.database import Database

pytestmark = pytest.mark.asyncio


class TestCookiesToStorageState:
    def test_builds_a_session_cookie_per_entry_scoped_to_the_target_host(self):
        state = _cookies_to_storage_state({"PHPSESSID": "abc123", "security": "low"}, "http://dvwa/index.php")
        assert state["origins"] == []
        by_name = {c["name"]: c for c in state["cookies"]}
        assert set(by_name) == {"PHPSESSID", "security"}
        cookie = by_name["PHPSESSID"]
        assert cookie["value"] == "abc123"
        assert cookie["domain"] == "dvwa"
        assert cookie["path"] == "/"
        assert cookie["expires"] == -1          # session cookie: AuthRole keeps no Expires/Max-Age
        assert cookie["httpOnly"] is False       # AuthRole keeps no HttpOnly flag either
        assert cookie["secure"] is False         # http:// target
        assert cookie["sameSite"] == "Lax"

    def test_secure_flag_follows_the_target_scheme(self):
        state = _cookies_to_storage_state({"session": "x"}, "https://app.example.com/login")
        assert state["cookies"][0]["domain"] == "app.example.com"
        assert state["cookies"][0]["secure"] is True

    def test_no_cookies_or_no_host_yields_nothing(self):
        assert _cookies_to_storage_state({}, "http://dvwa/") is None
        assert _cookies_to_storage_state({"a": "b"}, "not a url") is None


@dataclass
class _FakeAuthHandler:
    role: Any

    def __call__(self, config: Dict[str, Any]) -> "_FakeAuthHandler":
        return self

    async def run_login_flow(self, auth_config: Dict[str, Any]) -> Any:
        return self.role


@pytest.fixture
def orchestrator(tmp_path, monkeypatch):
    monkeypatch.setattr(
        "siorf.storage.database_factory.create_database",
        lambda: Database(str(tmp_path / "o.db")),
    )
    return Orchestrator({})


def _job(auth_config: Dict[str, Any]) -> ScanJob:
    return ScanJob(
        job_id="job-1", target="http://dvwa/", state=ScanState.PENDING,
        config={"auth": auth_config}, created_at=0.0, updated_at=0.0,
    )


async def test_steps_login_populates_browser_storage_state_from_its_cookies(orchestrator):
    role = AuthRole(name="default", headers={}, cookies={"PHPSESSID": "abc123"}, metadata={})
    job = _job({"steps": [{"method": "GET", "url": "http://dvwa/index.php"}]})

    # AuthHandler is imported locally inside _run_auth_phase's "steps" branch, fresh on every call
    # (`from siorf.discovery.auth_handler import AuthHandler`), so the class must be patched at its
    # defining module, not as an orchestrator-module attribute.
    with patch("siorf.discovery.auth_handler.AuthHandler", _FakeAuthHandler(role)):
        returned = await orchestrator._run_auth_phase(job)

    assert returned is role
    assert job.browser_storage_state is not None
    assert job.browser_storage_state["cookies"][0] == {
        "name": "PHPSESSID", "value": "abc123", "domain": "dvwa", "path": "/",
        "expires": -1, "httpOnly": False, "secure": False, "sameSite": "Lax",
    }


async def test_failed_steps_login_sets_no_storage_state(orchestrator):
    job = _job({"steps": [{"method": "GET", "url": "http://dvwa/index.php"}]})

    with patch("siorf.discovery.auth_handler.AuthHandler", _FakeAuthHandler(None)):
        returned = await orchestrator._run_auth_phase(job)

    assert returned is None
    assert getattr(job, "browser_storage_state", None) is None


async def test_steps_login_with_no_cookies_sets_no_storage_state(orchestrator):
    role = AuthRole(name="default", headers={"Authorization": "Bearer t"}, cookies={}, metadata={})
    job = _job({"steps": [{"method": "GET", "url": "http://dvwa/index.php"}]})

    with patch("siorf.discovery.auth_handler.AuthHandler", _FakeAuthHandler(role)):
        returned = await orchestrator._run_auth_phase(job)

    assert returned is role
    assert getattr(job, "browser_storage_state", None) is None
