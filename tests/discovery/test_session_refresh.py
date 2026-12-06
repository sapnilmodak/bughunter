"""Mid-scan session refresh: AuthHandler.run_refresh_flow, SessionMonitor, the
HTTPClient overlay and the orchestrator hook, against a real local server."""

import base64
import json
import logging
import time
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
import pytest_asyncio
from aiohttp import web

from siorf.discovery.auth_handler import AuthHandler, AuthRole
from siorf.discovery.session_monitor import SessionMonitor
from siorf.utils.http_client import HTTPClient
from siorf.utils.scope_validator import ScopeValidator


@pytest.fixture(autouse=True)
def _localhost(monkeypatch):
    # HTTPClient rewrites localhost to the Docker host inside containers.
    monkeypatch.setenv("SCAN_LOCALHOST_HOST", "localhost")


class App:
    """valid = the only credential the target currently accepts."""

    def __init__(self):
        self.valid = "sid-new"
        self.hits = []
        self.refresh_response = "cookie"
        self.refresh_status = 200

    def authed(self, request):
        return (
            request.cookies.get("sid") == self.valid
            or request.headers.get("Authorization") == f"Bearer {self.valid}"
        )

    async def handle(self, request):
        body = await request.text()
        self.hits.append(SimpleNamespace(
            path=request.path, method=request.method, headers=dict(request.headers),
            cookies=dict(request.cookies), body=body,
        ))
        path = request.path
        if path == "/refresh":
            if self.refresh_status >= 400:
                return web.Response(status=self.refresh_status)
            if self.refresh_response == "cookie":
                response = web.Response(status=302, headers={"Location": "http://off-scope.invalid/"})
                response.set_cookie("sid", self.valid)
                return response
            if self.refresh_response == "json":
                return web.json_response({"access_token": self.valid, "refresh_token": "rt-2"})
            if self.refresh_response == "nested":
                return web.json_response({"data": {"jwt": self.valid}})
            if self.refresh_response == "header":
                return web.Response(headers={"Authorization": f"Bearer {self.valid}"})
            return web.Response()  # nothing new
        if path == "/public":
            return web.Response(text="hello")
        if path == "/forbidden":
            return web.Response(status=403 if self.authed(request) else 401)
        if path == "/admin-only":
            return web.Response(status=401)
        return web.Response(status=200 if self.authed(request) else 401, text="account")


@pytest_asyncio.fixture
async def target():
    app = App()
    server = web.Application()
    server.router.add_route("*", "/{tail:.*}", app.handle)
    runner = web.AppRunner(server)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    port = site._server.sockets[0].getsockname()[1]
    app.base = f"http://localhost:{port}"
    try:
        yield app
    finally:
        await runner.cleanup()


SCOPE = ScopeValidator(config={"scope": {"domains": ["localhost"]}})


def refresh_config(app, **step):
    return {
        "steps": [{"method": "POST", "url": f"{app.base}/refresh", **step}],
        "probe": {"url": f"{app.base}/me"},
        "cooldown_seconds": 0,
    }


def role(**kwargs):
    values = {"name": "user", "headers": {}, "cookies": {"sid": "sid-old"}, "metadata": {}}
    values.update(kwargs)
    return AuthRole(**values)


def paths(app):
    return [h.path for h in app.hits]


# --- run_refresh_flow -------------------------------------------------------

@pytest.mark.asyncio
async def test_cookie_refresh_succeeds_without_following_redirect(target):
    original = role()
    new = await AuthHandler().run_refresh_flow(refresh_config(target), original, SCOPE)
    assert new.cookies == {"sid": "sid-new"}
    assert original.cookies == {"sid": "sid-old"}
    assert paths(target) == ["/refresh", "/me", "/me"]  # step, authed probe, anonymous control
    assert target.hits[0].cookies == {"sid": "sid-old"}
    assert target.hits[2].cookies == {}


@pytest.mark.asyncio
@pytest.mark.parametrize("kind,step", [
    ("json", {}), ("nested", {"token_json": "data.jwt"}), ("header", {}),
])
async def test_token_refresh(target, kind, step):
    target.refresh_response = kind
    original = role(headers={"authorization": "Bearer old"}, cookies={})
    new = await AuthHandler().run_refresh_flow(refresh_config(target, **step), original, SCOPE)
    assert new.headers == {"Authorization": "Bearer sid-new"}


@pytest.mark.asyncio
async def test_refresh_token_templating_and_rotation(target):
    target.refresh_response = "json"
    original = role(cookies={}, metadata={"extracted_values": {"refresh_token": "rt-1"}})
    config = refresh_config(
        target, json={"refresh_token": "{extracted.refresh_token}"},
        extract_json={"refresh_token": "refresh_token"},
    )
    new = await AuthHandler().run_refresh_flow(config, original, SCOPE)
    assert json.loads(target.hits[0].body) == {"refresh_token": "rt-1"}
    assert new.metadata["extracted_values"]["refresh_token"] == "rt-2"


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [401, 403, 500])
async def test_failed_step_returns_none(target, status):
    target.refresh_status = status
    original = role()
    assert await AuthHandler().run_refresh_flow(refresh_config(target), original, SCOPE) is None
    assert original.cookies == {"sid": "sid-old"}


@pytest.mark.asyncio
async def test_unreachable_target_returns_none():
    config = {"steps": [{"url": "http://localhost:1/refresh"}], "probe": {"url": "http://localhost:1/me"}}
    assert await AuthHandler().run_refresh_flow(config, role(), SCOPE) is None


@pytest.mark.asyncio
async def test_unchanged_credential_returns_none(target):
    target.refresh_response = "nothing"
    assert await AuthHandler().run_refresh_flow(refresh_config(target), role(), SCOPE) is None
    assert paths(target) == ["/refresh"]


@pytest.mark.asyncio
async def test_new_credential_that_fails_probe_returns_none(target):
    config = refresh_config(target)
    config["probe"] = {"url": f"{target.base}/admin-only"}
    assert await AuthHandler().run_refresh_flow(config, role(), SCOPE) is None


@pytest.mark.asyncio
async def test_public_probe_proves_nothing(target):
    config = refresh_config(target)
    config["probe"] = {"url": f"{target.base}/public"}
    assert await AuthHandler().run_refresh_flow(config, role(), SCOPE) is None
    config["probe"]["body_contains"] = "hello"
    assert await AuthHandler().run_refresh_flow(config, role(), SCOPE) is not None


@pytest.mark.asyncio
@pytest.mark.parametrize("validator", [None, ScopeValidator(config={"scope": {"paths": ["/*"]}})])
async def test_fails_closed_without_scope(target, validator):
    assert await AuthHandler().run_refresh_flow(refresh_config(target), role(), validator) is None
    assert target.hits == []


@pytest.mark.asyncio
@pytest.mark.parametrize("bad", [
    "http://evil.invalid/refresh",
    "http://localhost:1@evil.invalid/refresh",
    "http://evil.invalid\\@localhost/refresh",
    "file:///etc/passwd",
    "/refresh",
])
@pytest.mark.parametrize("where", ["step", "probe"])
async def test_every_url_is_scope_checked_before_anything_is_sent(target, bad, where):
    config = refresh_config(target)
    if where == "step":
        config["steps"].append({"url": bad})
    else:
        config["probe"] = {"url": bad}
    assert await AuthHandler().run_refresh_flow(config, role(), SCOPE) is None
    assert target.hits == []


@pytest.mark.asyncio
async def test_probe_is_required(target):
    config = refresh_config(target)
    del config["probe"]
    assert await AuthHandler().run_refresh_flow(config, role(), SCOPE) is None
    assert target.hits == []


@pytest.mark.asyncio
async def test_tokens_are_not_logged(target, caplog):
    caplog.set_level(logging.DEBUG)
    target.refresh_response = "json"
    original = role(headers={"Authorization": "Bearer secret-old"}, cookies={})
    assert await AuthHandler().run_refresh_flow(refresh_config(target), original, SCOPE)
    target.refresh_status = 500
    await AuthHandler().run_refresh_flow(refresh_config(target), original, SCOPE)
    for secret in ("secret-old", "sid-new", "rt-2"):
        assert secret not in caplog.text


# --- needs_refresh / SessionMonitor -----------------------------------------

def test_403_is_not_expiry():
    handler = AuthHandler()
    assert not handler.needs_refresh(role(metadata={"session_probe_status": 403}))
    assert handler.needs_refresh(role(metadata={"session_probe_status": 401}))
    payload = base64.urlsafe_b64encode(json.dumps({"exp": time.time() - 5}).encode()).decode().rstrip("=")
    assert handler.needs_refresh(role(headers={"Authorization": f"Bearer a.{payload}.c"}))


class Clock:
    now = 1000.0

    def __call__(self):
        return self.now


def monitor_for(app, config=None, clock=None):
    return SessionMonitor(
        config={"refresh": config or refresh_config(app)}, scope_validator=SCOPE,
        clock=clock or Clock(),
    )


@pytest.mark.asyncio
async def test_401_is_consumed_once_when_session_is_alive(target):
    monitor = monitor_for(target)
    current = role(cookies={"sid": "sid-new"})
    monitor.note_response_status(current, 401)
    for _ in range(5):
        await monitor.ensure_fresh(current)
    assert paths(target) == ["/me"]
    assert monitor.refresh_count == 0


@pytest.mark.asyncio
async def test_dead_session_is_refreshed_in_place(target):
    monitor = monitor_for(target)
    current = role()
    cookies = current.cookies
    monitor.note_response_status(current, 401)
    assert await monitor.ensure_fresh(current) is current
    assert cookies == {"sid": "sid-new"} and cookies is current.cookies
    assert monitor.refresh_count == 1
    before = len(target.hits)
    await monitor.ensure_fresh(current, force=True)
    assert len(target.hits) == before


@pytest.mark.asyncio
async def test_failures_are_bounded_and_cooled_down(target):
    target.refresh_status = 500
    clock = Clock()
    config = {**refresh_config(target), "cooldown_seconds": 30, "max_failures": 2}
    monitor = monitor_for(target, config, clock)
    current = role()
    for _ in range(3):
        monitor.note_response_status(current, 401)
        await monitor.ensure_fresh(current)
    assert paths(target).count("/refresh") == 1  # cooldown
    for _ in range(5):
        clock.now += 31
        monitor.note_response_status(current, 401)
        await monitor.ensure_fresh(current)
    assert paths(target).count("/refresh") == 2
    assert monitor.gave_up


@pytest.mark.asyncio
async def test_existing_and_new_http_clients_use_refreshed_session(target):
    monitor = monitor_for(target)
    current = role()
    http = {"auth_headers": current.headers, "auth_cookies": current.cookies, "max_retries": 0}
    http["auth_session"] = monitor.attach(current)
    async with HTTPClient(config=http) as existing:
        # a stale jar cookie would otherwise override the refreshed header
        existing.set_cookies("s", {"sid": "sid-old"})
        assert (await existing.get(f"{target.base}/page", session_id="s")).status_code == 401
        await monitor.ensure_fresh(current)
        assert monitor.refresh_count == 1
        assert (await existing.get(f"{target.base}/page", session_id="s")).status_code == 200
        override = await existing.get(f"{target.base}/page", headers={"Cookie": "sid=other-role"})
        assert override.status_code == 401
        await monitor.ensure_fresh(current, force=True)
        assert monitor.live.saw_unauthorized is False  # caller-supplied credentials do not count
    async with HTTPClient(config=http) as fresh:
        assert (await fresh.get(f"{target.base}/page")).status_code == 200


@pytest.mark.asyncio
async def test_403_on_attack_request_does_not_probe(target):
    monitor = monitor_for(target)
    current = role(cookies={"sid": "sid-new"})
    http = {"auth_cookies": current.cookies, "auth_session": monitor.attach(current), "max_retries": 0}
    async with HTTPClient(config=http) as client:
        assert (await client.get(f"{target.base}/forbidden")).status_code == 403
    await monitor.ensure_fresh(current)
    assert paths(target) == ["/forbidden"]


# --- orchestrator -----------------------------------------------------------

@pytest.mark.asyncio
async def test_attack_phase_refreshes_and_engines_pick_up_the_new_session(target):
    from siorf.controller.models import ScanJob, ScanState
    from siorf.controller.orchestrator import Orchestrator
    from siorf.core.models import Endpoint

    orchestrator = Orchestrator({
        "http": {"max_retries": 0}, "binary_analysis": {"enabled": False},
        "rulepacks": {"auto_sync": False},
    })
    for name in ("_persist_and_broadcast_progress", "_record_event", "_maybe_sync_feed_intel", "_maybe_sync_exploitdb"):
        setattr(orchestrator, name, AsyncMock())
    orchestrator.compliance = None
    orchestrator.resource_manager.can_execute = lambda priority=0.5: (True, "ok")
    job = ScanJob(
        job_id="scan_refresh", target=target.base, state=ScanState.RUNNING,
        created_at=time.time(), updated_at=time.time(),
        config={
            "scope": {"domains": ["localhost"]},
            "auth": {"refresh": refresh_config(target)},
            "attack": {"max_yaml_tests": 0, "exploitdb_guided_testing": False, "continuous_queue_enabled": False},
            "enable_graphql_scan": False, "enable_websocket_scan": False, "enable_ssl_tls_scan": False,
        },
    )
    job.auth_role = role()
    job.progress.setdefault("attack", {})
    endpoints = [Endpoint(url=f"{target.base}/page{i}", method="GET", parameters=["q"]) for i in (1, 2)]

    await orchestrator._run_attacks(
        job, SimpleNamespace(session_id="s"), {"surface_model": SimpleNamespace(endpoints=endpoints)}
    )

    assert job.auth_role.cookies == {"sid": "sid-new"}
    assert paths(target).count("/refresh") == 1
    refreshed_at = paths(target).index("/refresh")
    # engines were built before the refresh; their later requests carry the new cookie
    later = [h for h in target.hits[refreshed_at:] if h.path.startswith("/page")]
    # (BaselineCollector's own client is anonymous both before and after.)
    with_cookie = [h.cookies["sid"] for h in later if "sid" in h.cookies]
    assert with_cookie and set(with_cookie) == {"sid-new"}



def _orchestrator():
    from siorf.controller.orchestrator import Orchestrator

    orchestrator = Orchestrator.__new__(Orchestrator)
    orchestrator.logger = logging.getLogger("test")
    events = []

    async def record(job_id, level, message):
        events.append((level, message))

    orchestrator._record_event = record
    return orchestrator, events


@pytest.mark.asyncio
async def test_orchestrator_builds_monitor_only_with_scope(target):
    orchestrator, events = _orchestrator()
    job = SimpleNamespace(job_id="j", stats={}, config={"auth": {"refresh": refresh_config(target)}})
    assert await orchestrator._build_session_monitor(job, role(), {}) is None
    assert events and "scope" in events[0][1]

    job.config["scope"] = {"domains": ["localhost"]}
    job.auth_role = role()
    monitor = await orchestrator._build_session_monitor(job, job.auth_role, {})
    monitor.attach(job.auth_role).saw_unauthorized = True
    await orchestrator._keep_session_fresh(job, monitor)
    assert job.auth_role.cookies == {"sid": "sid-new"}
    assert job.stats["auth_session"]["refresh"]["refreshed"] == 1
    assert "sid-new" not in json.dumps(job.stats)


@pytest.mark.asyncio
async def test_orchestrator_without_refresh_config_has_no_monitor():
    orchestrator, events = _orchestrator()
    job = SimpleNamespace(job_id="j", stats={}, config={"auth": {"steps": []}})
    assert await orchestrator._build_session_monitor(job, role(), {}) is None
    assert events == []
