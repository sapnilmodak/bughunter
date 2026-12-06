"""Scan profiles are honoured end to end: passive sends no attack traffic, active-safe stays bounded
and read-only, authenticated never degrades to anonymous, and unknown names are refused."""
import asyncio
import time
from unittest.mock import AsyncMock
from urllib.parse import parse_qsl

import pytest
from aiohttp import web

from siorf.api.services.scan_service import ScanService
from siorf.controller.models import ScanJob, ScanState
from siorf.controller.orchestrator import Orchestrator
from siorf.controller.scan_profiles import ACTIVE_SAFE_CAPS, SCAN_PROFILES, apply_profile_gates
from siorf.utils.http_client import HTTPClient, ReadOnlyViolation, read_only_http


def _build(config):
    return ScanService(orchestrator=None)._build_scan_config(config)


@pytest.mark.parametrize("config", [{"profile": "stealth"}, {"attack": {"profile": "everything"}}])
def test_unknown_profile_is_rejected_not_upgraded(config):
    with pytest.raises(ValueError, match="Unknown scan profile"):
        _build(config)


@pytest.mark.parametrize("name", [n for n in SCAN_PROFILES if n != "authenticated"])
def test_every_known_profile_keeps_its_name(name):
    built = _build({"profile": name, "scan_profile": {"active_testing": True, "deep": True}})
    assert built["profile"] == name
    assert built["scan_profile"] == SCAN_PROFILES[name]  # caller-supplied flags are overwritten


@pytest.mark.parametrize("name", ["passive", "active-safe"])
def test_restricted_profiles_cannot_be_widened_by_overrides(name):
    built = _build({
        "profile": name,
        "deep_scan": True,
        "recon_chained": True,
        "attack": {"max_endpoints": None, "max_parameters": 999, "max_yaml_tests": 5,
                   "run_unmatched_yaml_tests": True, "continuous_queue_enabled": True},
        "discovery": {"pre_scan_recon": True, "directory_bruteforce": True},
        "exploitation": {"deep_exploitation_enabled": True},
        "race_condition": {"enabled": True},
    })
    attack = built["attack"]
    assert attack["max_endpoints"] == ACTIVE_SAFE_CAPS["max_endpoints"]
    assert attack["max_parameters"] == ACTIVE_SAFE_CAPS["max_parameters"]
    assert attack["max_yaml_tests"] == 5  # lowering is allowed
    assert not attack["run_unmatched_yaml_tests"] and not attack["continuous_queue_enabled"]
    assert not built["discovery"]["pre_scan_recon"] and not built["discovery"]["directory_bruteforce"]
    assert not built["exploitation"]["deep_exploitation_enabled"]
    assert built["race_condition"] == {"enabled": False}
    assert not built["deep_scan"] and "recon_chained" not in built


def test_passive_refuses_login_settings_and_authenticated_requires_them():
    with pytest.raises(ValueError, match="passive"):
        _build({"profile": "passive", "auth": {"steps": [{"url": "https://t.test/login"}]}})
    for auth in (None, {}, {"headers": {"Authorization": "x"}}, {"mode": "browser"}):
        with pytest.raises(ValueError, match="authenticated profile requires"):
            _build({"profile": "authenticated", "auth": auth})
    built = _build({"profile": "authenticated", "auth": {"steps": [{"url": "https://t.test/login"}]}})
    assert built["auth"]["require_success"] is True
    assert built["attack"]["max_endpoints"] == 60 and "deep_scan" not in built


@pytest.mark.asyncio
async def test_read_only_context_blocks_state_changing_methods():
    client = HTTPClient(config={})
    with read_only_http(True):
        for call in (client.post, client.put, client.patch, client.delete):
            with pytest.raises(ReadOnlyViolation):
                await call("http://192.0.2.1/x")
    await client.close()


# ---- the real pipeline against a local server that records every request -------------------------

HOME = (
    '<html><body><a href="/search?q=shoes">s</a>'
    '<form action="/submit" method="post"><input name="comment"></form></body></html>'
)


async def _run_pipeline(config, monkeypatch):
    seen = []

    async def handler(request):
        seen.append((request.method, request.path, request.query_string, await request.text()))
        return web.Response(text=HOME, content_type="text/html")

    app = web.Application()
    app.router.add_route("*", "/{tail:.*}", handler)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    port = site._server.sockets[0].getsockname()[1]
    monkeypatch.setenv("SCAN_LOCALHOST_HOST", "127.0.0.1")

    orch = Orchestrator({"binary_analysis": {"enabled": False}})
    orch.storage = AsyncMock()
    orch.storage.get_one.return_value = None
    orch._storage_ready = True
    orch._persist_job = AsyncMock()
    orch._record_event = AsyncMock()
    orch._broadcast_scan_update = AsyncMock()
    orch.plugin_manager = None
    job = ScanJob(
        job_id=f"scan_profile_{time.time_ns()}", target=f"http://127.0.0.1:{port}/", state=ScanState.RUNNING,
        config={**config, "depth": 2, "ml": {"enabled": False}}, created_at=time.time(), updated_at=time.time(),
    )
    job.config.setdefault("discovery", {})["browser_crawl_enabled"] = False
    await orch.worker_pool.start()
    try:
        await asyncio.wait_for(orch.coordinate_modules(job), timeout=240)
    finally:
        await orch.worker_pool.shutdown(wait=False)
        await runner.cleanup()
    return job, seen


@pytest.mark.asyncio
async def test_passive_pipeline_only_observes(monkeypatch):
    # No scan_profile flags: a job that bypassed ScanService must still be held to its profile.
    job, seen = await _run_pipeline({"profile": "passive"}, monkeypatch)
    assert job.state == ScanState.COMPLETED
    assert seen, "discovery should have fetched the target"
    assert {method for method, *_ in seen} == {"GET"}
    assert {path for _, path, _, _ in seen} <= {"/", "/search", "/submit"}
    assert {query for _, _, query, _ in seen} <= {"", "q=shoes"}
    assert job.progress["attack"]["status"] == "skipped"
    assert job.progress["exploitation"]["status"] == "skipped"
    assert job.stats["tests_executed"] == 0


@pytest.mark.asyncio
async def test_active_safe_pipeline_tests_but_never_writes(monkeypatch):
    job, seen = await _run_pipeline({"profile": "active-safe", "attack": {"max_yaml_tests": 10}}, monkeypatch)
    assert job.state == ScanState.COMPLETED
    assert job.stats["tests_executed"] > 0
    writes = [(m, p, body) for m, p, _, body in seen if m not in {"GET", "HEAD", "OPTIONS"}]
    # The only POST allowed is discovery's read-only GraphQL detection query.
    assert all(m == "POST" and "__" in body for m, p, body in writes), writes[:5]
    assert not [1 for m, p, _ in writes if p == "/submit"]
    assert any(value for _, _, query, _ in seen for _, value in parse_qsl(query) if value != "shoes")


@pytest.mark.asyncio
async def test_balanced_pipeline_does_write_so_the_checks_above_are_meaningful(monkeypatch):
    job, seen = await _run_pipeline(
        {"profile": "balanced", "attack": {"max_endpoints": 6, "max_parameters": 2, "max_yaml_tests": 2}}, monkeypatch
    )
    assert any(m == "POST" and p == "/submit" for m, p, *_ in seen)


@pytest.mark.asyncio
async def test_authenticated_job_without_a_session_fails_instead_of_scanning(monkeypatch):
    with pytest.raises(RuntimeError, match="refusing to scan unauthenticated"):
        await _run_pipeline({"profile": "authenticated"}, monkeypatch)


@pytest.mark.asyncio
async def test_unknown_profile_job_fails_without_sending_anything(monkeypatch):
    with pytest.raises(ValueError, match="Unknown scan profile"):
        await _run_pipeline({"profile": "turbo"}, monkeypatch)


def test_gates_leave_unprofiled_jobs_alone():
    config = {"attack": {"max_endpoints": 900}}
    assert apply_profile_gates(config) is None
    assert config == {"attack": {"max_endpoints": 900}}
