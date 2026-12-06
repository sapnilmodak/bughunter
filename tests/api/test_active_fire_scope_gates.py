"""Scope / SSRF gates added to the finding-validation engine and the manual
tools after the active-fire audit.

Covers, without any real network I/O:
  * the finding-validation engine never replays at a host the injected
    authorizer refuses, and fails closed when the authorizer errors;
  * workbench._target_authorizer is a fail-closed boolean form of the
    authorized_targets check;
  * the Intruder/Repeater manual tools refuse an unauthorized / non-http target
    before issuing any request, and the Intruder target is extracted from the
    request template exactly as the executor parses it.
"""
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from fastapi import HTTPException

from siorf.api.routers import tools, workbench
from siorf.finding_validation.engine import validate_finding, validate_scan_findings


# --------------------------------------------------------------- engine gate
@pytest.mark.asyncio
async def test_engine_skips_replay_for_unauthorized_target():
    async def deny(_url):
        return False

    finding = {"endpoint": "http://169.254.169.254/latest/meta-data/", "method": "GET"}
    row = await validate_finding(finding, authorizer=deny)
    assert row["replay"]["attempted"] is False
    assert row["replay"].get("skipped") == "target_not_authorized"
    assert row["status"] == "NOT_VERIFIED"


@pytest.mark.asyncio
async def test_engine_fails_closed_when_authorizer_errors():
    async def boom(_url):
        raise RuntimeError("resolver down")

    finding = {"endpoint": "http://whatever.example/", "method": "GET"}
    row = await validate_finding(finding, authorizer=boom)
    assert row["replay"]["attempted"] is False


@pytest.mark.asyncio
async def test_engine_scan_level_threads_authorizer():
    seen = []

    async def record(url):
        seen.append(url)
        return False

    findings = [
        {"endpoint": "http://a.example/", "method": "GET"},
        {"endpoint": "http://b.example/", "method": "GET"},
    ]
    rows = await validate_scan_findings(findings, authorizer=record)
    assert seen == ["http://a.example/", "http://b.example/"]
    assert all(r["replay"]["attempted"] is False for r in rows)


# ------------------------------------------------------- workbench authorizer
class _FakeRepo:
    def __init__(self, storage):
        pass

    async def is_authorized(self, url):
        return ("allowed.example.com" in url), None


@pytest.fixture
def _patch_workbench(monkeypatch):
    monkeypatch.setattr(
        workbench,
        "scan_service",
        SimpleNamespace(orchestrator=SimpleNamespace(_ensure_storage=AsyncMock(), storage=SimpleNamespace())),
    )
    monkeypatch.setattr(
        "siorf.storage.authorized_targets_repository.AuthorizedTargetsRepository", _FakeRepo
    )


@pytest.mark.asyncio
async def test_workbench_target_authorizer_is_boolean_and_fails_closed(_patch_workbench, monkeypatch):
    assert await workbench._target_authorizer("http://allowed.example.com/x") is True
    assert await workbench._target_authorizer("http://internal.evil/x") is False
    # Non-http and missing service both fail closed (False, never True).
    assert await workbench._target_authorizer("ftp://allowed.example.com") is False
    monkeypatch.setattr(workbench, "scan_service", None)
    assert await workbench._target_authorizer("http://allowed.example.com/x") is False


# ------------------------------------------------------------- manual tools
@pytest.fixture
def _patch_tools(monkeypatch):
    monkeypatch.setattr("siorf.api.dependencies.get_database", AsyncMock(return_value=SimpleNamespace()))
    monkeypatch.setattr(
        "siorf.storage.authorized_targets_repository.AuthorizedTargetsRepository", _FakeRepo
    )


def test_intruder_target_url_extraction():
    tmpl = "GET http://allowed.example.com/api?q=§x§ HTTP/1.1\nHost: allowed.example.com\n"
    assert tools._intruder_target_url(tmpl) == "http://allowed.example.com/api?q=§x§"
    assert tools._intruder_target_url("") == ""
    assert tools._intruder_target_url("garbage") == ""


@pytest.mark.asyncio
async def test_tools_require_authorized_target(_patch_tools):
    await tools._require_authorized_target("http://allowed.example.com/x")  # no raise
    with pytest.raises(HTTPException) as exc:
        await tools._require_authorized_target("http://internal.evil/x")
    assert exc.value.status_code == 403
    with pytest.raises(HTTPException) as exc2:
        await tools._require_authorized_target("not-a-url")
    assert exc2.value.status_code == 400


@pytest.mark.asyncio
async def test_repeater_rejects_unauthorized_url(_patch_tools, monkeypatch):
    monkeypatch.setattr(tools, "_repeater", SimpleNamespace(send_request=AsyncMock()))
    req = tools.RepeaterRequest(method="GET", url="http://internal.evil/admin")
    with pytest.raises(HTTPException) as exc:
        await tools.send_request(req, current_user={"user_id": "u1", "role": "operator"})
    assert exc.value.status_code == 403
    tools._repeater.send_request.assert_not_awaited()


@pytest.mark.asyncio
async def test_intruder_rejects_unauthorized_template(_patch_tools, monkeypatch):
    monkeypatch.setattr(tools, "_intruder", SimpleNamespace(create_attack=AsyncMock()))
    attack = tools.AttackCreate(request_template="POST http://internal.evil/ HTTP/1.1\nHost: internal.evil\n")
    with pytest.raises(HTTPException) as exc:
        await tools.create_attack(attack, current_user={"user_id": "u1", "role": "operator"})
    assert exc.value.status_code == 403
    tools._intruder.create_attack.assert_not_called()
