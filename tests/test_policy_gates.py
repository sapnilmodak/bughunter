"""Gates added around runs: scanner modules that reach the network, scheduled module runs, scan resume and comment ids."""
import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest
from fastapi import HTTPException

from siorf.api.routers import comments, scans
from siorf.api.services.schedule_service import ScheduleDenied, ScheduleService
from siorf.scanner_modules import access
from siorf.scanner_modules.catalog import SCANNER_MODULES

CATALOG = {m["module_id"] for m in SCANNER_MODULES}
SPECIAL = {"semantic-sast", "jwt-oauth-oidc", "kubernetes-runtime", "docker-runtime", "container-image-scan", "auth-attack-jwt-oauth-saml"}


class Targets:
    """Authorized Targets table with one host and one network."""

    async def fetchall(self, query, params=()):
        return [{"target_id": t, "target": t, "engagement_name": "e", "added_by": "a", "added_at": 0.0} for t in ("allowed.example", "10.0.1.0/24")]


def check(module_id, target, config=None):
    asyncio.run(access.check_run_access(Targets(), {"user_id": "u", "role": "operator"}, module_id, target, config or {}))


def denied(module_id, target, config=None):
    with pytest.raises(access.ScannerAccessDenied) as caught:
        check(module_id, target, config)
    return caught.value.status_code


def test_gate_tables_name_real_modules():
    assert access.OFFLINE_MODULES <= CATALOG and set(access._PRIMARY_KEYS) <= CATALOG and access._SPECIAL_MODULES <= CATALOG


@pytest.mark.parametrize("module_id", sorted(CATALOG - access.OFFLINE_MODULES - SPECIAL))
def test_every_network_module_needs_an_authorized_target(module_id):
    assert denied(module_id, "other.example") == 403
    check(module_id, "allowed.example")


@pytest.mark.parametrize("module_id", sorted(access.OFFLINE_MODULES))
def test_offline_modules_stay_ungated(module_id):
    check(module_id, "no-such-file-or-host", {"domain": "other.example"})


@pytest.mark.parametrize("module_id, target, config", [
    ("ssrf-deep", "other.example", {"target_url": "https://allowed.example"}),             # handler ignores target_url
    ("nuclei-native-templates", "other.example", {"target_url": "https://allowed.example"}),
    ("tls-crypto", "allowed.example", {"target_host": "other.example"}),
    ("port-scan", "allowed.example", {"target_host": "10.0.2.7"}),
    ("dns-security", "allowed.example", {"domain": "other.example"}),
    ("security-headers", "allowed.example", {"target_url": "https://other.example"}),
    ("session-management", "allowed.example", {"login_url": "https://other.example/login"}),
    ("business-logic", "allowed.example", {"endpoints": ["https://allowed.example/a", "https://other.example/b"]}),
    ("authz-write-diff", "allowed.example", {"endpoints": [{"url": "https://other.example/b"}]}),
    ("business-logic-abuse", "allowed.example", {"workflow_steps": ["https://other.example/1"]}),
    ("api-security", "allowed.example", {"spec_content": '{"servers":[{"url":"https://other.example"}],"paths":{"/a":{}}}'}),
    ("jwt-oauth-oidc", "a.b.c", {"issuer_url": "https://other.example"}),
    ("auth-attack-jwt-oauth-saml", "other.example", {"sample_token": "a.b.c"}),
    ("auth-attack-jwt-oauth-saml", "allowed.example", {"authorize_url": "https://other.example/authorize"}),
    ("docker-runtime", "allowed.example", {"docker_host": "tcp://other.example:2375"}),
    ("container-image-scan", "other.example/app:1", {}),
    ("object-storage-exposure", "someone-elses-bucket", {}),
    ("semantic-sast", "x.zip", {"ruleset": "https://other.example/rules.yaml"}),
    ("xxe-injection", "allowed.example", {"interactsh": {"server_url": "https://other.example"}}),
    ("nuclei-native-templates", "allowed.example", {"http": {"proxy": "http://other.example:8080"}}),
    ("kubernetes-runtime", "x", {"in_cluster": True}),
])
def test_every_destination_in_the_config_is_checked(module_id, target, config):
    assert denied(module_id, target, config) == 403


def test_allowed_destinations_and_payload_fields_pass():
    check("port-scan", "10.0.1.7")
    check("credentialed-infrastructure", "10.0.1.0/25")
    check("jwt-oauth-oidc", "a.b.c")
    # The server's own Docker daemon is administrator-only; operators are refused.
    assert denied("docker-runtime", "x", {"docker_host": "unix:///var/run/docker.sock"}) == 403
    check("container-image-scan", "nginx:latest")
    check("business-logic-abuse", "allowed.example", {"request_template": {"url": "https://other.example"}, "workflow_steps": ["/step1"]})
    assert denied("port-scan", "10.0.0.0/16") == 403
    assert denied("object-storage-exposure", "other.example/#") == 400


def test_kubeconfig_servers_are_checked_and_unverifiable_files_refused(tmp_path, monkeypatch):
    monkeypatch.setenv("SIORF_SCANNER_ARTIFACT_ROOTS", str(tmp_path))
    path = tmp_path / "kube.yaml"

    def write(server, user="token: t"):
        path.write_text(f"clusters:\n- name: c\n  cluster:\n    server: {server}\nusers:\n- name: u\n  user:\n    {user}\n")
        return {"kubeconfig_path": str(path)}

    check("kubernetes-runtime", "x", write("https://allowed.example:6443"))
    assert denied("kubernetes-runtime", "x", write("https://other.example:6443")) == 403
    assert denied("kubernetes-runtime", "x", write("https://allowed.example", "exec: {command: sh}")) == 400
    path.write_text("not: a kubeconfig\n")
    assert denied("kubernetes-runtime", "x", {"kubeconfig_path": str(path)}) == 400


def test_fetched_api_specification_cannot_move_the_probes(monkeypatch):
    from siorf.scanner_modules import ScannerModuleEngine, get_scanner_module, p0_handlers

    engine, probed = ScannerModuleEngine(), []

    async def fetch(url):
        return {"openapi": "3.0.0", "servers": [{"url": "https://other.example"}], "paths": {"/a": {"get": {}}}}

    async def probes(target, config, endpoints):
        probed.extend(e.url for e in endpoints)
        return {"findings": []}

    monkeypatch.setattr(engine, "_fetch_structured_url", fetch)
    monkeypatch.setattr(p0_handlers, "run_live_api_probes", probes)
    asyncio.run(engine._scan_api_security(get_scanner_module("api-security"), "https://allowed.example", {}))
    assert probed == ["https://allowed.example"]


class _Users:
    async def fetchone(self, sql, params=()):
        return {"role": "operator", "active": 1} if "FROM users" in sql else {"x": 1}

    fetchall = Targets.fetchall


def _dispatch(config):
    service, gate = ScheduleService(), AsyncMock(return_value={})
    governance = SimpleNamespace(authorize_execution=gate)

    async def go():
        with patch("siorf.api.dependencies.get_database", AsyncMock(return_value=_Users())), \
                patch("siorf.campaigns.service.service_for", lambda db: governance):
            await service._authorize_schedule("scanner_module", config, "u1")

    asyncio.run(go())
    return gate


def test_scheduled_module_runs_use_the_same_gates(monkeypatch):
    monkeypatch.setenv("CAMPAIGN_REQUIRED_FOR_SCANS", "true")
    _dispatch({"module_id": "mobile-app-security", "target": "app.apk"}).assert_not_called()
    scoped = {"workspace_id": "w", "campaign_id": "c", "module_id": "tls-crypto", "target": "ignored.example",
              "config": {"target_host": "allowed.example"}}
    gate = _dispatch(scoped)
    assert gate.await_args.args[3] == "allowed.example" and gate.await_args.kwargs["engine"] == "schedule:scanner_module"
    with pytest.raises(ScheduleDenied, match="Authorized Targets"):
        _dispatch({**scoped, "config": {}})
    with pytest.raises(ScheduleDenied, match="campaign_id"):
        _dispatch({"module_id": "tls-crypto", "target": "allowed.example"})


def _resume(monkeypatch, config, gate=None):
    service = SimpleNamespace(
        get_scan=AsyncMock(return_value=SimpleNamespace(target="https://allowed.example", config=config)),
        resume_scan=AsyncMock(),
    )
    monkeypatch.setattr(scans, "scan_service", service)
    if gate:
        monkeypatch.setattr(scans, "enforce_campaign_gate", gate)
    return service, lambda: asyncio.run(scans.resume_scan("s1", {"user_id": "u"}, object()))


def test_resume_passes_the_campaign_gate(monkeypatch):
    gate = AsyncMock(side_effect=HTTPException(403, "campaign suspended"))
    service, call = _resume(monkeypatch, {"_workspace_id": "w", "campaign_id": "c"}, gate)
    with pytest.raises(HTTPException) as caught:
        call()
    assert caught.value.status_code == 403
    assert gate.await_args.args[2:] == ("w", "c", "https://allowed.example", "scan")
    service.resume_scan.assert_not_called()


def test_resume_without_a_required_campaign_is_refused_and_otherwise_unchanged(monkeypatch):
    monkeypatch.setenv("CAMPAIGN_REQUIRED_FOR_SCANS", "true")
    service, call = _resume(monkeypatch, {})
    with pytest.raises(HTTPException) as caught:
        call()
    assert caught.value.status_code == 422
    service.resume_scan.assert_not_called()
    monkeypatch.delenv("CAMPAIGN_REQUIRED_FOR_SCANS")
    call()
    service.resume_scan.assert_awaited_once()


def test_two_comments_in_the_same_second_get_different_ids(monkeypatch):
    db = SimpleNamespace(execute=AsyncMock(), get_user=AsyncMock(return_value={"username": "u"}))
    monkeypatch.setattr(comments, "shared_database", lambda: db)
    monkeypatch.setattr(comments, "log_activity", AsyncMock())
    monkeypatch.setattr(comments, "_require_finding_access", AsyncMock())
    monkeypatch.setattr(comments.time, "time", lambda: 1000.0)
    body = comments.CommentCreate(content="x")
    ids = {asyncio.run(comments.create_comment("s_0", body, {"user_id": "u"})).comment_id for _ in range(2)}
    assert len(ids) == 2
