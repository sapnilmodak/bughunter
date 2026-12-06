"""Tests for security workbench modules (exploit mapper, attack graph, secret probe host rules)."""

import pytest

from siorf.exploit_engine.mapper import ExploitMapper, map_findings_to_exploits
from siorf.attack_graph.graph_builder import build_attack_graph
from siorf.secret_probe.validator import _host_allowed, redact_secret


def test_exploit_mapper_webview():
    mapper = ExploitMapper()
    f = {
        "vulnerability": "WebView JS Bridge",
        "endpoint": "https://example.com/x",
        "description": "addJavascriptInterface exposed",
    }
    mat = mapper.materialize(f, "scan:0")
    assert mat["template_key"] == "webview_js_bridge"
    assert mat["poc_type"] == "javascript_bridge"
    assert "javascript:" in mat["payload"]
    assert mat["payload_complete"] is False
    assert "bridge_name" in mat["unresolved_template_vars"]


def test_exploit_mapper_webview_with_bridge_complete():
    mapper = ExploitMapper()
    f = {
        "vulnerability": "WebView JS Bridge",
        "evidence": {"js_bridge": "AndroidBridge"},
    }
    mat = mapper.materialize(f, "scan:1")
    assert mat["template_key"] == "webview_js_bridge"
    assert mat["payload_complete"] is True
    assert "AndroidBridge" in mat["payload"]
    assert mat["unresolved_template_vars"] == []


def test_exploit_mapper_exported_activity_requires_package():
    mapper = ExploitMapper()
    f = {"vulnerability": "exported activity", "description": "android:exported true"}
    mat = mapper.materialize(f, "scan:2")
    assert mat["template_key"] == "exported_activity"
    assert mat["payload_complete"] is False
    assert "package" in mat["unresolved_template_vars"]
    assert "activity" in mat["unresolved_template_vars"]


def test_map_findings_to_exploits_bundle():
    findings = [
        {"vulnerability": "idor", "endpoint": "https://a.com/api?id=1"},
    ]
    bundle = map_findings_to_exploits(findings, "s1")
    assert bundle["scan_id"] == "s1"
    assert bundle["count"] == 1
    assert bundle["exploits"][0]["finding_ref"] == "s1:0"


def test_attack_graph_shared_endpoint_edge():
    findings = [
        {"vulnerability": "xss", "endpoint": "https://x.com/a"},
        {"vulnerability": "csrf", "endpoint": "https://x.com/a"},
    ]
    g = build_attack_graph("scan1", findings)
    assert len(g["nodes"]) == 2
    assert any(e["kind"] == "shared_endpoint" for e in g["edges"])


def test_redact_secret():
    assert redact_secret("sk_liv\x65_abcdef123456") == "***3456"


def test_secret_probe_host_allowlist_monkeypatch(monkeypatch):
    monkeypatch.setenv("SIORF_SECRET_PROBE_HOSTS", "api.example.com")
    assert _host_allowed("api.example.com") is True
    assert _host_allowed("evil.com") is False


@pytest.mark.asyncio
async def test_validate_finding_replay_skips_non_http():
    from siorf.finding_validation.engine import validate_finding

    r = await validate_finding({"vulnerability": "x", "endpoint": "/relative"})
    assert r["status"] in ("VERIFIED", "NOT_VERIFIED")
    assert r["replay"]["attempted"] is False


def test_find_numeric_id_param():
    from siorf.api_fuzzer import fuzz_engine as fe

    assert fe._find_numeric_id_param({"id": "123"}) == ("id", 123)
    assert fe._find_numeric_id_param({"user_id": "5"}) == ("user_id", 5)
    assert fe._find_numeric_id_param({"q": "x"}) is None


@pytest.mark.asyncio
async def test_workbench_pipeline_skip_report():
    from siorf.workbench_pipeline import run_workbench_pipeline

    r = await run_workbench_pipeline("sid", [], {}, include_report=False)
    assert r["report"] is None
    rep_stages = [s for s in r["stages"] if s["name"] == "report_generator"]
    assert len(rep_stages) == 1
    assert rep_stages[0]["status"] == "skipped"


def test_extract_credential_hints_bearer_tail():
    from siorf.secret_probe.finding_bridge import extract_credential_hints

    h = extract_credential_hints(
        {"description": 'Use Bearer abcdefghijklmnopqrstuvwxyz0123456789 token'}
    )
    assert h.get("detected_kind") == "bearer"
    assert h.get("redacted_tail")


def test_connector_registry_count():
    from siorf.integrations.connectors_registry import CONNECTOR_REGISTRY

    assert len(CONNECTOR_REGISTRY) == 74


def test_flatten_evidence_list():
    from siorf.secret_probe.finding_bridge import extract_credential_hints

    h = extract_credential_hints(
        {
            "description": "token in evidence",
            "evidence": ["prefix Bearer abcdefghijklmnopqrstuvwxyz0123456789 suffix"],
        }
    )
    assert h.get("detected_kind") == "bearer"


def test_find_uuid_param():
    from siorf.api_fuzzer import fuzz_engine as fe

    u = "550e8400-e29b-41d4-a716-446655440000"
    assert fe._find_uuid_param({"rid": u}) == ("rid", u)
    assert fe._find_uuid_param({"id": "123"}) is None


def test_find_json_id_key():
    from siorf.api_fuzzer import fuzz_engine as fe

    assert fe._find_json_id_key({"userId": "42"}) == ("userId", 42)
    assert fe._find_json_id_key({"foo": "bar"}) is None
