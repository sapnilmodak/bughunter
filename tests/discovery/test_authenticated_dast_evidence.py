from types import SimpleNamespace

from siorf.discovery.authenticated_dast import (
    build_authenticated_dast_export,
    build_login_replay_bundle,
    build_role_diff_evidence,
)


class FakeResponse:
    status_code = 200
    headers = {"Authorization": "Bearer secret", "Content-Type": "application/json"}
    body = b'{"id":1,"role":"admin"}'
    elapsed_time = 0.12


def test_login_replay_bundle_exports_redacted_session_metadata():
    bundle = build_login_replay_bundle(
        role_name="admin",
        login_profile={
            "login_url": "https://app.example.test/login",
            "username_selector": "input[name=email]",
            "password_selector": "input[type=password]",
            "submit_selector": "button[type=submit]",
            "success_indicator": "text=Dashboard",
            "password": "should-not-export",
        },
        session_replay={
            "steps": [
                {"action": "goto", "url": "https://app.example.test/login"},
                {"action": "fill", "selector": "input[type=password]", "value_ref": "password"},
            ]
        },
        crawl_coverage={
            "pages_crawled": 4,
            "csrf_token_field_count": 2,
            "session_expiry_detected": False,
            "crawl_graph": {"nodes": [{"url": "https://app.example.test"}], "edges": []},
        },
    )

    assert bundle["bundle_type"] == "authenticated-dast-session-replay"
    assert bundle["redaction_applied"] is True
    assert bundle["stores_secret_values"] is False
    assert "password" not in bundle["login_profile"]
    assert bundle["coverage"]["pages_crawled"] == 4
    assert bundle["coverage"]["csrf_token_field_count"] == 2


def test_role_diff_evidence_redacts_headers_and_includes_replay_steps():
    comparison = SimpleNamespace(
        status_pair="200/200",
        diff_score=0.02,
        confidence=0.98,
        reason="Low-priv response too similar to high-priv",
    )

    evidence = build_role_diff_evidence(
        endpoint="https://app.example.test/api/admin/1",
        method="GET",
        low_role="viewer",
        high_role="admin",
        comparison=comparison,
        low_response=FakeResponse(),
        high_response=FakeResponse(),
    )

    assert evidence["proof_type"] == "role_diff_replay"
    assert evidence["validation_level"] == "active-safe"
    assert evidence["low_role"] == "viewer"
    assert evidence["high_role"] == "admin"
    assert evidence["low_role_response"]["headers"]["Authorization"] == "[REDACTED]"
    assert evidence["replay_steps"][0]["step"] == "request-as-low-role"


def test_authenticated_dast_export_wraps_role_sessions_and_role_diff_evidence():
    export = build_authenticated_dast_export(
        scan_id="scan-1",
        target="https://app.example.test",
        role_bundles=[{"role": "viewer"}],
        role_diff_evidence=[{"proof_type": "role_diff_replay"}],
    )

    assert export["bundle_type"] == "authenticated-dast-replay-export"
    assert export["scan_id"] == "scan-1"
    assert export["role_sessions"][0]["role"] == "viewer"
    assert export["role_diff_evidence"][0]["proof_type"] == "role_diff_replay"
