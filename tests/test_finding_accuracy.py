"""Findings must not claim more than the scanner observed."""

import json

import pytest

from siorf.api.routers.findings import _finding_response_kwargs, _has_automated_evidence
from siorf.api.services.exploit_intel_service import ExploitIntelService
from siorf.controller.orchestrator import Orchestrator
from siorf.exploitation.poc_builder import PoCBuilder
from siorf.finding_validation.proof import build_proof, build_replay_bundle
from siorf.finding_validation.scanner_evidence import with_scanner_evidence
from siorf.finding_validation.transport_evidence import capture_http_observation
from siorf.utils.http_client import HTTPResponse

FAILED_CHECK = {
    "vulnerability": "TLS connection failed", "endpoint": "host", "confidence": 0.9, "severity": "info",
    "evidence": {"error": "connection refused", "attack_proof": {"generated_at": 1000.0}},
}


def test_a_check_that_never_ran_is_not_validated():
    assert build_proof(FAILED_CHECK)["status"] == "informational"


def test_a_confident_observation_keeps_its_status():
    finding = {"vulnerability": "HSTS is missing", "endpoint": "http://t", "confidence": 0.9, "evidence": {"header": "x"}}
    assert build_proof(finding)["status"] == "validated"


def test_detection_time_comes_from_the_scanner_record():
    response = _finding_response_kwargs("scan_1", 0, FAILED_CHECK)
    assert response["created_at"] == response["updated_at"] == 1000.0


def test_zero_cvss_keeps_the_scanner_severity():
    class _Self:
        config: dict = {}

        class logger:
            @staticmethod
            def debug(*_args):
                pass

    findings = Orchestrator._enrich_findings_with_cvss(
        _Self(), [{"vulnerability": "x", "endpoint": "http://t", "severity": level} for level in ("info", "low", "medium")]
    )
    assert [f["severity"] for f in findings[:2]] == ["info", "low"]
    assert "cvss" not in findings[0] and "cvss" not in findings[1]
    assert findings[2]["cvss"]["base_score"] > 0


def test_header_findings_are_recognised_as_configuration_findings():
    is_config = ExploitIntelService._is_configuration_finding
    assert is_config({"vulnerability": "security_misconfiguration"})
    assert is_config({"vulnerability": "Content-Security-Policy is missing"})
    assert not is_config({"vulnerability": "sql_injection"})


def test_reproduction_steps_are_numbered_without_gaps():
    steps = PoCBuilder().build({"vulnerability": "x", "endpoint": "http://t", "method": "POST"}).steps
    assert [s.split(".")[0] for s in steps] == ["1", "2", "3"]


HTTP_ENDPOINT = "http://app.example.test:8080/"


def test_url_only_transport_finding_uses_its_own_assessment_and_export():
    finding = {
        "vulnerability": "insecure_transport", "endpoint": HTTP_ENDPOINT, "confidence": 0.99,
        "evidence": {"issue": "no_tls", "exploitdb_guided_verification": {"hint": "sql_error"}},
        "proof": {"finding_id": "stale_id", "redacted_response": {"status_code": 200}},
    }
    detail = _finding_response_kwargs("scan_test", 4, finding)
    proof = detail["proof"]
    bundle = build_replay_bundle(finding, scan_id="scan_test", index=4)

    assert proof["finding_id"] == bundle["finding_id"] == detail["finding_id"] == "scan_test_4"
    assert proof["assessment"]["profile"] == "transport.http_cleartext"
    assert proof["assessment"]["status"] == "signal_only"
    assert proof["status"] == "needs_analyst_review"
    assert proof["validation_level"] == "passive"
    assert not _has_automated_evidence(finding)
    assert bundle["evidence"]["assessment"] == proof["assessment"]
    assert [step["step"] for step in bundle["steps"]] == ["analyst-review"]
    assert "sql_error" not in json.dumps(bundle)


@pytest.mark.parametrize(("status", "headers", "body", "expected"), [
    (308, {"Location": "https://app.example.test/?token=SECRET"}, b"", "https_redirect_observed"),
    (200, {}, b"SECRET", "evidence_confirmed"),
    (200, {}, b"", "inconclusive"),
    (200, {"cf-mitigated": "challenge"}, b"SECRET", "inconclusive"),
    (429, {}, b"SECRET", "inconclusive"),
])
def test_transport_observation_uses_captured_status_without_exporting_body_or_headers(status, headers, body, expected):
    response = HTTPResponse(status, {**headers, "Set-Cookie": "SECRET"}, body, HTTP_ENDPOINT, 0.01)
    observation = capture_http_observation(HTTP_ENDPOINT, response)
    finding = {
        "vulnerability": "insecure_transport", "endpoint": HTTP_ENDPOINT,
        "evidence": {"transport_observation": observation, "waf_fingerprint": {"waf_vendor": "cloudflare"}},
    }
    bundle = build_replay_bundle(finding, scan_id="scan_test", index=4)
    assert bundle["evidence"]["assessment"]["status"] == expected
    assert _has_automated_evidence(finding) == (expected == "evidence_confirmed")
    assert "SECRET" not in json.dumps(observation)
    assert "SECRET" not in json.dumps(bundle)


def test_response_from_different_url_is_not_used_for_transport_proof():
    response = HTTPResponse(200, {}, b"body", "https://app.example.test/", 0.01)
    assert capture_http_observation(HTTP_ENDPOINT, response) is None


def test_redirect_history_preserves_first_hop_as_the_observation():
    response = HTTPResponse(200, {}, b"final page", "https://app.example.test/", 0.01, (HTTP_ENDPOINT, 301))
    observation = capture_http_observation(HTTP_ENDPOINT, response)
    assert observation == {"url": HTTP_ENDPOINT, "status_code": 301, "redirect_scheme": "https"}


def test_hsts_requires_a_matching_https_observation():
    endpoint = "https://app.example.test/"
    finding = {"vulnerability": "missing_hsts", "endpoint": endpoint, "evidence": {"issue": "hsts_not_set"}}
    assert build_proof(finding)["assessment"]["status"] == "signal_only"
    finding["evidence"]["transport_observation"] = {"url": endpoint, "status_code": 200, "hsts_checked": True}
    assert build_proof(finding)["assessment"]["status"] == "evidence_confirmed"


@pytest.mark.parametrize(("kind", "issue", "fields", "profile"), [
    ("weak_tls_protocol", "protocol_downgrade_accepted", {"protocol": "TLSv1.0"}, "transport.protocol"),
    ("weak_tls_cipher", "weak_cipher_accepted", {"cipher_suite": "legacy"}, "transport.cipher"),
    ("invalid_tls_certificate", "certificate_expired", {"expired_on": "2026-01-01T00:00:00Z"}, "transport.certificate"),
])
def test_tls_assessment_requires_family_specific_evidence(kind, issue, fields, profile):
    finding = {"vulnerability": kind, "endpoint": "https://app.example.test/", "evidence": {"issue": issue}}
    assert build_proof(finding)["assessment"]["status"] == "signal_only"
    finding["evidence"].update(fields)
    assessment = build_proof(finding)["assessment"]
    assert assessment["profile"] == profile
    assert assessment["status"] == "evidence_confirmed"


@pytest.mark.parametrize(("profile", "stored"), [
    ("sast", {"rule_id": "R1", "file": "app.py", "line": 2}),
    ("sca", {"vulnerability_id": "CVE-2026-1", "package": "demo", "installed_version": "1.0"}),
    ("secret", {"rule_id": "R1", "file": "app.py", "line": 2}),
    ("dockerfile", {"rule_id": "R1", "line": 2}),
    ("k8s", {"rule_id": "R1", "resource_kind": "Pod", "document_index": 0}),
    ("compose", {"rule_id": "R1", "path": "services.app"}),
    ("image", {"vulnerability_id": "CVE-2026-1", "package": "demo", "installed_version": "1.0"}),
    ("cspm", {"rule_id": "R1", "resource_type": "example", "path": "configuration.logging"}),
])
def test_stored_scanner_evidence_uses_only_profile_facts(profile, stored):
    raw = {**stored, "snippet": "PRIVATE_BODY", "poc": {"payload": "PRIVATE_PAYLOAD"}}
    scan = {"scan_id": "scan-test", "results": {"findings": [raw, {}]}}
    first, second = with_scanner_evidence(scan, {"findings": profile})["results"]["findings"]
    assert first["assessment"]["status"] == "evidence_captured"
    assert first["assessment"]["finding_ref"] == "scan-test:findings:0"
    assert "PRIVATE" not in json.dumps(first["assessment"])
    assert first["poc"] == raw["poc"]
    assert second["assessment"]["status"] == "signal_only"
    assert "assessment" not in raw
