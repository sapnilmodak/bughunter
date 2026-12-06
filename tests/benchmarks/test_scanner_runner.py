import json

import httpx
import pytest

from siorf.benchmarks import scanner_runner
from siorf.benchmarks.accuracy import BenchmarkGate
from siorf.benchmarks.scanner_runner import ScannerApiError, run_scanner_benchmark, scan_origin


def _manifest():
    return {
        "name": "t",
        "cases": [
            {
                "case_id": "dvwa-sqli",
                "target": "http://localhost:13001/vulnerabilities/sqli/?Submit=Submit",
                "expected": [
                    {"vulnerability": "sql_injection", "endpoint": "/vulnerabilities/sqli/", "parameter": "id", "severity": "high"}
                ],
            },
            {
                "case_id": "dvwa-other",
                "target": "http://localhost:13001/vulnerabilities/xss_r/",
                "expected": [],
            },
        ],
    }


def _fake_api(calls):
    finding = {
        "vulnerability": "sql_injection",
        "endpoint": "http://localhost:13001/vulnerabilities/sqli/",
        "parameter": "id",
        "severity": "high",
        "confidence": 0.95,
        "evidence": {"confidence_tier": "behavioral", "request_replayed": True, "matched_markers": ["sql"]},
    }

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append((request.method, request.url.path))
        path = request.url.path
        if path == "/api/v1/auth/login":
            return httpx.Response(200, json={"access_token": "tok"})
        if path == "/api/v1/authorized-targets":
            return httpx.Response(200, json={"id": "1"})
        if path == "/api/v1/scans" and request.method == "POST":
            assert request.headers["authorization"] == "Bearer tok"
            return httpx.Response(201, json={"job_id": "job1"})
        if path == "/api/v1/scans/job1":
            return httpx.Response(200, json={"state": "completed"})
        if path == "/api/v1/scans/job1/detail":
            return httpx.Response(200, json={"findings": [finding], "stats": {"tests_executed": 7}})
        return httpx.Response(404)

    return handler


def test_scan_origin_uses_app_root():
    assert scan_origin({"target": "http://h:1/a/b?x=1"}) == "http://h:1"
    assert scan_origin({"target": "http://h:1/a", "scan_target": "http://other"}) == "http://other"
    with pytest.raises(ValueError):
        scan_origin({"case_id": "x", "target": "not-a-url"})


def test_scores_real_scanner_findings_and_shares_one_scan_per_origin(tmp_path, monkeypatch):
    monkeypatch.setattr(scanner_runner.time, "sleep", lambda _s: None)
    calls = []
    result = run_scanner_benchmark(
        _manifest(),
        base_url="http://api.test",
        output_dir=tmp_path,
        username="u",
        password="p",
        gate=BenchmarkGate(),
        transport=httpx.MockTransport(_fake_api(calls)),
    )
    # both cases share localhost:13001, so exactly one scan was created
    assert calls.count(("POST", "/api/v1/scans")) == 1
    assert calls.count(("POST", "/api/v1/authorized-targets")) == 1
    report = result["report"]
    assert report["counts"]["true_positive"] == 1
    assert report["scans"]["http://localhost:13001"]["tests_executed"] == 7
    assert (tmp_path / "exports" / "dvwa-sqli.json").exists()
    assert json.loads((tmp_path / "scanner-benchmark-report.json").read_text())["counts"]["true_positive"] == 1


def test_missing_credentials_is_a_clear_error(tmp_path):
    with pytest.raises(ScannerApiError, match="token or username"):
        run_scanner_benchmark(_manifest(), base_url="http://api.test", output_dir=tmp_path,
                              transport=httpx.MockTransport(lambda r: httpx.Response(500)))
