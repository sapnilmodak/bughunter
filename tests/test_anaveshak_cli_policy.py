from __future__ import annotations

import importlib.util
from pathlib import Path


def _load_cli_module():
    script = Path(__file__).resolve().parents[1] / "scripts" / "anaveshak_cli.py"
    spec = importlib.util.spec_from_file_location("anaveshak_cli", script)
    module = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(module)
    return module


cli = _load_cli_module()


def test_policy_fails_on_active_high_severity_finding():
    summary = cli.evaluate_policy(
        [
            {
                "id": "finding-1",
                "title": "SQL injection",
                "severity": "high",
                "status": "triaged",
                "fingerprint": "fp-active",
            }
        ],
        max_severity="high",
        excluded_statuses=cli.DEFAULT_EXCLUDED_STATUSES,
        included_statuses=set(),
        allowed_fingerprints=set(),
        fail_on_sla_breach=False,
        now=1000.0,
    )

    assert summary["failed"] is True
    assert summary["violation_count"] == 1
    assert summary["violations"][0]["reasons"] == ["severity>=high"]


def test_policy_suppresses_accepted_risk_and_allowlisted_fingerprint():
    summary = cli.evaluate_policy(
        [
            {
                "id": "accepted",
                "severity": "critical",
                "lifecycle": {"status": "accepted-risk", "fingerprint": "fp-risk"},
            },
            {
                "id": "allowlisted",
                "severity": "critical",
                "status": "open",
                "fingerprint": "fp-allowed",
            },
        ],
        max_severity="medium",
        excluded_statuses=cli.DEFAULT_EXCLUDED_STATUSES,
        included_statuses=set(),
        allowed_fingerprints={"fp-allowed"},
        fail_on_sla_breach=False,
        now=1000.0,
    )

    assert summary["failed"] is False
    assert summary["suppressed_count"] == 2
    assert {item["reason"] for item in summary["suppressed"]} == {
        "status-excluded",
        "fingerprint-allowlisted",
    }


def test_policy_fails_on_sla_breach_even_below_severity_threshold():
    summary = cli.evaluate_policy(
        [
            {
                "id": "overdue",
                "title": "Weak header",
                "severity": "low",
                "status": "open",
                "lifecycle": {"due_date": 900.0},
            }
        ],
        max_severity="high",
        excluded_statuses=cli.DEFAULT_EXCLUDED_STATUSES,
        included_statuses=set(),
        allowed_fingerprints=set(),
        fail_on_sla_breach=True,
        now=1000.0,
    )

    assert summary["failed"] is True
    assert summary["violations"][0]["reasons"] == ["sla-overdue"]


def test_policy_include_status_limits_evaluation():
    summary = cli.evaluate_policy(
        [
            {"id": "open", "severity": "critical", "status": "open"},
            {"id": "retest", "severity": "critical", "status": "retest-needed"},
        ],
        max_severity="high",
        excluded_statuses=set(),
        included_statuses={"retest-needed"},
        allowed_fingerprints=set(),
        fail_on_sla_breach=False,
        now=1000.0,
    )

    assert summary["violation_count"] == 1
    assert summary["violations"][0]["finding"]["id"] == "retest"
    assert summary["suppressed"][0]["reason"] == "status-not-included"
