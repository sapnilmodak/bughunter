from siorf.core.models import Endpoint
from siorf.scanner_modules.p0_handlers import (
    _new_coverage_row,
    _query_parameters,
    _summarize_attack_coverage,
)


def test_query_parameters_extracts_stable_sorted_names():
    assert _query_parameters("https://app.example.test/search?z=1&q=test&q=again") == ["q", "z"]
    assert _query_parameters("https://app.example.test/dashboard") == []


def test_attack_coverage_summary_counts_status_and_source():
    rows = [
        {
            **_new_coverage_row(Endpoint(url="https://app.test/search", method="GET", parameters=["q"]), "rendered_page"),
            "status": "tested",
        },
        {
            **_new_coverage_row(Endpoint(url="https://app.test/dashboard", method="GET"), "rendered_page"),
            "status": "skipped_no_parameters",
        },
        {
            **_new_coverage_row(Endpoint(url="https://app.test/api/me", method="GET"), "browser_api_call"),
            "status": "skipped_max_endpoints",
        },
        {
            **_new_coverage_row(Endpoint(url="https://app.test/form", method="POST", parameters=["name"]), "form_action"),
            "status": "error",
        },
    ]

    summary = _summarize_attack_coverage(rows)

    assert summary["total_discovered"] == 4
    assert summary["tested"] == 1
    assert summary["skipped"] == 2
    assert summary["errored"] == 1
    assert summary["coverage_percent"] == 25.0
    assert summary["by_source"] == {
        "rendered_page": 2,
        "browser_api_call": 1,
        "form_action": 1,
    }


def test_coverage_row_has_per_endpoint_proof_fields():
    row = _new_coverage_row(
        Endpoint(url="https://app.test/profile", method="POST", parameters=["display_name"]),
        "form_action",
        "https://app.test/settings",
    )

    assert row["key"] == "POST https://app.test/profile"
    assert row["parameters"] == ["display_name"]
    assert row["source"] == "form_action"
    assert row["discovered_from"] == "https://app.test/settings"
    assert row["status"] == "pending"
    assert row["requests_sent"] == 0
    assert row["parameters_tested"] == []
