from pathlib import Path

from siorf.benchmarks.accuracy import (
    BenchmarkGate,
    assess_evidence,
    evaluate_benchmark,
    finding_signature,
    load_benchmark,
    load_findings_export,
    passes_gate,
)
from siorf.benchmarks.live_lab import detect_probe_finding


FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "phase4_accuracy_benchmark.json"
EXTERNAL_SUITE = Path(__file__).resolve().parents[1] / "fixtures" / "benchmarks" / "external-target-suite.json"


def test_phase4_fixture_passes_accuracy_gate():
    report = evaluate_benchmark(load_benchmark(FIXTURE))

    assert report["passed"] is True
    assert report["counts"]["true_positive"] == 3
    assert report["counts"]["false_positive"] == 0
    assert report["counts"]["false_negative"] == 0
    assert report["counts"]["weak_suppressed"] == 1
    assert report["metrics"]["precision"] == 1.0
    assert report["metrics"]["recall"] == 1.0


def test_external_target_suite_loads_scanner_exports_and_passes_gate():
    benchmark = load_benchmark(EXTERNAL_SUITE)
    report = evaluate_benchmark(benchmark)

    assert report["benchmark_name"] == "phase4-external-target-expanded-suite"
    assert report["case_count"] == 7
    assert report["passed"] is True
    assert report["counts"]["true_positive"] == 5
    assert report["counts"]["false_positive"] == 0
    assert report["counts"]["false_negative"] == 0
    assert report["counts"]["weak_suppressed"] == 1
    assert report["counts"]["lifecycle_suppressed"] == 1


def test_external_export_loaders_support_sarif_and_gitlab_sast():
    export_dir = EXTERNAL_SUITE.parent / "exports"

    sarif_findings = load_findings_export(export_dir / "owasp-benchmark-xss.sarif.json")
    gitlab_findings = load_findings_export(export_dir / "webgoat-path-traversal.gitlab.json")

    assert finding_signature(sarif_findings[0]) == "reflected_xss|/BenchmarkTest00002|benchmarktest00002"
    assert finding_signature(gitlab_findings[0]) == "path_traversal|/WebGoat/PathTraversal/profile-upload|filename"


def test_live_probe_detection_builds_scanner_export_finding():
    case = {"target": "http://localhost:13000/rest/products/search", "expected": [{"severity": "high"}]}
    finding = detect_probe_finding(
        case,
        {"type": "xss_reflection", "vulnerability": "reflected_xss", "parameter": "q", "payload": "<svg/onload=alert(1)>"},
        baseline_text='{"data":[]}',
        attack_text='{"data":"<svg/onload=alert(1)>"}',
    )

    assert finding is not None
    assert finding_signature(finding) == "reflected_xss|/rest/products/search|q"
    assert finding["evidence"]["confidence_tier"] == "behavioral"


def test_live_probe_detection_does_not_emit_without_proof():
    finding = detect_probe_finding(
        {"target": "http://localhost:13001/vulnerabilities/sqli/"},
        {"type": "sql_error", "vulnerability": "sql_injection", "parameter": "id", "payload": "1'"},
        baseline_text="normal page",
        attack_text="normal page",
    )

    assert finding is None


def test_weak_keyword_only_signal_is_not_counted_as_blocking_fp():
    report = evaluate_benchmark(
        {
            "cases": [
                {
                    "case_id": "negative",
                    "expected": [],
                    "findings": [
                        {
                            "vulnerability": "reflected_xss",
                            "endpoint": "/search",
                            "parameter": "q",
                            "confidence": 0.35,
                            "evidence": {"confidence_tier": "keyword_match", "reflection_score": 0.05},
                        }
                    ],
                }
            ]
        }
    )

    assert report["counts"]["false_positive"] == 0
    assert report["counts"]["weak_suppressed"] == 1


def test_gate_fails_when_probable_unexpected_finding_survives_filter():
    report = evaluate_benchmark(
        {
            "cases": [
                {
                    "case_id": "negative-with-probable-fp",
                    "expected": [],
                    "findings": [
                        {
                            "vulnerability": "sql_injection",
                            "endpoint": "https://app.test/items?sort='",
                            "parameter": "sort",
                            "confidence": 0.81,
                            "metrics": {"signature": 0.9, "structural_diff": 0.45},
                            "evidence": {"confidence_tier": "multi_metric", "signature_score": 0.9},
                        }
                    ],
                }
            ]
        },
        gate=BenchmarkGate(min_precision=0.95),
    )

    assert report["passed"] is False
    assert report["counts"]["false_positive"] == 1
    assert report["metrics"]["precision"] == 0.0


def test_signature_normalizes_vulnerability_url_and_parameter():
    left = finding_signature(
        {
            "vulnerability": "Reflected-XSS",
            "endpoint": "https://example.test/search?q=abc",
            "parameter": "Q",
        }
    )
    right = finding_signature(
        {
            "vulnerability": "reflected_xss",
            "endpoint": "/search/",
            "param": "q",
        }
    )

    assert left == right == "reflected_xss|/search|q"


def test_assess_evidence_promotes_behavioral_and_demotes_generic_errors():
    confirmed = assess_evidence(
        {
            "confidence": 0.9,
            "evidence": {"confidence_tier": "behavioral", "request_replayed": True},
        }
    )
    weak = assess_evidence(
        {
            "confidence": 0.7,
            "response_text": "404 Not Found",
            "evidence": {"confidence_tier": "keyword_match"},
        }
    )

    assert confirmed.tier == "confirmed"
    assert weak.tier == "weak"


def test_passes_gate_uses_all_thresholds():
    assert passes_gate(
        {"precision": 0.91, "recall": 0.81, "f1": 0.85, "false_positive_rate": 0.09},
        BenchmarkGate(),
    )
    assert not passes_gate(
        {"precision": 0.91, "recall": 0.79, "f1": 0.85, "false_positive_rate": 0.09},
        BenchmarkGate(),
    )
