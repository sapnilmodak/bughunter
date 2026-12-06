from __future__ import annotations

import xml.etree.ElementTree as ET

from siorf.scanner_modules.engine import ScannerModuleEngine


MODULE = {
    "module_id": "unit-module",
    "name": "Unit Module",
    "category": "sast",
}


def _finding(
    finding_id: str,
    severity: str,
    status: str,
    fingerprint: str,
) -> dict:
    return {
        "id": finding_id,
        "title": f"{severity} finding",
        "description": f"{severity} finding description",
        "severity": severity,
        "confidence": "high",
        "category": "sast",
        "evidence": {"module_id": MODULE["module_id"], "target": "repo"},
        "lifecycle": {"status": status, "fingerprint": fingerprint},
    }


def test_sarif_excludes_lifecycle_suppressed_findings_by_default():
    engine = ScannerModuleEngine()
    findings = [
        _finding("active-high", "high", "triaged", "fp-active"),
        _finding("accepted-critical", "critical", "accepted-risk", "fp-risk"),
    ]

    sarif = engine.to_sarif(MODULE, "repo", findings)
    results = sarif["runs"][0]["results"]

    assert [result["ruleId"] for result in results] == ["active-high"]
    assert results[0]["partialFingerprints"]["anaveshakFingerprint"] == "fp-active"
    assert results[0]["properties"]["status"] == "triaged"


def test_sarif_can_include_suppressed_findings_with_suppression_metadata():
    engine = ScannerModuleEngine()
    findings = [_finding("accepted-critical", "critical", "accepted-risk", "fp-risk")]

    sarif = engine.to_sarif(MODULE, "repo", findings, include_suppressed=True)
    result = sarif["runs"][0]["results"][0]

    assert result["ruleId"] == "accepted-critical"
    assert result["properties"]["suppressed"] is True
    assert result["suppressions"][0]["justification"] == "Lifecycle status is accepted-risk"


def test_junit_suppressed_findings_are_omitted_or_skipped():
    engine = ScannerModuleEngine()
    findings = [
        _finding("active-high", "high", "open", "fp-active"),
        _finding("false-positive-critical", "critical", "false-positive", "fp-fp"),
    ]

    default_xml = ET.fromstring(engine.to_junit(MODULE, "repo", findings))
    default_suite = default_xml.find("testsuite")
    assert default_suite is not None
    assert default_suite.attrib["tests"] == "1"
    assert default_suite.attrib["failures"] == "1"
    assert default_suite.attrib["skipped"] == "0"

    full_xml = ET.fromstring(engine.to_junit(MODULE, "repo", findings, include_suppressed=True))
    full_suite = full_xml.find("testsuite")
    assert full_suite is not None
    assert full_suite.attrib["tests"] == "2"
    assert full_suite.attrib["failures"] == "1"
    assert full_suite.attrib["skipped"] == "1"
    assert full_suite.findall(".//skipped")[0].attrib["message"] == "Lifecycle status is false-positive"


def test_gitlab_sast_uses_fingerprint_and_excludes_suppressed_by_default():
    engine = ScannerModuleEngine()
    findings = [
        _finding("active-high", "high", "retest-needed", "fp-active"),
        _finding("fixed-critical", "critical", "fixed", "fp-fixed"),
    ]

    report = engine.to_gitlab_sast(MODULE, "repo", findings)
    vulnerabilities = report["vulnerabilities"]
    assert [vuln["id"] for vuln in vulnerabilities] == ["fp-active"]
    assert vulnerabilities[0]["details"]["anaveshak_status"]["value"] == "retest-needed"
    assert vulnerabilities[0]["tracking"]["items"][0]["signatures"][0]["value"] == "fp-active"

    full_report = engine.to_gitlab_sast(MODULE, "repo", findings, include_suppressed=True)
    assert [vuln["id"] for vuln in full_report["vulnerabilities"]] == ["fp-active", "fp-fixed"]
    assert full_report["vulnerabilities"][1]["details"]["anaveshak_suppressed"]["value"] == "true"
