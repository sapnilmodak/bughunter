"""Tests for siorf.sast.codeql_adapter — availability gate + SARIF parsing.

The CodeQL CLI is never invoked here; `codeql_available` is mocked and SARIF
parsing is exercised on a fixture, so these run on any platform.
"""

from __future__ import annotations

from unittest.mock import patch

from siorf.sast.codeql_adapter import (
    codeql_available,
    parse_codeql_sarif,
    run_codeql_scan,
)


def test_unavailable_when_binary_missing():
    with patch("siorf.sast.codeql_adapter.shutil.which", return_value=None):
        probe = codeql_available()
    assert probe["available"] is False
    assert "not found" in probe["reason"]


def test_run_degrades_gracefully_when_unavailable():
    with patch("siorf.sast.codeql_adapter.shutil.which", return_value=None):
        result = run_codeql_scan(".", config={})
    assert result["available"] is False
    assert result["findings"] == []
    assert result["engine"] == "codeql"


def test_parse_sarif_normalizes_findings():
    sarif = {
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "CodeQL",
                        "rules": [
                            {
                                "id": "py/sql-injection",
                                "properties": {
                                    "security-severity": "8.8",
                                    "tags": ["security", "external/cwe/cwe-089"],
                                },
                            }
                        ],
                    }
                },
                "results": [
                    {
                        "ruleId": "py/sql-injection",
                        "level": "error",
                        "message": {"text": "User input flows to a SQL query."},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "app/db.py"},
                                    "region": {"startLine": 42, "snippet": {"text": "cur.execute(q)"}},
                                }
                            }
                        ],
                    }
                ],
            }
        ]
    }
    findings = parse_codeql_sarif(sarif)
    assert len(findings) == 1
    f = findings[0]
    assert f["rule_id"] == "py/sql-injection"
    assert f["cwe"] == "CWE-89"
    assert f["severity"] == "high"          # security-severity 8.8 -> high
    assert f["file"] == "app/db.py"
    assert f["line"] == 42
    assert f["engine"] == "codeql"
    assert "SQL query" in f["description"]


def test_parse_sarif_empty_is_safe():
    assert parse_codeql_sarif({}) == []
    assert parse_codeql_sarif({"runs": []}) == []


def test_severity_falls_back_to_level_without_security_severity():
    sarif = {
        "runs": [
            {
                "tool": {"driver": {"rules": [{"id": "js/xss"}]}},
                "results": [
                    {"ruleId": "js/xss", "level": "warning",
                     "message": {"text": "Reflected XSS"},
                     "locations": [{"physicalLocation": {
                         "artifactLocation": {"uri": "a.js"},
                         "region": {"startLine": 3}}}]},
                ],
            }
        ]
    }
    f = parse_codeql_sarif(sarif)[0]
    assert f["severity"] == "medium"  # warning -> medium
