"""SAST tiering + its integration into the code-audit verdict."""

import asyncio
import io
import zipfile

from siorf.code_audit.deep_review import VERDICT_BLOCKED, VERDICT_UNPROVEN, refresh_review_indexes
from siorf.sast.codeql_adapter import parse_codeql_sarif
from siorf.sast.engine import SASTEngine
from siorf.sast.semgrep_adapter import _parse_semgrep_results
from siorf.sast.triage import apply_sast_tiers, sast_tier
from pathlib import Path


def _sarif(with_flow: bool, precision: str = "high"):
    result = {
        "ruleId": "py/sql-injection",
        "level": "error",
        "message": {"text": "SQL built from user input"},
        "locations": [{"physicalLocation": {"artifactLocation": {"uri": "app/db.py"}, "region": {"startLine": 12}}}],
    }
    if with_flow:
        result["codeFlows"] = [{"threadFlows": [{"locations": [
            {"location": {"physicalLocation": {"artifactLocation": {"uri": "app/api.py"}, "region": {"startLine": 4}},
                          "message": {"text": "request.args"}}},
            {"location": {"physicalLocation": {"artifactLocation": {"uri": "app/db.py"}, "region": {"startLine": 12}},
                          "message": {"text": "cursor.execute"}}},
        ]}]}]
    return {"runs": [{"tool": {"driver": {"rules": [{"id": "py/sql-injection", "properties": {
        "tags": ["external/cwe/cwe-089"], "precision": precision, "security-severity": "8.8"}}]}},
        "results": [result]}]}


def test_codeql_flow_is_confirmed_and_steps_kept():
    [f] = parse_codeql_sarif(_sarif(with_flow=True))
    assert f["has_dataflow_path"] and len(f["dataflow_steps"]) == 2
    assert sast_tier(f)[0] == "confirmed"


def test_codeql_without_flow_needs_review_unless_very_high_precision():
    [f] = parse_codeql_sarif(_sarif(with_flow=False))
    assert sast_tier(f)[0] == "needs_review"
    [g] = parse_codeql_sarif(_sarif(with_flow=False, precision="very-high"))
    assert sast_tier(g)[0] == "confirmed"


def test_semgrep_taint_trace_confirmed():
    payload = {"results": [
        {"check_id": "taint.sqli", "path": "/r/app/db.py", "start": {"line": 9}, "end": {"line": 9},
         "extra": {"severity": "ERROR", "message": "sqli", "lines": "cur.execute(q)", "metadata": {"cwe": ["CWE-89"]},
                   "dataflow_trace": {"taint_source": ["CliLoc", [{"start": {"line": 3}}, "request.args"]],
                                      "taint_sink": ["CliLoc", [{"start": {"line": 9}}, "cur.execute(q)"]]}}},
        {"check_id": "pattern.eval", "path": "/r/app/x.py", "start": {"line": 2}, "end": {"line": 2},
         "extra": {"severity": "WARNING", "message": "eval", "lines": "eval(x)", "metadata": {}}},
    ]}
    taint, plain = _parse_semgrep_results(payload, Path("/r"))
    assert taint["has_dataflow_trace"] and sast_tier({**taint, "engine": "semgrep"})[0] == "confirmed"
    assert [(s["role"], s["line"]) for s in taint["dataflow_steps"]] == [("taint_source", 3), ("taint_sink", 9)]
    assert sast_tier({**plain, "engine": "semgrep"})[0] == "needs_review"


def test_unreachable_and_test_paths_are_demoted():
    base = {"engine": "codeql", "has_dataflow_path": True, "file": "app/db.py"}
    assert sast_tier({**base, "reachability": {"supported": True, "status": "not_imported"}})[0] == "needs_review"
    assert sast_tier({**base, "file": "tests/test_db.py"})[0] == "needs_review"
    assert sast_tier({"engine": "pattern", "confidence": "medium", "file": "a.py"})[0] == "suppressed"


def test_same_bug_from_several_engines_is_one_finding():
    # Shapes taken from a real Semgrep + CodeQL run on a Flask command injection.
    findings = [
        {"engine": "codeql", "rule_id": "py/command-line-injection", "cwe": "CWE-78", "file": "app/main.py",
         "line": 27, "severity": "critical", "has_dataflow_path": True, "dataflow_steps": [{"line": 25}]},
        {"engine": "semgrep", "rule_id": "python.flask.security.injection.subprocess-injection.subprocess-injection",
         "cwe": "CWE-78: Improper Neutralization of Special Elements used in an OS Command", "file": "app/main.py",
         "line": 27, "severity": "high", "has_dataflow_trace": True},
        {"engine": "semgrep", "rule_id": "python.lang.security.audit.subprocess-shell-true.subprocess-shell-true",
         "cwe": "CWE-78", "file": "app/main.py", "line": 27, "severity": "high"},
        # Different bug class on another line stays separate.
        {"engine": "semgrep", "rule_id": "python.flask.security.injection.tainted-sql-string.tainted-sql-string",
         "cwe": "CWE-704: Incorrect Type Conversion or Cast", "file": "app/main.py", "line": 13,
         "severity": "high", "has_dataflow_trace": True},
    ]
    findings.append({"engine": "codeql", "rule_id": "py/sql-injection", "cwe": "CWE-89", "file": "app/main.py",
                     "line": 13, "severity": "high", "has_dataflow_path": True})
    counts = apply_sast_tiers(findings)
    shown = [f for f in findings if f["confidence_tier"] != "suppressed"]
    assert counts == {"confirmed": 2, "needs_review": 0, "suppressed": 3}
    # Equal tier/severity/dataflow: the finding with the class-matching CWE wins.
    assert next(f for f in shown if f["line"] == 13)["cwe"] == "CWE-89"
    primary = next(f for f in shown if f["line"] == 27)
    assert primary["engine"] == "codeql" and len(primary["corroborated_by"]) == 2
    assert all(f["cwe"].startswith("CWE-") and ":" not in f["cwe"] for f in findings)
    assert all(f.get("duplicate_of") for f in findings if f["confidence_tier"] == "suppressed")


def _zip(files):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, content in files.items():
            zf.writestr(name, content)
    return buf.getvalue()


def test_standalone_engine_counts_and_risk_exclude_suppressed():
    # Pattern-only engine (no Semgrep/CodeQL): a line that concatenates a
    # request value into a SQL string. The built-in rule fires but without a
    # proven dataflow path, so it must be shown as needs_review, counted, and
    # never auto-confirmed - and the risk score must stay 100 (no confirmed).
    src = (
        "from flask import request\n"
        "import sqlite3\n"
        "def q():\n"
        "    uid = request.args.get('id')\n"
        "    sqlite3.connect('d').execute('SELECT * FROM u WHERE id=' + uid)\n"
    )
    config = {"enable_semgrep": False, "enable_codeql": False, "enable_taint": False}
    result = asyncio.run(SASTEngine(config=config).analyze_upload(_zip({"app/api.py": src}), "app.zip"))

    shown = [f for f in result["findings"] if f["confidence_tier"] != "suppressed"]
    suppressed = [f for f in result["findings"] if f["confidence_tier"] == "suppressed"]
    # Counts and risk describe shown findings only.
    assert sum(result["counts_by_severity"].values()) == len(shown)
    assert all(f["confidence_tier"] != "confirmed" for f in result["findings"])  # no engine proved a path
    assert result["risk_score"] == 100  # only confirmed findings lower it
    assert result["tier_counts"]["confirmed"] == 0
    # A suppressed finding (if any) is not counted in counts_by_category.
    assert sum(result["counts_by_category"].values()) == len(shown)
    assert len(result["findings"]) == len(shown) + len(suppressed)


def test_sast_findings_drive_code_audit_verdict():
    confirmed = {"engine": "codeql", "has_dataflow_path": True, "file": "app/db.py", "line": 12,
                 "severity": "high", "description": "SQL injection", "rule_id": "py/sql-injection", "cwe": "CWE-89"}
    review = {"engine": "pattern", "confidence": "high", "file": "app/x.py", "line": 2,
              "severity": "high", "description": "eval", "rule_id": "eval"}
    apply_sast_tiers([confirmed, review])

    only_review = refresh_review_indexes({"findings": [], "sast": {"findings": [review]}})
    assert only_review["final_verdict"] == VERDICT_UNPROVEN

    blocked = refresh_review_indexes({"findings": [], "sast": {"findings": [confirmed, review]}})
    assert blocked["final_verdict"] == VERDICT_BLOCKED
    top = blocked["pr_comments"][0]
    assert top["module"] == "sast" and top["confidence"] == "confirmed" and top["cwe"] == "CWE-89"
