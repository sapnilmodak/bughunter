"""A Semgrep trace from a rule measured as imprecise is never reported as proof."""

from siorf.sast.triage import sast_tier


def _finding(rule_id):
    return {"engine": "semgrep", "rule_id": rule_id, "has_dataflow_trace": True, "file": "src/A.java", "line": 3}


def test_imprecise_trace_rule_needs_review():
    rule = "opt.semgrep-rules.java.lang.security.httpservlet-path-traversal.httpservlet-path-traversal"
    assert sast_tier(_finding(rule))[0] == "needs_review"


def test_other_trace_rules_stay_confirmed():
    rule = "python.flask.security.injection.tainted-sql-string.tainted-sql-string"
    assert sast_tier(_finding(rule))[0] == "confirmed"
