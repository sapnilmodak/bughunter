"""Java audit rules where the call itself is the weakness are counted; the rest stay advisory."""

import asyncio
import io
import zipfile

import pytest

from siorf.sast.engine import SASTEngine
from siorf.sast.triage import is_counted_audit_rule


@pytest.mark.parametrize("rule_id", [
    "java.lang.security.audit.crypto.use-of-md5.use-of-md5",
    "opt.semgrep-rules.java.lang.security.audit.crypto.weak-random.weak-random",
    "java.lang.security.audit.cookie-missing-secure-flag.cookie-missing-secure-flag",
])
def test_counted_rules(rule_id):
    assert is_counted_audit_rule(rule_id)


@pytest.mark.parametrize("rule_id", [
    "java.lang.security.audit.sqli.jdbc-sqli.jdbc-sqli",
    "java.lang.security.audit.crypto.use-of-sha224.use-of-sha224",
    "go.lang.security.audit.crypto.use_of_weak_crypto.use-of-md5",
    "",
])
def test_other_rules_stay_advisory(rule_id):
    assert not is_counted_audit_rule(rule_id)


def test_engine_counts_only_the_listed_audit_rules(monkeypatch):
    def raw(rule_id, line):
        return {"rule_id": rule_id, "cwe": "CWE-328", "file": "src/A.java", "line": line, "severity": "medium",
                "language": "Java", "confidence": "high"}

    md5 = "java.lang.security.audit.crypto.use-of-md5.use-of-md5"
    sqli = "java.lang.security.audit.sqli.jdbc-sqli.jdbc-sqli"
    engine = SASTEngine(config={"enable_semgrep": True, "enable_reachability": False})
    monkeypatch.setattr(engine, "_run_optional_semgrep", lambda _: {
        "available": True, "findings": [], "audit_findings": [raw(md5, 3), raw(sqli, 9)],
    })
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("src/A.java", "class A {}\n")

    result = asyncio.run(engine.analyze_upload(buffer.getvalue(), "a.zip"))

    assert [(f["rule_id"], f["confidence_tier"]) for f in result["findings"]] == [(md5, "needs_review")]
    assert [f["rule_id"] for f in result["advisory_findings"]] == [sqli]
    # Not proven by data flow, so the risk score does not move.
    assert result["risk_score"] == 100
