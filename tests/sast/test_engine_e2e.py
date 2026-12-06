"""End-to-end tests for SASTEngine: zip in -> tiered, reachability-gated findings out."""
import asyncio
import io
import zipfile

import pytest

from siorf.code_audit.tree_walker import ZipBombError
from siorf.sast.engine import SASTEngine


def _zip(files: dict) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, content in files.items():
            zf.writestr(name, content)
    return buf.getvalue()


def _run(files: dict, **config):
    stages = []
    out = asyncio.run(SASTEngine(config).analyze_upload(_zip(files), "r.zip", lambda s, p: stages.append((s, p))))
    return out, stages


SQLI = 'def q(cur, uid):\n    cur.execute(f"SELECT * FROM t WHERE id={uid}")\n'
MAIN = 'from app.db import q\nif __name__ == "__main__":\n    q(None, 1)\n'


def test_reports_sqli_with_cwe_and_proof():
    out, stages = _run({"app/main.py": MAIN, "app/db.py": SQLI})
    [f] = [f for f in out["findings"] if f["rule_id"] == "python_string_format_sql"]
    assert f["cwe"] == "CWE-89" and f["file"] == "app/db.py" and f["line"] == 2
    assert f["engine"] == "pattern"
    assert f["reachability"]["status"] == "reachable"
    assert f["confidence_tier"] in {"needs_review", "suppressed"}  # regex alone never proves a flow
    assert "proof" in f
    assert [s for s, _ in stages][0] == "validating" and stages[-1] == ("complete", 1.0)


def test_unreached_file_is_demoted_not_hidden():
    out, _ = _run({"app/main.py": "print('hi')\nif __name__ == '__main__':\n    pass\n", "app/orphan.py": SQLI})
    [f] = [f for f in out["findings"] if f["file"] == "app/orphan.py"]
    assert f["reachability"]["status"] == "not_imported"
    imported, _ = _run({"app/main.py": MAIN, "app/db.py": SQLI})
    [same] = [x for x in imported["findings"] if x["file"] == "app/db.py"]
    assert (f["confidence_tier"], f["confidence"]) == (same["confidence_tier"], same["confidence"])  # labelled only
    assert "no entrypoint or module imports this file" in f["confidence_reason"]
    assert out["reachability_summary"]["not_imported"] >= 1


def test_dynamically_loaded_module_is_not_demoted(monkeypatch):
    files = {"app/main.py": "import importlib\nif __name__ == '__main__':\n    importlib.import_module('app.' + x)\n",
             "app/orphan.py": SQLI}
    monkeypatch.setattr(SASTEngine, "_run_optional_codeql", lambda self, z: {"available": True, "findings": [
        {"rule_id": "py/sql", "cwe": "CWE-89", "file": "app/orphan.py", "line": 2, "severity": "high",
         "has_dataflow_path": True}]})
    out, _ = _run(files, enable_codeql=True)
    f = next(f for f in out["findings"] if f["engine"] == "codeql")
    assert f["reachability"]["status"] == "unknown" and f["confidence_tier"] == "confirmed"
    # With a complete import graph the same finding is lowered one tier, and says so.
    files["app/main.py"] = "if __name__ == '__main__':\n    pass\n"
    out, _ = _run(files, enable_codeql=True)
    f = next(f for f in out["findings"] if f["engine"] == "codeql")
    assert f["confidence_tier"] == "needs_review" and f["reachability_demoted"] is True
    assert "demoted from confirmed" in f["confidence_reason"]


def test_audit_rules_are_listed_apart_and_never_counted(monkeypatch):
    def hit(rule, line, severity="high", **extra):
        return {"rule_id": rule, "cwe": "CWE-78: OS Command Injection", "file": "app/main.py", "line": line,
                "severity": severity, "category": "security", **extra}

    monkeypatch.setattr(SASTEngine, "_run_optional_semgrep", lambda self, z: {
        "available": True, "findings": [hit("rules.taint", 1, has_dataflow_trace=True)],
        "audit_findings": [hit("rules.audit.same-line", 1), hit("rules.audit.a", 2), hit("rules.audit.b", 2, "low")]})
    out, _ = _run({"app/main.py": "a = 1\nb = 2\n"}, enable_semgrep=True)
    assert [f["rule_id"] for f in out["findings"]] == ["rules.taint"]
    [advisory] = out["advisory_findings"]                     # line 1 is already a finding; line 2 merged
    assert advisory["rule_id"] == "rules.audit.a" and advisory["confidence_tier"] == "advisory"
    assert advisory["corroborated_by"] == ["semgrep:rules.audit.b"] and advisory["cwe"] == "CWE-78"
    assert "proof" in advisory and "reachability" in advisory
    assert out["tier_counts"] == {"confirmed": 1, "needs_review": 0, "suppressed": 0, "advisory": 1}
    assert out["counts_by_severity"] == {"high": 1}
    assert "1 advisory audit-rule match" in out["summary"]
    assert "audit_findings" not in out["semgrep"]
    only_audit = lambda self, z: {"available": True, "findings": [], "audit_findings": [hit("rules.audit.a", 2, "critical")]}
    monkeypatch.setattr(SASTEngine, "_run_optional_semgrep", only_audit)
    out, _ = _run({"app/main.py": "a = 1\nb = 2\n"}, enable_semgrep=True)
    assert out["findings"] == [] and out["risk_score"] == 100 and out["counts_by_severity"] == {}
    assert out["file_stats"][0]["finding_count"] == 0 and len(out["advisory_findings"]) == 1


def test_test_paths_are_demoted():
    out, _ = _run({"app/main.py": "if __name__ == '__main__':\n    pass\n", "tests/test_db.py": SQLI})
    [f] = [f for f in out["findings"] if f["file"] == "tests/test_db.py"]
    assert f["confidence_tier"] == "suppressed"


def test_clean_code_has_no_findings_and_perfect_score():
    out, _ = _run({"app/main.py": "def add(a, b):\n    return a + b\n"})
    assert out["findings"] == [] and out["risk_score"] == 100
    assert out["summary"].startswith("Scanned 1 files, no")


def test_max_findings_truncates_and_flags():
    body = "".join(f'cur.execute(f"SELECT {{x}} {i}")\n' for i in range(10))
    out, _ = _run({"app/db.py": body}, max_findings=3)
    assert out["truncated"] is True and len(out["findings"]) == 3


def test_counts_and_score_describe_only_shown_findings(monkeypatch):
    # A medium-confidence regex hit is tiered "suppressed": kept in the raw list for
    # export, but never counted and never lowers the score.
    out, _ = _run({"app/x.py": "import subprocess\nsubprocess.run(cmd, shell=True)\n"})
    assert out["findings"] and out["counts_by_severity"] == {} and out["risk_score"] == 100
    # A proven (dataflow) high finding is counted and lowers the score.
    monkeypatch.setattr(SASTEngine, "_run_optional_codeql", lambda self, z: {"available": True, "findings": [
        {"rule_id": "py/cmd", "cwe": "CWE-78", "file": "app/x.py", "line": 2, "severity": "high", "has_dataflow_path": True}]})
    out, _ = _run({"app/x.py": "import subprocess\nsubprocess.run(cmd, shell=True)\n"}, enable_codeql=True)
    assert out["counts_by_severity"] == {"high": 1} and out["risk_score"] < 100


def test_reachability_can_be_disabled():
    out, _ = _run({"app/db.py": SQLI}, enable_reachability=False)
    assert out["reachability_summary"] is None
    assert all("reachability" not in f for f in out["findings"])


def test_rejects_non_zip_and_empty_and_bomb():
    with pytest.raises(ValueError):
        asyncio.run(SASTEngine().analyze_upload(b"", "e.zip"))
    with pytest.raises(ValueError):
        asyncio.run(SASTEngine().analyze_upload(b"not a zip", "e.zip"))
    with pytest.raises(ZipBombError):
        asyncio.run(SASTEngine({"max_file_count": 1}).analyze_upload(_zip({"a.py": "x", "b.py": "y"}), "b.zip"))


def test_path_traversal_entries_are_skipped_not_scanned():
    out, _ = _run({"../evil.py": SQLI, "ok.py": "x = 1\n"})
    assert out["files_scanned"] == 1 and out["files_skipped"] >= 1


def test_optional_engines_degrade_gracefully_when_missing(monkeypatch):
    monkeypatch.setenv("PATH", "")
    out, _ = _run({"app/db.py": SQLI}, enable_semgrep=True, enable_codeql=True)
    assert out["semgrep"]["available"] is False and out["codeql"]["available"] is False
    assert any(f["rule_id"] == "python_string_format_sql" for f in out["findings"])


def test_external_engine_findings_are_tiered_by_proof(monkeypatch):
    def fake_codeql(self, zip_bytes):
        return {"available": True, "findings": [
            {"rule_id": "py/sql-injection", "cwe": "CWE-89", "file": "app/db.py", "line": 2, "severity": "high",
             "has_dataflow_path": True, "dataflow_steps": [{"file": "app/db.py", "line": 1, "message": "src"}]},
        ]}
    monkeypatch.setattr(SASTEngine, "_run_optional_codeql", fake_codeql)
    out, _ = _run({"app/main.py": MAIN, "app/db.py": SQLI}, enable_codeql=True)
    confirmed = [f for f in out["findings"] if f["confidence_tier"] == "confirmed"]
    assert [f["engine"] for f in confirmed] == ["codeql"]
    assert out["tier_counts"]["confirmed"] == 1
    # the weaker regex hit on the same line stays suppressed, so it is not double counted
    regex = [f for f in out["findings"] if f["engine"] == "pattern" and f["line"] == 2]
    assert regex and all(f["confidence_tier"] == "suppressed" for f in regex)
    assert out["counts_by_severity"] == {"high": 1}
