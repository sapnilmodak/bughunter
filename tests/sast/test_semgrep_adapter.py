"""
Tests for siorf.sast.semgrep_adapter — availability gate + JSON parsing.
Subprocess / PATH are mocked; Semgrep is never actually invoked.
"""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import MagicMock, patch

from siorf.sast.semgrep_adapter import (
    _parse_semgrep_results,
    run_semgrep_scan,
    semgrep_available,
)


def test_semgrep_available_false_when_missing():
    with patch("siorf.sast.semgrep_adapter.shutil.which", return_value=None):
        with patch.dict("sys.modules", {"semgrep": None}):
            # Force ImportError on `import semgrep`
            import builtins

            real_import = builtins.__import__

            def _fake_import(name, *args, **kwargs):
                if name == "semgrep" or name.startswith("semgrep."):
                    raise ImportError("no semgrep")
                return real_import(name, *args, **kwargs)

            with patch("builtins.__import__", side_effect=_fake_import):
                result = semgrep_available()

    assert result["available"] is False
    assert "reason" in result
    assert "semgrep" in result["reason"].lower()


def test_semgrep_available_true_when_on_path():
    with patch("siorf.sast.semgrep_adapter.shutil.which", return_value="/usr/bin/semgrep"):
        result = semgrep_available()
    assert result["available"] is True
    assert result["binary"] == "/usr/bin/semgrep"


def test_run_semgrep_scan_returns_unavailable_without_binary(tmp_path):
    target = tmp_path / "src"
    target.mkdir()
    (target / "app.py").write_text("eval(x)\n", encoding="utf-8")

    with patch("siorf.sast.semgrep_adapter.semgrep_available", return_value={
        "available": False,
        "reason": "semgrep not found on PATH and not importable as a Python package",
    }):
        result = run_semgrep_scan(target)

    assert result["available"] is False
    assert result["findings"] == []
    assert "reason" in result


def test_run_semgrep_scan_parses_json_findings(tmp_path):
    target = tmp_path / "src"
    target.mkdir()
    (target / "app.py").write_text("eval(user_input)\n", encoding="utf-8")

    semgrep_json = {
        "results": [
            {
                "check_id": "siorf.python.eval-usage",
                "path": str(target / "app.py"),
                "start": {"line": 1},
                "end": {"line": 1},
                "extra": {
                    "severity": "ERROR",
                    "message": "Dangerous use of eval()",
                    "lines": "eval(user_input)",
                    "metadata": {"cwe": "CWE-95", "category": "code_injection"},
                },
            }
        ],
        "paths": {"scanned": ["app.py"], "skipped": []},
        "errors": [],
    }

    completed = MagicMock()
    completed.returncode = 1
    completed.stdout = json.dumps(semgrep_json)
    completed.stderr = ""

    with patch("siorf.sast.semgrep_adapter.semgrep_available", return_value={
        "available": True, "binary": "semgrep",
    }):
        with patch("siorf.sast.semgrep_adapter.subprocess.run", return_value=completed) as mock_run:
            result = run_semgrep_scan(target)

    assert result["available"] is True
    assert result["engine"] == "semgrep"
    assert len(result["findings"]) == 1
    finding = result["findings"][0]
    assert finding["rule_id"] == "siorf.python.eval-usage"
    assert finding["severity"] == "high"
    assert finding["cwe"] == "CWE-95"
    assert finding["line"] == 1
    assert finding["file"].endswith("app.py")
    assert result["files_scanned"] == 1
    mock_run.assert_called_once()
    cmd = mock_run.call_args[0][0]
    assert cmd[0] == "semgrep"
    assert "--json" in cmd


def test_parse_semgrep_results_normalizes_paths():
    root = Path("/tmp/scanroot")
    payload = {
        "results": [
            {
                "check_id": "rule.x",
                "path": str(root / "pkg" / "mod.py"),
                "start": {"line": 10},
                "end": {"line": 12},
                "extra": {
                    "severity": "WARNING",
                    "message": "warn",
                    "lines": "os.system(cmd)",
                    "metadata": {"cwe": ["CWE-78"], "category": "command_injection"},
                },
            }
        ]
    }
    findings = _parse_semgrep_results(payload, root)
    assert len(findings) == 1
    assert findings[0]["cwe"] == "CWE-78"
    assert findings[0]["severity"] == "medium"
    assert "mod.py" in findings[0]["file"]


def test_run_semgrep_scan_handles_hard_error_exit(tmp_path):
    target = tmp_path / "src"
    target.mkdir()

    completed = MagicMock()
    completed.returncode = 2
    completed.stdout = ""
    completed.stderr = "config error"

    with patch("siorf.sast.semgrep_adapter.semgrep_available", return_value={
        "available": True, "binary": "semgrep",
    }):
        with patch("siorf.sast.semgrep_adapter.subprocess.run", return_value=completed):
            result = run_semgrep_scan(target)

    assert result["available"] is True
    assert result["findings"] == []
    assert "error" in result


def test_builtin_rules_yaml_exists():
    rules = Path(__file__).resolve().parents[2] / "siorf" / "sast" / "rules" / "python_injection.yml"
    assert rules.is_file()
    text = rules.read_text(encoding="utf-8")
    assert "eval(" in text or "eval(...)" in text
    assert "os.system" in text
    assert "shell=True" in text


def test_audit_rules_are_returned_separately_not_dropped(tmp_path):
    target = tmp_path / "src"
    target.mkdir()
    results = [{"check_id": check_id, "path": str(target / "app.py"), "start": {"line": line},
                "extra": {"severity": "WARNING", "metadata": metadata}}
               for line, (check_id, metadata) in enumerate([
                   ("python.lang.security.audit.x", {}), ("python.y", {"subcategory": ["audit"]}),
                   ("python.z", {"subcategory": ["vuln"]})], 1)]
    completed = MagicMock(returncode=1, stdout=json.dumps({"results": results}), stderr="")
    with patch("siorf.sast.semgrep_adapter.semgrep_available", return_value={"available": True, "binary": "semgrep"}):
        with patch("siorf.sast.semgrep_adapter.subprocess.run", return_value=completed):
            result = run_semgrep_scan(target)
    assert [f["rule_id"] for f in result["findings"]] == ["python.z"]
    assert [f["rule_id"] for f in result["audit_findings"]] == ["python.lang.security.audit.x", "python.y"]

