"""
The binary-analysis tool routes must not let a client run commands on the
server, read or write arbitrary server paths, or name the file that gets opened.
"""

import asyncio
import shutil
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest
from fastapi import HTTPException

from siorf.api.routers import binary_analysis as router
from siorf.binary_analysis.adapters import external_tools as tools
from siorf.binary_analysis.debug import gdb_bridge

OWNER = {"user_id": "alice", "role": "operator", "permissions": []}


def test_raw_server_path_routes_are_gone():
    paths = {route.path for route in router.router.routes}
    assert "/api/v1/binary-analysis/debug/inspect" not in paths
    assert "/api/v1/binary-analysis/adapters/run" not in paths
    assert "/api/v1/binary-analysis/{analysis_id}/debug/inspect" in paths
    assert "/api/v1/binary-analysis/{analysis_id}/adapters/run" in paths


@pytest.mark.parametrize("command", [
    "shell id", "!id", "python import os; os.system('id')", "pipe info files | sh",
    "info files\nshell id", "info files; shell id", "source /tmp/x", "run", "set auto-load on",
    "info files ", "INFO FILES",
])
def test_debugger_rejects_everything_off_the_allowlist(command, tmp_path):
    target = tmp_path / "bin"
    target.write_bytes(b"x")
    status = {"available": True, "debugger": "gdb", "executable": "/usr/bin/gdb"}
    with patch.object(gdb_bridge, "bridge_status", return_value=status), \
            patch.object(gdb_bridge, "_run") as run:
        with pytest.raises(gdb_bridge.DebuggerCommandError):
            gdb_bridge.inspect_binary(str(target), commands=[command])
    run.assert_not_called()


def test_debugger_argv_disables_init_files_and_auto_load(tmp_path):
    target = tmp_path / "bin"
    target.write_bytes(b"x")
    status = {"available": True, "debugger": "gdb", "executable": "/usr/bin/gdb"}
    done = {"success": True, "stdout": "ok", "stderr": "", "returncode": 0}
    with patch.object(gdb_bridge, "bridge_status", return_value=status), \
            patch.object(gdb_bridge, "_run", return_value=done) as run:
        gdb_bridge.inspect_binary(str(target), commands=["info files"])
    argv = run.call_args.args[0]
    assert argv[:6] == ["/usr/bin/gdb", "-nx", "--batch", "--quiet", "-iex", "set auto-load off"]
    assert argv[6:] == ["-ex", "info files", str(target.resolve())]


@pytest.mark.skipif(not shutil.which("gdb"), reason="gdb not installed")
def test_real_gdb_runs_an_allowed_command():
    result = gdb_bridge.inspect_binary(shutil.which("true"), commands=["info files"])
    assert result["success"], result["stderr"]
    assert "Entry point" in result["output"]


@pytest.mark.parametrize("tool, options", [
    ("radare2", {"commands": ["!id"]}),
    ("radare2", {"commands": ["iIj;!id"]}),
    ("rizin", {"commands": ["iIj", "!!sh"]}),
    ("r2", {"commands": "iIj"}),
    ("objdump", {"flags": ["@/etc/passwd"]}),
    ("objdump", {"flags": ["-d", "--debugging-tags"]}),
    ("ghidra", {"script_name": "Evil.java"}),
    ("ghidra", {"project_dir": "/etc"}),
    ("jadx", {"out_dir": "/etc"}),
    ("yara", {"rules_path": "/etc/passwd"}),
    ("angr", {"anything": 1}),
    ("objdump", {"timeout": 999999}),
    ("objdump", {"timeout": "nan"}),
])
def test_adapter_options_off_the_allowlist_are_rejected(tool, options, monkeypatch):
    monkeypatch.delenv("SIORF_YARA_RULES_DIR", raising=False)
    with patch.object(tools.subprocess, "run") as run:
        with pytest.raises(tools.AdapterOptionError):
            tools.run_adapter(tool, "/tmp/x", options=options)
    run.assert_not_called()


def test_adapter_allowed_options_pass():
    assert tools.validate_options("r2", {"commands": ["aa", "iIj"]})["commands"] == ["aa", "iIj"]
    assert tools.validate_options("objdump", {"flags": ["-d"], "timeout": 30}) == {"flags": ["-d"], "timeout": 30.0}
    # What the UI sends when the options box is empty.
    assert tools.validate_options("radare2", {"commands": []}) == {"commands": None}
    assert tools.validate_options("jadx", {"out_dir": None}) == {}


def test_yara_rules_stay_inside_the_configured_directory(tmp_path, monkeypatch):
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "a.yar").write_text("rule a { condition: false }")
    (tmp_path / "secret.yar").write_text("x")
    monkeypatch.setenv("SIORF_YARA_RULES_DIR", str(rules))
    assert tools.validate_options("yara", {"rules_path": "a.yar"})["rules_path"] == str((rules / "a.yar").resolve())
    for bad in ("../secret.yar", str(tmp_path / "secret.yar"), "", "."):
        with pytest.raises(tools.AdapterOptionError):
            tools.validate_options("yara", {"rules_path": bad})


def _service(tmp_path):
    root = tmp_path / "uploads"
    (root / "ab").mkdir(parents=True)
    (root / "ab" / "abc_1").write_bytes(b"\x7fELF-upload")
    return SimpleNamespace(file_storage=SimpleNamespace(storage_path=root))


def test_artifact_path_comes_only_from_upload_storage(tmp_path):
    files = _service(tmp_path)
    outside = tmp_path / "outside"
    outside.write_bytes(b"secret")
    stored = files.file_storage.storage_path / "ab" / "abc_1"

    def resolve(source, file_path=str(outside)):
        return router._stored_artifact_path(
            {"file_path": file_path, "results": {"analysis_source": source}}, files)

    assert resolve({"file_id": "abc_1"}) == str(stored.resolve())
    assert resolve({"storage_path": str(stored)}) == str(stored.resolve())
    # A client filename that is a real server path is never used.
    assert resolve(None) is None
    assert resolve({"storage_path": str(outside)}) is None
    assert resolve({"storage_path": str(files.file_storage.storage_path / ".." / "outside")}) is None
    assert resolve({"file_id": "../../outside"}) is None


def _analysis_service(analysis):
    return SimpleNamespace(get_analysis=AsyncMock(return_value=analysis))


def test_scoped_routes_use_the_stored_upload_and_reject_bad_input(tmp_path):
    files = _service(tmp_path)
    analysis = {"uploaded_by": "alice", "file_path": "/etc/passwd",
                "results": {"analysis_source": {"file_id": "abc_1"}}}
    body = router.AnalysisAdapterRunRequest(tool="radare2", options={"commands": ["!id"]})
    with pytest.raises(HTTPException) as caught:
        asyncio.run(router.run_external_adapter_for_analysis(
            "a", body, _analysis_service(analysis), OWNER, files))
    assert caught.value.status_code == 400

    with patch.object(router, "run_adapter", return_value={"ok": True}) as run:
        asyncio.run(router.run_external_adapter_for_analysis(
            "a", router.AnalysisAdapterRunRequest(tool="objdump"), _analysis_service(analysis), OWNER, files))
    assert run.call_args.args[1].endswith("abc_1")

    unstored = {"uploaded_by": "alice", "file_path": "/etc/passwd", "results": {}}
    with pytest.raises(HTTPException) as caught:
        asyncio.run(router.debugger_inspect_for_analysis(
            "a", router.AnalysisDebuggerInspectRequest(), _analysis_service(unstored), OWNER, files))
    assert caught.value.status_code == 409
