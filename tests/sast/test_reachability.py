"""Tests for siorf.sast.reachability — intra-repo module graph + finding gating."""

from __future__ import annotations

import pytest

from siorf.sast.reachability import build_reachability, gate_findings


def _py(entry_guard: bool = True) -> list:
    main = "import util\n"
    if entry_guard:
        main += "if __name__ == '__main__':\n    util.go()\n"
    return [
        ("main.py", main),
        ("util.py", "import os\n\ndef go():\n    os.system('x')\n"),
        ("dead.py", "import os\n\ndef never():\n    os.system('y')\n"),
    ]


def test_entrypoint_reachable_and_orphan_classification():
    rm = build_reachability(_py())
    assert rm["main.py"]["status"] == "entrypoint"
    assert rm["util.py"]["status"] == "reachable"
    assert rm["dead.py"]["status"] == "not_imported"
    assert all(v["supported"] for v in rm.values())


def test_named_entrypoint_without_main_guard():
    # app.py is an entrypoint by convention even without a __main__ guard.
    files = [
        ("app.py", "import helpers\n"),
        ("helpers.py", "def h():\n    pass\n"),
    ]
    rm = build_reachability(files)
    assert rm["app.py"]["status"] == "entrypoint"
    assert rm["helpers.py"]["status"] == "reachable"


def test_no_entrypoints_yields_unknown():
    files = [
        ("a.py", "import b\n"),
        ("b.py", "x = 1\n"),
    ]
    rm = build_reachability(files)
    # With no entrypoints detected at all, reachability can't be judged, so
    # every file is "unknown" (conservative: nothing is ever penalized).
    assert rm["a.py"]["status"] == "unknown"
    assert rm["b.py"]["status"] == "unknown"


def test_gate_annotates_without_changing_confidence():
    rm = build_reachability(_py())
    findings = [
        {"file": "util.py", "line": 4, "confidence": "high"},
        {"file": "dead.py", "line": 4, "confidence": "high"},
        {"file": "main.py", "line": 3, "confidence": "high"},
    ]
    hist = gate_findings(findings, rm)
    by_file = {f["file"]: f for f in findings}
    assert by_file["util.py"]["confidence"] == "high"      # reachable: unchanged
    assert by_file["dead.py"]["confidence"] == "high"      # tiering, not this gate, acts on the status
    assert by_file["dead.py"]["reachability"]["status"] == "not_imported"
    assert by_file["main.py"]["confidence"] == "high"      # entrypoint: unchanged
    assert hist.get("not_imported") == 1
    for f in findings:
        assert "reachability" in f


def test_unsupported_language_marked_unsupported_and_not_penalized():
    rm = build_reachability([("a.py", "x=1\n")])  # no entry -> a is unknown
    findings = [{"file": "lib.go", "line": 2, "confidence": "high"}]
    gate_findings(findings, rm)
    reach = findings[0]["reachability"]
    assert reach["supported"] is False
    assert reach["status"] == "unknown"
    assert findings[0]["confidence"] == "high"  # never downgraded when unsupported


def test_js_relative_import_resolution():
    files = [
        ("src/index.ts", "import { run } from './worker';\n"),
        ("src/worker.ts", "export function run() {}\n"),
        ("src/orphan.ts", "export const x = 1;\n"),
    ]
    rm = build_reachability(files)
    assert rm["src/index.ts"]["status"] == "entrypoint"
    assert rm["src/worker.ts"]["status"] == "reachable"
    assert rm["src/orphan.ts"]["status"] == "not_imported"


@pytest.mark.parametrize("loader", [
    "import importlib\nimportlib.import_module(name)\n",
    "from importlib import import_module\nimport_module('plugins.' + name)\n",
    "import pkgutil\nfor m in pkgutil.iter_modules(['plugins']):\n    __import__(m.name)\n",
    "spec = importlib.util.spec_from_file_location(n, p)\n",
    "INSTALLED_APPS = ['shop']\n",
    "def broken(:\n",
])
def test_possible_dynamic_loading_makes_orphans_unknown(loader):
    files = [("app.py", "import util\n"), ("util.py", loader), ("plugins/handler.py", "x = 1\n")]
    rm = build_reachability(files)
    assert rm["plugins/handler.py"]["status"] == "unknown"
    assert "cannot be ruled out" in rm["plugins/handler.py"]["reason"]


@pytest.mark.parametrize("loader", ["require(path.join(dir, name));\n", "await import(`./pages/${n}`);\n",
                                    "const all = import.meta.glob('./x/*.ts');\n"])
def test_computed_js_loading_makes_orphans_unknown_for_js_only(loader):
    rm = build_reachability([("index.js", loader), ("orphan.js", "x\n"), ("main.py", "x = 1\n"), ("dead.py", "y = 1\n")])
    assert rm["orphan.js"]["status"] == "unknown"
    assert rm["dead.py"]["status"] == "not_imported"


def test_literal_dynamic_import_is_an_edge():
    rm = build_reachability([("index.js", "import('./lazy');\nrequire('./eager');\n"),
                             ("lazy.js", "x\n"), ("eager.js", "x\n"), ("orphan.js", "x\n")])
    assert rm["lazy.js"]["status"] == "reachable" and rm["orphan.js"]["status"] == "not_imported"


@pytest.mark.parametrize("statement", ["from pkg import worker\n", "import pkg.worker\n", "from pkg.worker import go\n"])
def test_imports_resolve_under_a_wrapper_folder(statement):
    files = [("repo-main/app.py", statement), ("repo-main/pkg/__init__.py", ""),
             ("repo-main/pkg/worker.py", "def go():\n    pass\n")]
    assert build_reachability(files)["repo-main/pkg/worker.py"]["status"] == "reachable"


def test_from_package_import_module_is_an_edge():
    files = [("app.py", "from pkg import worker\n"), ("pkg/__init__.py", ""), ("pkg/worker.py", "x = 1\n"),
             ("pkg/other.py", "from . import sibling\n"), ("pkg/sibling.py", "x = 1\n")]
    rm = build_reachability(files)
    assert rm["pkg/worker.py"]["status"] == "reachable" and rm["pkg/sibling.py"]["status"] == "reachable"
