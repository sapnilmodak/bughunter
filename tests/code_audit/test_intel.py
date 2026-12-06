"""
Tests for the whole-project audit layers: path classification, project index,
dead-code proof, mock/dummy detection, secret shape checks and the verifier.

Every "must not report" case here is a pattern a first draft of the detector
reported on a real repository and a human then judged to be a false positive.
"""

import asyncio
import io
import zipfile

import pytest

from siorf.code_audit.dead_code import find_dead_code
from siorf.code_audit.deep_review import is_low_signal_path, is_test_path
from siorf.code_audit.detectors import (
    CodeAuditScanner,
    _is_identifier_like,
    _is_sequential,
    is_credential_value,
)
from siorf.code_audit.engine import CodeAuditEngine
from siorf.code_audit.mock_detectors import find_mock_and_dummy
from siorf.code_audit.models import CodeAuditFinding
from siorf.code_audit.paths import EXAMPLE, PRODUCTION, TEST, path_kind
from siorf.code_audit.project_index import ProjectIndex
from siorf.code_audit.tree_walker import ExtractedFile
from siorf.code_audit.verifier import verify_findings


def _idx(files: dict) -> ProjectIndex:
    return ProjectIndex([ExtractedFile(path=p, content=c, size_bytes=len(c)) for p, c in files.items()])


def _rules(findings):
    return {(f.rule_id, f.file) for f in findings}


def _zip(files: dict) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, content in files.items():
            zf.writestr(name, content)
    return buf.getvalue()


# ───────────────────────── paths ─────────────────────────

@pytest.mark.parametrize("path,kind", [
    ("tests/helpers.py", TEST),            # relative top-level dir: the old "/tests/" substring never matched
    ("app/tests/test_x.py", TEST),
    ("src/__mocks__/api.ts", TEST),
    ("examples/demo.py", EXAMPLE),
    ("settings.example.py", EXAMPLE),
    ("docs/guide.md", "docs"),
    (".env.example", "template"),
    ("node_modules/x/index.js", "vendor"),
    ("siorf/api/routers/scans.py", PRODUCTION),
    ("frontend/app/(dashboard)/scans/page.tsx", PRODUCTION),
    ("siorf/binary_analysis/sandbox/runner.py", PRODUCTION),   # "sandbox" is a real component, not an example
])
def test_path_kind(path, kind):
    assert path_kind(path) == kind


def test_deep_review_path_helpers_see_top_level_dirs():
    assert is_test_path("tests/helpers.py")
    assert is_low_signal_path("examples/payload.py")
    assert is_low_signal_path("docs/api.md")
    assert not is_low_signal_path("siorf/api/server.py")


# ───────────────────────── project index ─────────────────────────

def test_index_resolves_python_absolute_relative_and_package_imports():
    idx = _idx({
        "pkg/__init__.py": "",
        "pkg/a.py": "from . import b\nfrom .c import thing\n",
        "pkg/b.py": "",
        "pkg/c.py": "thing = 1\n",
        "main.py": "import pkg.a\nif __name__ == '__main__':\n    pass\n",
    })
    assert "pkg/a.py" in idx.edges["main.py"] and "pkg/__init__.py" in idx.edges["main.py"]
    assert {"pkg/b.py", "pkg/c.py"} <= idx.edges["pkg/a.py"]
    assert {"pkg/a.py", "pkg/b.py", "pkg/c.py"} <= idx.alive


def test_index_resolves_nextjs_alias_and_relative_imports():
    idx = _idx({
        "app/page.tsx": "import Header from '@/components/Header';\nimport { x } from './local';\n",
        "components/Header.tsx": "export default function Header() { return null; }\n",
        "app/local.ts": "export const x = 1;\n",
        "components/Orphan.tsx": "export default function Orphan() { return null; }\n",
    })
    assert idx.edges["app/page.tsx"] == {"components/Header.tsx", "app/local.ts"}
    assert "components/Orphan.tsx" not in idx.alive
    assert "app/page.tsx" in idx.roots


def test_index_ignores_prose_and_docs_when_matching_config_references():
    # An inventory file listing every path must not make every file look "referenced".
    idx = _idx({
        "main.py": "if __name__ == '__main__':\n    pass\n",
        "legacy.py": "def f():\n    return 1\n",
        "docs/inventory.txt": "legacy.py\nmain.py\n",
        "README.md": "run legacy.py",
    })
    assert not idx.referenced_by_config("legacy.py")


def test_index_config_reference_marks_script_as_entrypoint():
    idx = _idx({
        "main.py": "if __name__ == '__main__':\n    pass\n",
        "jobs_runner.py": "def go():\n    return 1\n",
        "deploy.yml": "steps:\n  - run: python jobs_runner.py\n",
    })
    assert "jobs_runner.py" in idx.roots


def test_index_flags_dynamic_loading_with_non_literal_target():
    idx = _idx({"app/loader.py": "import importlib\ndef load(n):\n    return importlib.import_module(n)\n"})
    assert "app/loader.py" in idx.dynamic_sites
    literal = _idx({"app/loader.py": "import importlib\nm = importlib.import_module('os')\n"})
    assert not literal.dynamic_sites


def test_filename_alone_does_not_hide_a_production_module():
    # test_runner.py is a real module (imported by production code, no test framework inside).
    idx = _idx({
        "app/__init__.py": "from .test_runner import Runner\n",
        "app/test_runner.py": "class Runner:\n    pass\n",
        "app/main.py": "from app import Runner\nif __name__ == '__main__':\n    Runner()\n",
    })
    assert idx.kinds["app/test_runner.py"] == PRODUCTION
    real_test = _idx({
        "app/main.py": "if __name__ == '__main__':\n    pass\n",
        "app/test_main.py": "import pytest\ndef test_x():\n    assert True\n",
    })
    assert real_test.kinds["app/test_main.py"] == TEST


def test_ambiguous_benchmarks_dir_is_production_only_when_production_imports_it():
    used = _idx({
        "svc/service.py": "from svc.benchmarks.runner import run\nif __name__ == '__main__':\n    run()\n",
        "svc/benchmarks/runner.py": "def run():\n    return 1\n",
    })
    assert used.kinds["svc/benchmarks/runner.py"] == PRODUCTION
    unused = _idx({"svc/benchmarks/corpus.py": "X = 1\n", "svc/main.py": "if __name__ == '__main__':\n    pass\n"})
    assert unused.kinds["svc/benchmarks/corpus.py"] == TEST


# ───────────────────────── dead code ─────────────────────────

def test_unreachable_after_return_and_raise_is_proof():
    findings = find_dead_code(_idx({"a.py": "def f(x):\n    if x:\n        return 1\n        print('no')\n    raise ValueError()\n    x = 2\n"}))
    rules = [f for f in findings if f.rule_id == "unreachable_code"]
    assert len(rules) == 2 and all(f.evidence_strength == "proof" for f in rules)


def test_generator_idiom_and_docstring_after_return_are_not_unreachable():
    src = "def gen():\n    raise NotImplementedError\n    yield\n\ndef g():\n    return 1\n    pass\n"
    assert not [f for f in find_dead_code(_idx({"a.py": src})) if f.rule_id == "unreachable_code"]


def test_constant_false_branch():
    findings = find_dead_code(_idx({"a.py": "def f():\n    if False:\n        do()\n    return 1\n"}))
    assert [f.rule_id for f in findings if f.rule_id == "constant_false_branch"]


@pytest.mark.parametrize("src", [
    "import os\nprint(os.name)\n",                                   # used
    "import os  # noqa: F401\n",                                      # explicitly kept
    "from __future__ import annotations\n",
    "from x import *\n",
    "import json as json\n",                                          # explicit re-export idiom
    "import os\n__all__ = ['os']\n",
    "try:\n    import ujson as json\nexcept ImportError:\n    import json\nprint(json)\n",
    "try:\n    import optional_dep\nexcept ImportError:\n    optional_dep = None\n",
])
def test_python_imports_that_are_not_unused(src):
    assert not [f for f in find_dead_code(_idx({"mod.py": src})) if f.rule_id == "unused_import"]


def test_unused_import_in_init_is_public_surface():
    assert not find_dead_code(_idx({"pkg/__init__.py": "from .a import Thing\n", "pkg/a.py": "class Thing:\n    pass\n"}))


def test_unused_python_import_is_proof_unless_reexported_or_patched():
    base = {"mod.py": "import json\n\ndef f():\n    return 1\n"}
    assert [f for f in find_dead_code(_idx(base)) if f.rule_id == "unused_import" and f.evidence_strength == "proof"]
    reexported = dict(base, **{"user.py": "from mod import json\nprint(json)\n"})
    assert not [f for f in find_dead_code(_idx(reexported)) if f.file == "mod.py" and f.rule_id == "unused_import"]
    patched = dict(base, **{"tests/test_mod.py": "def test_x(monkeypatch):\n    monkeypatch.setattr('pkg.mod.json', None)\n"})
    assert not [f for f in find_dead_code(_idx(patched)) if f.file == "mod.py" and f.rule_id == "unused_import"]


def test_unused_js_import_detection_and_exceptions():
    src = ("import React from 'react';\nimport { used, unused } from './x';\nimport type { T } from './t';\n"
           "import './side-effect.css';\nexport const a = used(1) as T;\n")
    findings = [f for f in find_dead_code(_idx({"src/a.tsx": src})) if f.rule_id == "unused_import"]
    assert [f.evidence["name"] for f in findings] == ["unused"]   # React, used, T and side-effect import are fine


def test_unreferenced_private_symbol_needs_whole_tree_silence():
    files = {"a.py": "def _dead():\n    return 1\n\ndef _live():\n    return 2\n\ndef public():\n    return _live()\n"}
    hits = {f.evidence["symbol"] for f in find_dead_code(_idx(files)) if f.rule_id == "unreferenced_private_symbol"}
    assert hits == {"_dead"}
    with_ref = dict(files, **{"b.py": "from a import _dead\n"})
    assert not [f for f in find_dead_code(_idx(with_ref)) if f.rule_id == "unreferenced_private_symbol"]


def test_dead_files_need_entrypoints_and_respect_conventions():
    no_roots = {"a.py": "def f():\n    return 1\n", "b.py": "def g():\n    return 2\n"}
    assert not [f for f in find_dead_code(_idx(no_roots)) if f.rule_id.endswith("_file")]

    files = {
        "main.py": "from used import run\nif __name__ == '__main__':\n    run()\n",
        "used.py": "def run():\n    return 1\n",
        "orphan.py": "def old():\n    return 1\n",
        "scripts/oneoff.py": "print('x')\n",              # scripts/ are entrypoints
        "pkg/__init__.py": "",                              # __init__ is never dead
        "tests/test_used.py": "from used import run\ndef test_x():\n    assert run()\n",
    }
    dead = {f.file for f in find_dead_code(_idx(files)) if f.rule_id in {"unimported_file", "transitively_unreachable_file"}}
    assert dead == {"orphan.py"}


def test_file_imported_only_by_a_test_is_not_dead():
    files = {
        "main.py": "if __name__ == '__main__':\n    pass\n",
        "helper.py": "def h():\n    return 1\n",
        "tests/test_helper.py": "from helper import h\ndef test_h():\n    assert h()\n",
    }
    assert not [f for f in find_dead_code(_idx(files)) if f.file == "helper.py" and f.rule_id.endswith("_file")]


def test_transitively_unreachable_files_are_reported_as_such():
    files = {
        "main.py": "if __name__ == '__main__':\n    pass\n",
        "dead_a.py": "import dead_b\n",
        "dead_b.py": "X = 1\n",
    }
    got = {f.file: f.rule_id for f in find_dead_code(_idx(files)) if f.rule_id.endswith("_file")}
    assert got == {"dead_a.py": "unimported_file", "dead_b.py": "transitively_unreachable_file"}


def test_public_function_flags_only_in_reachable_app_code_and_not_for_libraries():
    files = {
        "main.py": "from svc import used\nif __name__ == '__main__':\n    used()\n",
        "svc.py": "def used():\n    return 1\n\ndef never_called():\n    return 2\n\ndef on_event():\n    return 3\n",
    }
    hits = [f for f in find_dead_code(_idx(files)) if f.rule_id == "unreferenced_function"]
    assert [(f.evidence["symbol"], f.evidence_strength) for f in hits] == [("never_called", "strong")]
    lib = dict(files, **{"pyproject.toml": "[project]\nname = 'x'\n"})
    assert [f.evidence_strength for f in find_dead_code(_idx(lib)) if f.rule_id == "unreferenced_function"] == ["weak"]


# ───────────────────────── mock / dummy ─────────────────────────

def _mock(files: dict):
    return find_mock_and_dummy(_idx(files))


def test_mock_word_alone_never_reported():
    src = "# mock this later\nmock_mode = False\nDUMMY = 'x'\nplaceholder = 'a'\n\ndef f(stub):\n    return stub\n"
    assert _mock({"app/x.py": src}) == []


def test_production_importing_a_mock_module_but_not_tests_or_gated_code():
    files = {"app/service.py": "from tests.mocks import fake\n", "tests/mocks.py": "def fake():\n    return 1\n"}
    assert [f.rule_id for f in _mock(files)] == ["production_imports_mock_module"]
    assert _mock({"tests/test_a.py": "from tests.mocks import fake\n", "tests/mocks.py": "def fake():\n    return 1\n"}) == []
    gated = {"app/service.py": "import os\nfrom tests.mocks import fake\nif os.environ.get('NODE_ENV') == 'dev':\n    fake()\n",
             "tests/mocks.py": "def fake():\n    return 1\n"}
    assert [f.evidence_strength for f in _mock(gated)] == ["weak"]


def test_mock_dataset_must_be_records_and_must_be_used():
    used = "MOCK_USERS = [{'id': 1}, {'id': 2}]\n\ndef users():\n    return MOCK_USERS\n"
    assert [f.rule_id for f in _mock({"app/u.py": used})] == ["mock_dataset_used_in_production"]
    unused = "MOCK_USERS = [{'id': 1}, {'id': 2}]\n"
    assert _mock({"app/u.py": unused}) == []
    word_list = "_PLACEHOLDER_WORDS = {'changeme', 'example', 'dummy'}\n\ndef is_placeholder(v):\n    return v in _PLACEHOLDER_WORDS\n"
    assert _mock({"app/p.py": word_list}) == []
    flat_strings = "FAKE_NAMES = ['a', 'b', 'c']\n\ndef pick():\n    return FAKE_NAMES\n"
    assert _mock({"app/f.py": flat_strings}) == []


def test_literal_endpoint_rule_skips_health_config_and_real_work():
    lit = "from fastapi import APIRouter\nrouter = APIRouter()\n\n@router.get('/{p}')\ndef {n}():\n    return {{'a': 1, 'b': 2, 'c': 3}}\n"
    assert [f.rule_id for f in _mock({"app/r.py": lit.format(p="threats", n="list_threats")})] == ["endpoint_returns_literal"]
    for p, n in [("health", "health"), ("version", "get_version"), ("config", "get_config")]:
        assert _mock({"app/r.py": lit.format(p=p, n=n)}) == []
    real = "from fastapi import APIRouter\nrouter = APIRouter()\n\n@router.get('/threats')\ndef t():\n    return {'a': load(), 'b': 2, 'c': 3}\n"
    assert _mock({"app/r.py": real}) == []


def test_failure_fallback_distinguishes_fake_data_from_honest_degradation():
    tmpl = "import requests\n\ndef fetch_scan_results(u):\n    try:\n        return requests.get(u).json()\n    except Exception:\n        return {lit}\n"
    fake = tmpl.format(lit="{'status': 'ok', 'findings': [], 'score': 100}")
    assert [f.rule_id for f in _mock({"app/s.py": fake})] == ["fake_data_on_failure"]
    honest = [
        "{'available': False, 'reason': 'tool missing', 'findings': []}",       # says it failed
        "{'is_apk_like': False, 'files': [], 'counts': {}, 'libs': []}",        # empty default
        "{'error': 'boom', 'findings': [], 'engine': 'x'}",
    ]
    for lit in honest:
        assert _mock({"app/s.py": tmpl.format(lit=lit)}) == [], lit


def test_random_value_returned_as_data_but_not_ids_or_verdicts():
    bad = "import random\n\ndef fetch_metrics():\n    cpu = random.uniform(1, 90)\n    return {'cpu': cpu}\n"
    assert [f.rule_id for f in _mock({"app/m.py": bad})] == ["random_value_returned_as_data"]
    ids = "import random\n\ndef request_id():\n    return random.randint(1, 99)\n"
    assert _mock({"app/m.py": ids}) == []
    verdict = "import random\n\ndef check(u):\n    vulnerable = random.choice([True, False])\n    return vulnerable\n"
    assert _mock({"app/m.py": verdict}) == []        # covered by the proof-level random_verdict_assignment


def test_self_declared_fake_needs_admission_and_literal_return_not_design_words():
    fake = 'def get_price(sym):\n    """Mock price for now."""\n    return {"price": 10}\n'
    assert [f.rule_id for f in _mock({"app/p.py": fake})] == ["self_declared_fake_implementation"]
    design = 'def known_sigs():\n    # hardcoded list of signatures\n    return {"a": 1}\n'
    assert _mock({"app/p.py": design}) == []
    real = 'def get_price(sym):\n    """Mock price."""\n    return lookup(sym)\n'
    assert _mock({"app/p.py": real}) == []


def test_js_catch_fallback_random_metric_and_flags():
    catch = "export async function load() {\n  try { return await api(); } catch (e) { return MOCK_ITEMS; }\n}\n"
    assert [f.rule_id for f in _mock({"src/a.ts": catch})] == ["fake_data_on_failure"]
    rnd = "export const s = { latency: Math.random() * 100, id: Math.random() };\n"
    assert [f.evidence["field"] for f in _mock({"src/a.ts": rnd}) if f.rule_id == "random_value_as_metric"] == ["latency"]
    on = "export const USE_MOCK = process.env.NEXT_PUBLIC_USE_MOCK !== 'false';\n"
    off = "export const USE_MOCK = process.env.NEXT_PUBLIC_USE_MOCK === 'true';\n"
    assert [(f.rule_id, f.evidence_strength) for f in _mock({"src/a.ts": on})] == [("demo_mode_default_on", "strong")]
    assert [(f.rule_id, f.evidence_strength) for f in _mock({"src/a.ts": off})] == [("demo_mode_flag", "weak")]


def test_js_mock_dataset_requires_use_and_records():
    used = ("export const MOCK_ROWS = [{ id: 1, name: 'a' }, { id: 2, name: 'b' }, { id: 3, name: 'c' }];\n"
            "export const rows = MOCK_ROWS;\n")
    assert [f.rule_id for f in _mock({"src/data.ts": used})] == ["mock_dataset_used_in_production"]
    strings = "const MOCK_WORDS = ['alpha', 'beta', 'gamma', 'delta'];\nexport const w = MOCK_WORDS;\n"
    assert _mock({"src/data.ts": strings}) == []


def test_next_literal_route_requires_no_io():
    lit = ("import { NextResponse } from 'next/server';\nexport function GET() {\n"
           "  return NextResponse.json({ items: [1, 2, 3], total: 3, open: 12, closed: 40, critical: 2, name: 'static value here' });\n}\n")
    assert [f.rule_id for f in _mock({"app/api/threats/route.ts": lit})] == ["endpoint_returns_literal"]
    io = lit.replace("export function GET", "export async function GET").replace("return NextResponse", "const d = await db.q(); return NextResponse")
    assert _mock({"app/api/threats/route.ts": io}) == []
    assert _mock({"app/api/health/route.ts": lit}) == []


# ───────────────────────── secrets: shape checks ─────────────────────────

@pytest.mark.parametrize("value", [
    "ASIAQWERTYUIOPASDFGH",        # keyboard row
    "AKI\x411234567890ABCDEF",        # ascending run
    "AKI\x41ABCDEFGHIJKLMNOP",        # alphabet run
    "ghp_0123456789abcdefghijklmnopqrstuvwxyz",
])
def test_filler_values_are_sequential(value):
    assert _is_sequential(value)


@pytest.mark.parametrize("value", ["AKIA" + "Q3EGRZK7NTJ2XW4M", "ghp_" + "R7kQ2mZ9vX4tLp8Wn3Ys6Jd1Hc5Fb0GaUe2T", "f8Kq2vR9mZ4tL7wXp3Ns"])
def test_random_keys_are_not_sequential(value):
    assert not _is_sequential(value)


@pytest.mark.parametrize("value", ["confirmPassword", "auth.password.invalid", "DB_PASSWORD", "reset-password", "Password"])
def test_identifier_like_values_are_never_passwords(value):
    assert _is_identifier_like(value) or not is_credential_value("password", value)
    assert not is_credential_value("password", value)


@pytest.mark.parametrize("key,value", [
    ("password_selector", "input[type=password]"),
    ("token_header", "X-Auth-Token-2"),
    ("secret_name", "prod/db/secret1"),
    ("api_key_param", "api_key_1x"),
])
def test_fields_that_name_a_non_secret_are_skipped(key, value):
    assert not is_credential_value(key, value)


def test_real_passwords_still_detected():
    assert is_credential_value("DB_PASSWORD", "admin@2024")
    assert is_credential_value("password", "Winter2024")
    assert is_credential_value("client_secret", "f8Kq2vR9mZ4tL7wXp3Ns")


def _scan(line):
    return CodeAuditScanner()._scan_secrets(ExtractedFile("app/c.py", line, len(line)), line.splitlines())


def test_private_key_requires_a_body():
    header_only = "ERR = 'starts with -----BEGIN PRIVATE KEY----- here'"
    assert _scan(header_only) == []
    body = "KEY = '''-----BEGIN PRIVATE KEY-----\n" + "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7" + "\n'''"
    [f] = _scan(body)
    assert f.rule_id == "private_key_block" and f.evidence_strength == "proof"


def test_generic_openai_shape_is_not_proof_but_project_keys_are():
    generic = "k = 'sk-" + "Ab3dE6gH9jK2mN5pQ8sT1vW4yZ7bC0eF3hJ6"[:34] + "'"
    [f] = _scan(generic)
    assert f.evidence_strength == "strong"
    proj = "k = 'sk-proj-" + "Ab3dE6gH9jK2mN5pQ8sT1vW4yZ7bC0eF3hJ6kL9" + "'"
    [g] = _scan(proj)
    assert g.evidence_strength == "proof"


def test_slack_token_needs_workspace_id():
    assert _scan("t = 'xoxb-your-token-here-please'") == []
    [f] = _scan("t = 'xoxb-" + "263418507214-8350197264031-Zk3Qm8Rt1Wx5Yp9Ls2Nv7Hc4" + "'")
    assert f.rule_id == "slack_token"


def test_verdict_detector_ignores_comments_strings_and_prose():
    s = CodeAuditScanner()
    lines = [
        "# vulnerable = random.choice([True, False])",
        'CASE = "def f():\\n    vulnerable = random.choice([True])"',
        "`verdict = random.choice(x)` is a finding",
    ]
    for line in lines:
        assert s._scan_fabricated_verdicts(ExtractedFile("a.py", line, len(line)), [line]) == []
    real = "vulnerable = random.choice([True, False])"
    assert len(s._scan_fabricated_verdicts(ExtractedFile("a.py", real, len(real)), [real])) == 1


# ───────────────────────── verifier invariants ─────────────────────────

def _finding(**kw):
    base = dict(category="possible_fabricated_verdict", rule_id="always_true_validator", file="app/a.py", line=1,
                severity="high", description="d", evidence_strength="proof", evidence={})
    base.update(kw)
    return CodeAuditFinding(**base)


def _verify(findings, files=None):
    from siorf.code_audit.engine import CodeAuditEngine as E
    idx = _idx(files or {"app/a.py": "x = 1\n"})
    E()._apply_low_noise_triage(findings)
    verify_findings(idx, findings)
    return findings


def test_proof_in_production_is_confirmed_and_verified():
    [f] = _verify([_finding()])
    assert f.confidence_tier == "confirmed"
    assert f.evidence["verification"]["verdict"] == "verified"
    assert all(c["passed"] for c in f.evidence["verification"]["checks"])


def test_proof_logic_finding_in_tests_is_suppressed_but_provider_key_in_tests_needs_review():
    [logic] = _verify([_finding(file="tests/test_a.py")], {"tests/test_a.py": "x = 1\n"})
    assert logic.confidence_tier == "suppressed"
    [key] = _verify([_finding(category="possible_hardcoded_secret", rule_id="github_token", file="tests/test_a.py")],
                    {"tests/test_a.py": "x = 1\n"})
    assert key.confidence_tier == "needs_review"


def test_strong_never_confirmed_weak_never_shown():
    [strong, weak] = _verify([_finding(evidence_strength="strong"), _finding(evidence_strength="weak")])
    assert strong.confidence_tier == "needs_review"
    assert weak.confidence_tier == "suppressed"


def test_null_object_validator_is_demoted():
    [f] = _verify([_finding(evidence={"class": "AllowAllPolicy"})])
    assert f.confidence_tier == "needs_review"
    [g] = _verify([_finding(evidence={"class": "TokenVerifier"})])
    assert g.confidence_tier == "confirmed"


def test_dead_file_claim_suppressed_next_to_dynamic_loading():
    files = {"app/loader.py": "import importlib\ndef load(n):\n    return importlib.import_module(n)\n",
             "app/plugin.py": "x = 1\n"}
    f = _finding(category="possible_orphaned_code", rule_id="unimported_file", file="app/plugin.py", evidence_strength="strong")
    [out] = _verify([f], files)
    assert out.confidence_tier == "suppressed" and "dynamic_import_in_package" in out.noise_reasons


def test_no_confirmed_finding_without_verified_verdict_anywhere():
    findings = _verify([_finding(), _finding(file="docs/a.md"), _finding(evidence_strength="strong"),
                        _finding(file="tests/t.py")], {"app/a.py": "x=1\n", "docs/a.md": "x\n", "tests/t.py": "x=1\n"})
    for f in findings:
        if f.confidence_tier == "confirmed":
            assert f.evidence["verification"]["verdict"] == "verified"
            assert f.evidence_strength == "proof"


# ───────────────────────── engine end to end ─────────────────────────

def test_engine_reports_coverage_and_verification_summary():
    res = asyncio.run(CodeAuditEngine(config={"git_blame_enabled": False}).analyze_upload(_zip({
        "main.py": "from service import run\nif __name__ == '__main__':\n    run()\n",
        "service.py": "import json\n\ndef run():\n    return 1\n    print('never')\n",
        "legacy.py": "def old():\n    return 1\n",
    }), "r.zip"))
    assert res["analysis_coverage"]["entrypoints_found"] >= 1
    shown = {(f["rule_id"], f["file"]): f for f in res["findings"] if f["confidence_tier"] != "suppressed"}
    assert shown[("unused_import", "service.py")]["confidence_tier"] == "confirmed"
    assert shown[("unreachable_code", "service.py")]["confidence_tier"] == "confirmed"
    assert shown[("unimported_file", "legacy.py")]["confidence_tier"] == "needs_review"
    assert res["verification_summary"].get("verified", 0) >= 2
    for f in shown.values():
        assert f["evidence"]["verification"]["verdict"] in {"verified", "unverified"}
        assert f["evidence"]["checked"]


def test_engine_disabling_dead_code_turns_off_file_level_analysis():
    res = asyncio.run(CodeAuditEngine(config={"git_blame_enabled": False, "orphan_detection_enabled": False}).analyze_upload(_zip({
        "main.py": "if __name__ == '__main__':\n    pass\n", "legacy.py": "import json\n",
    }), "r.zip"))
    assert not res["analysis_coverage"]["file_level_dead_code_analysis"]
    assert not [f for f in res["findings"] if f["category"] == "possible_orphaned_code"]


# ───────────────────────── recall extensions + inline suppression ─────────────────────────

def test_prose_string_does_not_count_as_using_an_import():
    src = "from pathlib import Path\n\nparser.add_argument('--yaml', help='Path to YAML test file')\n"
    assert [f.evidence["name"] for f in find_dead_code(_idx({"cli_tool.py": src})) if f.rule_id == "unused_import"] == ["Path"]
    forward_ref = "from typing import List\n\ndef f(x: 'List[int]') -> None:\n    return None\n"
    assert not [f for f in find_dead_code(_idx({"a.py": forward_ref})) if f.rule_id == "unused_import"]


def test_docstring_mentioning_name_does_not_hide_unused_import():
    src = 'from typing import List\n\ndef f():\n    """List of items."""\n    return 1\n'
    assert [f.evidence["name"] for f in find_dead_code(_idx({"a.py": src})) if f.rule_id == "unused_import"] == ["List"]


def test_function_level_import_is_checked_in_its_own_scope():
    src = ("def a():\n    import json\n    return 1\n\n"
           "def b():\n    import json\n    return json.dumps({})\n")
    hits = [(f.line, f.evidence["scope"]) for f in find_dead_code(_idx({"m.py": src})) if f.rule_id == "unused_import"]
    assert hits == [(2, "function")]


def test_js_unused_local_declaration_only_when_not_exported_or_used():
    src = ("function helper() { return 1; }\nconst DEAD = 5;\nconst used = 2;\n"
           "export function api() { return used; }\nexport const kept = 1;\nfunction listed() {}\nexport { listed };\n")
    names = {f.evidence["name"] for f in find_dead_code(_idx({"src/a.ts": src})) if f.rule_id == "unused_local_declaration"}
    assert names == {"helper", "DEAD"}


def test_inline_audit_ignore_requires_a_reason():
    base = {"app/a.py": "x = 1\n"}
    ok = {"app/a.py": "password = 'Passw0rd!'  # audit-ignore: lab target credential\n"}
    bare = {"app/a.py": "password = 'Passw0rd!'  # audit-ignore\n"}
    above = {"app/a.py": "# audit-ignore: lab target credential\npassword = 'Passw0rd!'\n"}
    f = lambda files, line: _verify([_finding(category="possible_hardcoded_secret", rule_id="hardcoded_password",
                                              file="app/a.py", line=line, evidence_strength="strong")], files)[0]
    assert f(ok, 1).confidence_tier == "suppressed"
    assert f(ok, 1).evidence["suppression"]["reason"] == "lab target credential"
    assert f(above, 2).confidence_tier == "suppressed"
    assert f(bare, 1).confidence_tier == "needs_review"      # no reason -> not honoured
    assert f(base, 1).confidence_tier == "needs_review"
