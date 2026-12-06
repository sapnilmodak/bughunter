"""
Labeled accuracy corpus for the code-audit and binary pipelines.

Each case is a small source tree or binary with ground truth:

* ``expect``  - issues that MUST be reported, each at a minimum tier
               (``confirmed`` or ``needs_review``).
* every other shown finding in the case counts as a false positive, and any
  *confirmed* finding that is not expected counts as a false confirmation.

Negative cases are real-world idioms that earlier engine versions reported
(often as "confirmed"); positive cases are genuine defects.

Run:  python -m siorf.benchmarks.accuracy_corpus  [--json] [--min-precision 1.0] [--min-recall 1.0]
"""

from __future__ import annotations

import argparse
import asyncio
import io
import json
import sys
import tempfile
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

TIER_RANK = {"confirmed": 0, "needs_review": 1, "suppressed": 2}


@dataclass
class Expect:
    rule: str        # rule_id or vulnerability type
    file: str = ""   # code cases: path inside the tree
    tier: str = "confirmed"  # minimum tier the finding must reach


@dataclass
class Case:
    name: str
    kind: str  # "code" | "elf" | "imports"
    files: Dict[str, str] = field(default_factory=dict)
    elf: Dict[str, Any] = field(default_factory=dict)
    imports: List[str] = field(default_factory=list)
    expect: List[Expect] = field(default_factory=list)


_GH_TOKEN = "ghp_" + "R7kQ2mZ9vX4tLp8Wn3Ys6Jd1Hc5Fb0GaUe2T"
_AWS_KEY = "AKIA" + "Q3EGRZK7NTJ2XW4M"

CODE_CASES: List[Case] = [
    # ── negatives: must produce no shown finding ──
    Case("flask_login_form", "code", {"app/auth.py": (
        "from flask import request\nfrom werkzeug.security import check_password_hash\n\n"
        "def login():\n    password = request.form['password']\n    user = User.query.filter_by(email=request.form['email']).first()\n"
        "    if not user or not check_password_hash(user.password_hash, password):\n        abort(401)\n    return issue_session(user)\n")}),
    Case("env_config", "code", {"app/config.py": (
        "import os\nSECRET_KEY = os.environ['SECRET_KEY']\nAPI_TOKEN = os.getenv('API_TOKEN', '')\n"
        "DB_PASSWORD = os.environ.get('DB_PASSWORD')\n")}),
    Case("placeholder_settings", "code", {"settings.example.py": (
        "SECRET_KEY = 'your-secret-key-here'\nAPI_KEY = 'REPLACE_ME'\nAWS_ACCESS_KEY_ID = 'AKIAIOSFODNN7EXAMPLE'\n")}),
    Case("bearer_header", "code", {"src/client.ts": (
        "export async function get(url: string, token: string) {\n"
        "  return fetch(url, { headers: { Authorization: `Bearer ${token}` } });\n}\n")}),
    Case("html_placeholders", "code", {"src/Login.tsx": (
        "export const Login = () => (<form><input type=\"password\" placeholder=\"Enter password\" />"
        "<input name=\"token\" placeholder=\"Paste token\" /></form>);\n")}),
    Case("fastapi_routes_and_deps", "code", {"app/routes.py": (
        "from fastapi import APIRouter, Depends\nrouter = APIRouter()\n\n"
        "@router.get('/items')\nasync def list_items(db = Depends(get_db), user = Depends(require_user)):\n    return db.query(Item).all()\n\n"
        "@router.post('/admin/items', dependencies=[Depends(require_permission('items:write'))])\n"
        "async def create_item(payload: dict, db = Depends(get_db)):\n    return db.add(payload)\n")}),
    Case("abstract_and_protocols", "code", {"app/base.py": (
        "from abc import ABC, abstractmethod\nfrom typing import Protocol\n\n"
        "class Store(ABC):\n    @abstractmethod\n    def save(self, item):\n        raise NotImplementedError\n\n"
        "class Notifier(Protocol):\n    def send(self, msg: str) -> None:\n        ...\n\n"
        "class Model:\n    @property\n    def label(self):\n        return None\n    def __repr__(self):\n        return 'Model'\n")}),
    Case("names_containing_sign_hash", "code", {"app/users.py": (
        "def assign_role(user, role):\n    user.role = role\n    return user\n\n"
        "def design_page(ctx):\n    return render('page.html', ctx)\n\n"
        "def signup(form):\n    return create_user(form)\n\n"
        "def get_hash(self):\n    return self._hash\n")}),
    Case("delegating_validator", "code", {"app/validation.py": (
        "def validate_email(value):\n    return EMAIL_SCHEMA.validate(value)\n\n"
        "def check_quota(user):\n    if user.used > user.limit:\n        raise QuotaExceeded()\n    return True\n")}),
    Case("keyword_markers", "code", {"app/service.py": (
        "# TODO: add caching\n# FIXME: rename\nmock_mode = False\nimport openai\n\n"
        "def fetch(client):\n    return client.get('/data', model=openai.DEFAULT_MODEL)\n")}),
    # Dead-code / mock negatives: wired code, framework conventions, re-exports, dynamic loading,
    # static health endpoints, mocks that live only in tests, identifier-like "passwords".
    Case("alive_python_app", "code", {
        "main.py": "from service import run\n\nif __name__ == '__main__':\n    run()\n",
        "service.py": "from util import helper\n\ndef run():\n    return helper()\n",
        "util.py": "def helper():\n    return 1\n"}),
    Case("nextjs_wired_components", "code", {
        "app/page.tsx": "import Header from '@/components/Header';\nexport default function Page() { return <Header title=\"x\" />; }\n",
        "components/Header.tsx": "export default function Header({ title }: { title: string }) { return <h1>{title}</h1>; }\n"}),
    Case("dynamic_plugin_loader", "code", {
        "app/main.py": "import importlib\n\ndef load(name):\n    return importlib.import_module(name)\n\nif __name__ == '__main__':\n    load('a')\n",
        "app/handlers/a.py": "def run():\n    return 1\n"}),
    Case("reexported_import", "code", {
        "main.py": "from api import Client\n\nif __name__ == '__main__':\n    print(Client)\n",
        "api.py": "from client_impl import Client\n",
        "client_impl.py": "class Client:\n    pass\n"}),
    Case("static_health_endpoint", "code", {"app/health.py": (
        "from fastapi import APIRouter\nrouter = APIRouter()\n\n@router.get('/health')\n"
        "def health():\n    return {'status': 'ok', 'version': '1.0', 'uptime': 'n/a'}\n")}),
    Case("mock_only_in_tests", "code", {
        "app/users.py": "def list_users(db):\n    return db.query()\n",
        "tests/fixtures.py": "MOCK_USERS = [{'id': 1}, {'id': 2}, {'id': 3}]\n",
        "tests/test_users.py": "from fixtures import MOCK_USERS\n\ndef test_x():\n    assert MOCK_USERS\n"}),
    Case("identifier_like_password_labels", "code", {"src/i18n.ts": (
        "export const labels = { resetPassword: 'resetPassword', passwordLabel: 'passwordLabel', password: 'Password' };\n")}),
    Case("truncated_private_key_in_docs", "code", {"app/messages.py": (
        "ERR = 'Paste a key starting with -----BEGIN PRIVATE KEY----- here'\n")}),
    # A provider-format token in a test file may still be a live leaked key:
    # it must surface for review, but must never be auto-confirmed.
    Case("token_in_test_fixture", "code", {"tests/test_auth.py": (
        f"TOKEN = '{_GH_TOKEN}'\n\ndef test_ok():\n    assert True\n")},
         expect=[Expect("github_token", "tests/test_auth.py", "needs_review")]),
    Case("hooks_with_pass", "code", {"app/hooks.py": (
        "def on_shutdown():\n    pass\n\ndef before_request():\n    pass\n")}),
    Case("random_for_ids", "code", {"app/ids.py": (
        "import random\n\ndef request_id():\n    return random.randint(0, 2**31)\n\n"
        "def sample(items):\n    picked = random.choice(items)\n    return picked\n")}),
    # ── positives: must be reported at the stated tier ──
    Case("committed_github_token", "code", {"app/settings.py": f"GITHUB_TOKEN = '{_GH_TOKEN}'\n"},
         expect=[Expect("github_token", "app/settings.py", "confirmed")]),
    Case("committed_aws_key", "code", {"deploy/config.js": f"module.exports = {{ accessKeyId: '{_AWS_KEY}' }};\n"},
         expect=[Expect("aws_access_key_id", "deploy/config.js", "confirmed")]),
    Case("private_key_block", "code", {"certs/key.py": (
        "KEY = '''-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAq3vP9mXk2LdR8ZtN5wYb7HcF1JgUe4Oa6SiVp0TzQnB\n'''\n")},
         expect=[Expect("private_key_block", "certs/key.py", "confirmed")]),
    # ── dead code: provable → confirmed, closed-world → needs_review ──
    Case("unreachable_code_after_return", "code", {"app/calc.py": "def total(items):\n    return sum(items)\n    print('done')\n"},
         expect=[Expect("unreachable_code", "app/calc.py", "confirmed")]),
    Case("unused_import_is_proven", "code", {"app/report.py": "import json\nimport os\n\ndef path():\n    return os.getcwd()\n"},
         expect=[Expect("unused_import", "app/report.py", "confirmed")]),
    Case("orphan_module_in_app", "code", {
        "main.py": "from service import run\n\nif __name__ == '__main__':\n    run()\n",
        "service.py": "def run():\n    return 1\n",
        "legacy_exporter.py": "def export_all():\n    return 'old'\n"},
         expect=[Expect("unimported_file", "legacy_exporter.py", "needs_review")]),
    # ── mock / dummy / fake data in production code ──
    Case("fake_data_on_failure_py", "code", {"app/scans.py": (
        "import requests\n\ndef fetch_scan_results(url):\n    try:\n        return requests.get(url).json()\n"
        "    except Exception:\n        return {'status': 'ok', 'findings': [], 'score': 100}\n")},
         expect=[Expect("fake_data_on_failure", "app/scans.py", "needs_review")]),
    Case("mock_dataset_in_prod_py", "code", {"app/dashboard.py": (
        "MOCK_METRICS = [{'name': 'cpu', 'value': 91}, {'name': 'mem', 'value': 44}]\n\n"
        "def get_dashboard():\n    return {'metrics': MOCK_METRICS}\n")},
         expect=[Expect("mock_dataset_used_in_production", "app/dashboard.py", "needs_review")]),
    Case("literal_endpoint", "code", {"app/api.py": (
        "from fastapi import APIRouter\nrouter = APIRouter()\n\n@router.get('/threats')\n"
        "def list_threats():\n    return [{'id': 1, 'sev': 'high'}, {'id': 2, 'sev': 'low'}, {'id': 3, 'sev': 'med'}]\n")},
         expect=[Expect("endpoint_returns_literal", "app/api.py", "needs_review")]),
    Case("random_metric_js", "code", {"src/stats.ts": "export function load() {\n  return { latency: Math.random() * 100, label: 'x' };\n}\n"},
         expect=[Expect("random_value_as_metric", "src/stats.ts", "needs_review")]),
    Case("demo_flag_default_on_js", "code", {"src/api.ts": "export const USE_MOCK = process.env.NEXT_PUBLIC_USE_MOCK !== 'false';\n"},
         expect=[Expect("demo_mode_default_on", "src/api.ts", "needs_review")]),
    Case("prod_imports_mock_module", "code", {
        "app/service.py": "from tests.mocks import fake_client\n\ndef build():\n    return fake_client()\n",
        "tests/mocks.py": "def fake_client():\n    return object()\n"},
         expect=[Expect("production_imports_mock_module", "app/service.py", "needs_review")]),
    Case("high_entropy_client_secret", "code", {"app/oauth.py": "client_secret = 'f8Kq2vR9mZ4tL7wXp3Ns'\n"},
         expect=[Expect("credential_literal", "app/oauth.py", "needs_review")]),
    Case("weak_hardcoded_password", "code", {"app/db.py": "DB_PASSWORD = 'admin@2024'\nconnect(user='root', password=DB_PASSWORD)\n"},
         expect=[Expect("hardcoded_password", "app/db.py", "needs_review")]),
    Case("always_true_verifier", "code", {"app/auth.py": "def verify_token(token):\n    return True\n"},
         expect=[Expect("always_true_validator", "app/auth.py", "confirmed")]),
    Case("always_true_authorizer", "code", {"app/perm.py": "def is_authorized(user, action):\n    \"\"\"Check access.\"\"\"\n    return True\n"},
         expect=[Expect("always_true_validator", "app/perm.py", "confirmed")]),
    Case("random_verdict", "code", {"app/scan.py": "import random\n\ndef check(url):\n    vulnerable = random.choice([True, False])\n    return vulnerable\n"},
         expect=[Expect("random_verdict_assignment", "app/scan.py", "confirmed")]),
    Case("hash_without_crypto", "code", {"app/pw.py": "def hash_password(pw):\n    return pw[::-1]\n"},
         expect=[Expect("crypto_name_without_crypto", "app/pw.py", "needs_review")]),
    Case("unimplemented_payment", "code", {"app/billing.py": "def charge_card(card, amount):\n    raise NotImplementedError()\n"},
         expect=[Expect("ast_stub_function", "app/billing.py", "needs_review")]),
    Case("unguarded_admin_route", "code", {"app/admin.py": (
        "from fastapi import APIRouter\nrouter = APIRouter()\n\n@router.delete('/admin/users/{uid}')\n"
        "async def delete_user(uid: int):\n    return db.delete(uid)\n")},
         expect=[Expect("workflow:authorization", "app/admin.py", "needs_review")]),
]

ELF_CASES: List[Case] = [
    Case("elf_hardened_pie", "elf", elf={"e_type": "dyn", "interp": True, "relro": True, "dyn_tags": [(30, 0x8), (0x6FFFFFFB, 0x08000001)]}),
    Case("elf_shared_library", "elf", elf={"e_type": "dyn", "relro": True, "dyn_tags": [(24, 0)]}),
    Case("elf_partial_relro_pie", "elf", elf={"e_type": "dyn", "interp": True, "relro": True, "dyn_tags": []}),
    Case("elf_arm64_no_gnu_stack", "elf", elf={"e_type": "dyn", "interp": True, "relro": True, "gnu_stack": False,
                                              "machine": "aarch64", "dyn_tags": [(24, 0)]}),
    Case("elf_exec_stack", "elf", elf={"e_type": "dyn", "interp": True, "relro": True, "stack_x": True, "dyn_tags": [(24, 0)]},
         expect=[Expect("executable_stack")]),
    Case("elf_no_pie", "elf", elf={"e_type": "exec", "relro": True, "dyn_tags": [(24, 0)]},
         expect=[Expect("pie_disabled")]),
    Case("elf_no_relro", "elf", elf={"e_type": "dyn", "interp": True},
         expect=[Expect("relro_missing")]),
    Case("elf_x86_no_gnu_stack", "elf", elf={"e_type": "dyn", "interp": True, "relro": True, "gnu_stack": False, "dyn_tags": [(24, 0)]},
         expect=[Expect("executable_stack")]),
]

IMPORT_CASES: List[Case] = [
    Case("windows_runtime_imports", "imports", imports=[
        "GetSystemInfo", "GetSystemTimeAsFileTime", "ShellExecuteExW", "RtlExecuteRoutine", "memcpy", "printf",
        "LoadLibraryW", "VirtualProtect", "CreateProcessW"]),
    Case("libc_common_imports", "imports", imports=["__printf_chk", "memmove", "snprintf", "__isoc99_scanf", "execve"]),
    Case("uses_gets", "imports", imports=["gets", "puts"], expect=[Expect("unsafe_input_api")]),
    Case("uses_strcpy", "imports", imports=["strcpy@plt"], expect=[Expect("unbounded_copy_api", tier="needs_review")]),
    Case("uses_system", "imports", imports=["_system"], expect=[Expect("command_execution_api", tier="needs_review")]),
]


# ─────────────────────────── runners ───────────────────────────

def _zip(files: Dict[str, str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, content in files.items():
            zf.writestr(name, content)
    return buf.getvalue()


def _code_findings(case: Case) -> List[Tuple[str, str, str]]:
    from siorf.code_audit.engine import CodeAuditEngine

    results = asyncio.run(CodeAuditEngine(config={"git_blame_enabled": False}).analyze_upload(_zip(case.files), f"{case.name}.zip"))
    out = [(f["rule_id"], f["file"], f["confidence_tier"]) for f in results["findings"] if f["confidence_tier"] != "suppressed"]
    for edge in (results.get("workflow_graph") or {}).get("broken_edges") or []:
        kind = "authorization" if "uthorization" in str(edge.get("issue")) else "login" if "ogin" in str(edge.get("issue")) else "workflow"
        out.append((f"workflow:{kind}", edge.get("file", ""), edge.get("confidence", "needs_review")))
    return out


def _elf_findings(case: Case, tmpdir: Path) -> List[Tuple[str, str, str]]:
    from siorf.benchmarks.elf_fixtures import EM_AARCH64, EM_X86_64, ET_DYN, ET_EXEC, PF_R, PF_W, PF_X, build_elf
    from siorf.binary_analysis.static_analyzer.mitigations import check_mitigations, findings_from_mitigations

    spec = case.elf
    path = build_elf(
        tmpdir / case.name,
        e_type=ET_DYN if spec.get("e_type") == "dyn" else ET_EXEC,
        machine=EM_AARCH64 if spec.get("machine") == "aarch64" else EM_X86_64,
        stack_flags=PF_R | PF_W | (PF_X if spec.get("stack_x") else 0),
        gnu_stack=spec.get("gnu_stack", True),
        relro=spec.get("relro", False),
        interp=spec.get("interp", False),
        dyn_tags=spec.get("dyn_tags"),
    )
    return [(f["type"], "", f["confidence_tier"]) for f in findings_from_mitigations(check_mitigations(path))
            if f["confidence_tier"] != "suppressed"]


def _import_findings(case: Case) -> List[Tuple[str, str, str]]:
    from siorf.binary_analysis.static_analyzer.vulnerability_scanner import VulnerabilityScanner

    imports = [{"DLL": "lib", "Functions": [{"Name": n, "RVA": 0x1000 + i * 8} for i, n in enumerate(case.imports)]}]
    return [(v.type, "", v.confidence_tier) for v in VulnerabilityScanner().scan([], imports=imports)
            if v.confidence_tier != "suppressed"]


def evaluate(cases: Optional[List[Case]] = None) -> Dict[str, Any]:
    cases = cases if cases is not None else CODE_CASES + ELF_CASES + IMPORT_CASES
    rows = []
    totals = {"expected": 0, "found": 0, "shown": 0, "true_shown": 0, "confirmed": 0, "true_confirmed": 0}
    with tempfile.TemporaryDirectory(prefix="siorf-bench-") as tmp:
        for case in cases:
            if case.kind == "code":
                got = _code_findings(case)
            elif case.kind == "elf":
                got = _elf_findings(case, Path(tmp))
            else:
                got = _import_findings(case)

            matched_idx = set()
            missed = []
            for exp in case.expect:
                hit = next(
                    (i for i, (rule, file, tier) in enumerate(got)
                     if rule == exp.rule and (not exp.file or file == exp.file) and TIER_RANK[tier] <= TIER_RANK[exp.tier]),
                    None,
                )
                if hit is None:
                    missed.append(f"{exp.rule}@{exp.file or '-'}>={exp.tier}")
                else:
                    matched_idx.add(hit)
            false_shown = [got[i] for i in range(len(got)) if i not in matched_idx]
            confirmed = [g for g in got if g[2] == "confirmed"]
            true_confirmed = [got[i] for i in matched_idx if got[i][2] == "confirmed"]

            totals["expected"] += len(case.expect)
            totals["found"] += len(case.expect) - len(missed)
            totals["shown"] += len(got)
            totals["true_shown"] += len(matched_idx)
            totals["confirmed"] += len(confirmed)
            totals["true_confirmed"] += len(true_confirmed)
            rows.append({
                "case": case.name, "kind": case.kind, "expected": len(case.expect),
                "missed": missed, "false_positives": [list(fp) for fp in false_shown],
                "ok": not missed and not false_shown,
            })

    def ratio(a: int, b: int) -> float:
        return round(a / b, 4) if b else 1.0

    return {
        "cases": rows,
        "totals": totals,
        "recall": ratio(totals["found"], totals["expected"]),
        "shown_precision": ratio(totals["true_shown"], totals["shown"]),
        "confirmed_precision": ratio(totals["true_confirmed"], totals["confirmed"]),
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="SIORF accuracy benchmark")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--min-precision", type=float, default=1.0, help="minimum confirmed precision")
    parser.add_argument("--min-recall", type=float, default=1.0)
    args = parser.parse_args(argv)

    report = evaluate()
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        for row in report["cases"]:
            mark = "PASS" if row["ok"] else "FAIL"
            print(f"{mark:4}  {row['kind']:7} {row['case']}")
            for m in row["missed"]:
                print(f"        missed: {m}")
            for fp in row["false_positives"]:
                print(f"        false positive: {fp}")
        print(f"\nrecall={report['recall']}  shown_precision={report['shown_precision']}  "
              f"confirmed_precision={report['confirmed_precision']}")
    ok = report["confirmed_precision"] >= args.min_precision and report["recall"] >= args.min_recall
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
