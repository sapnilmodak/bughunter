"""
Accuracy regression tests for the code-audit pipeline.

Each "noise" case below is a pattern that used to be reported (often as
"confirmed") although it is not a defect; each "real" case is a defect that
must still be reported, at the right tier.
"""

import asyncio
import io
import json
import zipfile

import httpx
import pytest

from siorf.code_audit.ast_detectors import ASTHonestyScanner, name_tokens
from siorf.code_audit.deep_review import (
    VERDICT_BLOCKED,
    VERDICT_CLEAR,
    VERDICT_REVIEW,
    VERDICT_UNPROVEN,
    build_pr_comments,
    dependency_risk,
    final_verdict,
    npm_lock_versions,
)
from siorf.code_audit.detectors import CodeAuditScanner
from siorf.code_audit.engine import CodeAuditEngine
from siorf.code_audit.sca_enrichment import advisory_severity, cvss3_base_score, enrich_dependency_risk_with_osv
from siorf.code_audit.tree_walker import ExtractedFile


def _file(path: str, content: str) -> ExtractedFile:
    return ExtractedFile(path=path, content=content, size_bytes=len(content))


def _zip(files: dict) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, content in files.items():
            zf.writestr(name, content)
    return buf.getvalue()


def _run_engine(files: dict) -> dict:
    engine = CodeAuditEngine(config={"git_blame_enabled": False})
    return asyncio.run(engine.analyze_upload(_zip(files), "repo.zip"))


def _shown(results: dict) -> list:
    return [f for f in results["findings"] if f["confidence_tier"] != "suppressed"]


# ─────────────────────────── secrets ───────────────────────────

AWS_KEY = "AKIA" + "Q3EGRZK7NTJ2XW4M"  # shape-valid, not a published example key
GENERIC_LITERAL = "f8Kq2vR9mZ4tL7wXp3Ns"


@pytest.mark.parametrize("line", [
    'password = request.form["password"]',
    'token = os.environ["API_TOKEN"]',
    'api_key = os.getenv("API_KEY", "")',
    'headers["Authorization"] = f"Bearer {token}"',
    'password: str = Field(..., min_length=8)',
    'SECRET_KEY = "your-secret-key-here"',
    'api_key = "REPLACE_ME"',
    'aws_key = "AKI\x41IOSFODNN7EXAMPLE"',  # AWS documentation example key
    'password = "password"',
    'db_password = "${DB_PASSWORD}"',
    'api_token = "aaaaaaaaaaaa"',
    '<input type="password" placeholder="Enter password" />',
])
def test_secret_noise_is_not_reported(line):
    findings = CodeAuditScanner()._scan_secrets(_file("app/config.py", line), [line])
    assert findings == []


@pytest.mark.parametrize("line", [
    'password = "password123"',
    'ADMIN_PASSWORD = "admin@2024"',
    "db_passwd: 'archiveSecretValue1'",
])
def test_hardcoded_password_needs_review_even_if_weak(line):
    # Human-chosen passwords are low-entropy; they are still CWE-798.
    [finding] = CodeAuditScanner()._scan_secrets(_file("app/config.py", line), [line])
    assert finding.rule_id == "hardcoded_password"
    assert finding.evidence_strength == "strong"


def test_provider_key_is_proof():
    line = f'AWS_ACCESS_KEY_ID = "{AWS_KEY}"'
    [finding] = CodeAuditScanner()._scan_secrets(_file("app/settings.py", line), [line])
    assert finding.rule_id == "aws_access_key_id"
    assert finding.evidence_strength == "proof"
    assert AWS_KEY not in finding.snippet  # value is redacted


def test_generic_high_entropy_literal_needs_review():
    line = f'client_secret = "{GENERIC_LITERAL}"'
    [finding] = CodeAuditScanner()._scan_secrets(_file("app/settings.py", line), [line])
    assert finding.rule_id == "credential_literal"
    assert finding.evidence_strength == "strong"


# ─────────────────────────── AST ───────────────────────────

def _ast(src: str, path: str = "app/service.py"):
    return ASTHonestyScanner().scan_file(_file(path, src))


def test_name_tokens():
    assert name_tokens("verifySignature") == ["verify", "signature"]
    assert name_tokens("assign_role") == ["assign", "role"]


@pytest.mark.parametrize("src", [
    "def assign_role(user, role):\n    user.role = role\n",
    "def design_page():\n    return render('x')\n",
    "def signup(form):\n    return create(form)\n",
    "def get_hash(self):\n    return self._hash\n",
    "from abc import ABC, abstractmethod\nclass Base(ABC):\n    @abstractmethod\n    def run(self):\n        raise NotImplementedError\n",
    "from typing import Protocol\nclass P(Protocol):\n    def run(self) -> None:\n        ...\n",
    "class C:\n    @property\n    def name(self):\n        return None\n",
    "class C:\n    def __repr__(self):\n        return 'C'\n",
    "def validate_email(value):\n    return validator.validate(value)\n",
    "def on_shutdown():\n    pass\n",
])
def test_ast_noise_is_not_shown(src):
    shown = [f for f in _ast(src) if f.evidence_strength != "weak"]
    assert shown == [], [(f.rule_id, f.description) for f in shown]


def test_fastapi_dependency_param_is_not_unused():
    src = "def list_items(db = Depends(get_db), user = Depends(require_user)):\n    return db.query()\n"
    assert not [f for f in _ast(src) if f.rule_id == "unused_parameter" and "user" in f.evidence["unused_parameters"]]


def test_always_true_validator_is_proof():
    [finding] = _ast("def verify_token(token):\n    return True\n")
    assert finding.rule_id == "always_true_validator"
    assert finding.evidence_strength == "proof"


def test_concrete_not_implemented_is_strong():
    [finding] = [f for f in _ast("def charge_card(amount):\n    raise NotImplementedError()\n") if f.rule_id == "ast_stub_function"]
    assert finding.evidence_strength == "strong"


def test_hash_password_without_crypto_is_strong():
    findings = [f for f in _ast("def hash_password(pw):\n    return pw\n") if f.rule_id == "crypto_name_without_crypto"]
    assert findings and findings[0].evidence_strength == "strong"


# ─────────────────────────── engine end-to-end ───────────────────────────

def test_engine_end_to_end_tiers_and_verdict():
    results = _run_engine({
        "app/auth.py": "def verify_token(token):\n    return True\n",
        "app/routes.py": (
            "from fastapi import APIRouter\nrouter = APIRouter()\n\n"
            "@router.get('/items')\ndef list_items():\n    return []\n"
        ),
        "app/util.py": "# TODO: tidy\nmock_mode = False\nimport openai\n",
        "app/settings.py": f'AWS_ACCESS_KEY_ID = "{AWS_KEY}"\n',
        "tests/test_auth.py": f'AWS_ACCESS_KEY_ID = "{AWS_KEY}"\ndef test_x():\n    pass\n',
    })
    shown = _shown(results)
    by_rule = {(f["rule_id"], f["file"]): f for f in shown}

    assert by_rule[("always_true_validator", "app/auth.py")]["confidence_tier"] == "confirmed"
    assert by_rule[("aws_access_key_id", "app/settings.py")]["confidence_tier"] == "confirmed"
    # Same key inside tests/ is demoted, never confirmed.
    assert by_rule[("aws_access_key_id", "tests/test_auth.py")]["confidence_tier"] == "needs_review"
    # Decorated route is not "orphaned"; keyword markers are not shown.
    assert not any(f["rule_id"] == "unreferenced_symbol" and "list_items" in f["snippet"] for f in shown)
    assert not any(f["rule_id"] in {"todo_fixme", "mock_keyword", "openai_sdk_import"} for f in shown)
    # Suppressed items are still kept in the raw list for export.
    assert results["review_buckets"]["suppressed"] >= 3
    assert results["final_verdict"] == VERDICT_BLOCKED
    assert all(c["confidence"] in {"confirmed", "needs_review"} for c in results["pr_comments"])


def test_engine_keyword_only_repo_is_not_blocked():
    results = _run_engine({
        "src/app.py": "# TODO later\nplaceholder = 'x'\npassword = request.form['password']\n",
        "tests/test_app.py": "def test_ok():\n    assert True\n",
        ".github/workflows/ci.yml": "steps:\n  - run: pytest\n",
    })
    assert _shown(results) == []
    assert results["final_verdict"] != VERDICT_BLOCKED
    assert results["honesty_score"] == 100


# ─────────────────────────── verdict ───────────────────────────

def test_verdict_requires_confirmed_high():
    review_only = [{"confidence": "needs_review", "severity": "critical"}]
    assert final_verdict(review_only, [], []) == VERDICT_UNPROVEN
    assert final_verdict([], [{"file": "a.py"}], ["no tests"]) == VERDICT_UNPROVEN
    assert final_verdict([{"confidence": "confirmed", "severity": "medium"}, *review_only], [], []) == VERDICT_REVIEW
    assert final_verdict([{"confidence": "confirmed", "severity": "high"}], [], []) == VERDICT_BLOCKED
    assert final_verdict([], [], []) == VERDICT_CLEAR


def test_pr_comments_drop_suppressed_and_default_untriaged_to_review():
    comments = build_pr_comments({
        "code_audit": {"findings": [
            {"file": "a.py", "line": 1, "severity": "high", "confidence_tier": "suppressed", "description": "x"},
            {"file": "b.py", "line": 2, "severity": "high", "confidence_tier": "confirmed", "description": "y"},
        ]},
        "sast": {"findings": [{"file": "c.py", "line": 3, "severity": "high", "description": "z"}]},
    })
    assert [(c["file"], c["confidence"]) for c in comments] == [("b.py", "confirmed"), ("c.py", "needs_review")]


def test_admin_route_guard_is_checked_per_file():
    results = _run_engine({
        "app/admin_routes.py": "@router.get('/admin/users')\ndef users():\n    return db.all()\n",
        "app/other.py": "def authorize(x):\n    return require_permission(x)\n",
    })
    gaps = results["workflow_graph"]["broken_edges"]
    assert any(g["file"] == "app/admin_routes.py" for g in gaps)


# ─────────────────────────── dependencies / OSV ───────────────────────────

def test_npm_lock_versions_v3():
    lock = {"packages": {"": {}, "node_modules/lodash": {"version": "4.17.20"},
                         "node_modules/a/node_modules/lodash": {"version": "3.0.0"},
                         "node_modules/@scope/pkg": {"version": "1.0.0"}}}
    assert npm_lock_versions(json.dumps(lock)) == {"lodash": "4.17.20", "@scope/pkg": "1.0.0"}


def test_dependency_versions_exact_only_from_lock_or_pin():
    dep = dependency_risk(_zip({
        "package.json": json.dumps({"dependencies": {"lodash": "^4.17.0", "left-pad": "1.3.0", "x": "^1.0.0"}}),
        "package-lock.json": json.dumps({"packages": {"node_modules/lodash": {"version": "4.17.20"}}}),
        "requirements.txt": "requests==2.19.0\nflask>=2.0\n-r other.txt\n",
    }))
    pk = {p["name"]: p for p in dep["packages"]}
    assert pk["lodash"]["version"] == "4.17.20" and pk["lodash"]["version_exact"]
    assert pk["left-pad"]["version_exact"]
    assert not pk["x"]["version_exact"]
    assert pk["requests"]["version_exact"] and not pk["flask"]["version_exact"]
    assert "-r other.txt" not in json.dumps(dep["findings"])


def test_cvss_and_severity():
    assert cvss3_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == 9.8
    assert cvss3_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N") == 6.1
    assert advisory_severity({"severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]})["severity"] == "critical"
    assert advisory_severity({"database_specific": {"severity": "MODERATE"}})["severity"] == "medium"
    assert advisory_severity({})["severity"] is None


def test_osv_enrichment_skips_ranges_and_uses_advisory_detail(monkeypatch):
    calls = {"batch": None, "detail": []}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v1/querybatch":
            calls["batch"] = json.loads(request.content)
            return httpx.Response(200, json={"results": [{"vulns": [{"id": "GHSA-test-0001"}]}]})
        calls["detail"].append(request.url.path)
        return httpx.Response(200, json={
            "id": "GHSA-test-0001", "summary": "Prototype pollution", "aliases": ["CVE-2020-0001"],
            "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
        })

    real_client = httpx.AsyncClient
    monkeypatch.setattr(httpx, "AsyncClient", lambda **kw: real_client(transport=httpx.MockTransport(handler), **kw))
    monkeypatch.delenv("SIORF_DISABLE_OSV", raising=False)

    dep = {"findings": [], "packages": [
        {"ecosystem": "npm", "name": "lodash", "version": "4.17.20", "version_exact": True, "source": "package-lock.json"},
        {"ecosystem": "npm", "name": "x", "version": "1.0.0", "version_exact": False, "source": "package.json"},
    ]}
    out = asyncio.run(enrich_dependency_risk_with_osv(dep))
    assert [q["package"]["name"] for q in calls["batch"]["queries"]] == ["lodash"]
    assert calls["detail"] == ["/v1/vulns/GHSA-test-0001"]
    [finding] = out["findings"]
    assert finding["severity"] == "critical"
    assert finding["confidence_tier"] == "confirmed"
    assert "Prototype pollution" in finding["description"]
    assert out["osv"]["skipped_inexact_versions"] == 1
