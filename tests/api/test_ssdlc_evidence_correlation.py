"""Regressions: scan correlation, retest proof, AI assurance, pipeline scope and CI templates."""
import io
import json
import re
import time
import zipfile
from pathlib import Path

import pytest

from tests.api.test_ssdlc_gate_integrity import SSDLCError, _patch_scans, mod, svc  # noqa: F401  (svc is a fixture)

ROOT = Path(__file__).resolve().parents[2]


def _done(findings=(), **record):
    results = record.pop("results", {"findings": list(findings)})
    return {"status": "completed", "results": results, **record}


def _sca(vuln="GHSA-1", package="requests", manifest="requirements.txt", severity="high"):
    return {"vulnerability_id": vuln, "package": package, "installed_version": "1.0", "manifest_file": manifest,
            "severity": severity, "fixed_version": "2.0"}


def _sca_scan(findings, manifests=("requirements.txt",), **extra):
    return _done(results={"findings": list(findings), "manifests_parsed": list(manifests)}, **extra)


async def _ws(svc, name="rel", **extra):
    return (await svc.create({"name": name, **extra}))["id"]


def _status(detail, phase, control):
    return next(c["status"] for p in detail["phases"] if p["id"] == phase for c in p["controls"] if c["id"] == control)


# --- 1. container findings ---------------------------------------------------

@pytest.mark.asyncio
async def test_every_container_scan_mode_is_imported(svc, monkeypatch):
    from siorf.container.engine import ContainerScanEngine
    from siorf.container.models import ComposeFinding, ContainerScanResult, DockerfileFinding, ImageFinding, K8sFinding

    engine = ContainerScanEngine()
    results = {
        "d": ContainerScanResult(dockerfile_findings=[DockerfileFinding("DF-1", 3, "high", "runs as root")]),
        "k": ContainerScanResult(k8s_findings=[K8sFinding("K8S-1", "critical", "privileged", "Pod", "web", 0)]),
        "c": ContainerScanResult(compose_findings=[ComposeFinding("CMP-1", "critical", "docker socket", service="ci")]),
        "i": ContainerScanResult(image_findings=[ImageFinding("openssl", "Debian", "1.1", "CVE-1", severity="high")]),
    }
    scans = {k: _done(results=engine._serialize(v), file_path=f"{k}.txt", scan_mode=k) for k, v in results.items()}
    _patch_scans(monkeypatch, svc, scans)
    wid = await _ws(svc)
    for scan_id in scans:
        detail = await svc.attach_scan(wid, "container", scan_id)
    titles = " | ".join(sorted(f["title"] for f in detail["findings"]))
    assert len(detail["findings"]) == 4
    for expected in ("DF-1", "K8S-1", "CMP-1", "CVE-1: openssl"):
        assert expected in titles
    assert (await svc.release_gate(wid))["blocking_findings"]
    for scan_id in scans:
        detail = await svc.attach_scan(wid, "container", scan_id)
    assert len(detail["findings"]) == 4


@pytest.mark.asyncio
async def test_container_retest_needs_same_mode_and_absence(svc, monkeypatch):
    row = {"rule_id": "DF-1", "line": 3, "severity": "high", "description": "runs as root"}
    scan = lambda rows, mode="dockerfile": _done(results={"dockerfile_findings": rows}, file_path="Dockerfile", scan_mode=mode)
    scans = {"a": scan([row])}
    _patch_scans(monkeypatch, svc, scans)
    wid = await _ws(svc)
    fid = (await svc.attach_scan(wid, "container", "a"))["findings"][0]["finding_id"]
    scans.update(moved=scan([{**row, "line": 9}]), other=scan([], "k8s_manifest"), fixed=scan([]))
    for bad in ("moved", "other"):
        with pytest.raises(SSDLCError):
            await svc.retest(wid, fid, "passed", source="container", scan_id=bad)
    out = await svc.retest(wid, fid, "passed", source="container", scan_id="fixed")
    assert out["findings"][0]["status"] == "closed"


# --- 2. SCA identity ---------------------------------------------------------

@pytest.mark.asyncio
async def test_sca_finding_stays_open_while_reported(svc, monkeypatch):
    scans = {"a": _sca_scan([_sca()])}
    _patch_scans(monkeypatch, svc, scans)
    wid = await _ws(svc)
    finding = (await svc.attach_scan(wid, "sca", "a"))["findings"][0]
    assert "GHSA-1" in finding["title"] and "requests" in finding["title"]
    scans["same"] = _sca_scan([{**_sca(), "installed_version": "1.1"}])
    scans["nomanifest"] = _sca_scan([], manifests=["repo-abc/requirements.txt"])
    scans["unchecked"] = _done(results={"findings": [], "manifests_parsed": ["requirements.txt"], "dependencies_unchecked": 4})
    for bad in ("same", "nomanifest", "unchecked"):
        with pytest.raises(SSDLCError):
            await svc.retest(wid, finding["finding_id"], "passed", source="sca", scan_id=bad)
    scans["fixed"] = _sca_scan([_sca(vuln="GHSA-OTHER")])
    out = await svc.retest(wid, finding["finding_id"], "passed", source="sca", scan_id="fixed")
    assert out["findings"][0]["status"] == "closed"


async def _legacy_sca_row(svc, wid, scan_id="a"):
    await svc.evidence(wid, {"phase_id": "build", "control_id": "sca_sbom", "evidence_type": "automated-scan",
                             "reference": f"sca:{scan_id}"}, trusted=True)
    detail = await svc.finding(wid, {"title": "SCA / SBOM finding", "severity": "high", "owner": "alice",
                                     "mappings": {"source": "sca", "scan_id": scan_id}})
    return detail["findings"][0]["finding_id"]


@pytest.mark.asyncio
async def test_legacy_generic_sca_row_is_never_auto_closed_and_upgrades_on_reattach(svc, monkeypatch):
    scans = {"a": _sca_scan([_sca(), _sca(vuln="GHSA-2")])}
    _patch_scans(monkeypatch, svc, scans)
    wid = await _ws(svc)
    fid = await _legacy_sca_row(svc, wid)
    scans["b"] = _sca_scan([_sca()])
    with pytest.raises(SSDLCError):
        await svc.retest(wid, fid, "passed", source="sca", scan_id="b")
    detail = await svc.attach_scan(wid, "sca", "a")
    assert len(detail["findings"]) == 2 and len(detail["evidence"]) == 1
    upgraded = next(f for f in detail["findings"] if f["finding_id"] == fid)
    assert upgraded["owner"] == "alice" and upgraded["mappings"]["identity"].startswith("sca|")
    assert len((await svc.attach_scan(wid, "sca", "a"))["findings"]) == 2


@pytest.mark.asyncio
async def test_wrongly_closed_generic_row_does_not_hide_the_reimport(svc, monkeypatch):
    _patch_scans(monkeypatch, svc, {"a": _sca_scan([_sca()])})
    wid = await _ws(svc)
    fid = await _legacy_sca_row(svc, wid)
    await svc.db.execute("UPDATE ssdlc_findings SET status='closed' WHERE finding_id=?", (fid,))
    detail = await svc.attach_scan(wid, "sca", "a")
    assert [f["status"] for f in detail["findings"]].count("open") == 1


@pytest.mark.asyncio
async def test_compare_uses_sca_identity(svc, monkeypatch):
    _patch_scans(monkeypatch, svc, {"a": _sca_scan([_sca()]), "b": _sca_scan([{**_sca(), "installed_version": "1.5"}, _sca("GHSA-2")])})
    base, head = await _ws(svc, "r1"), await _ws(svc, "r2")
    await svc.attach_scan(base, "sca", "a")
    await svc.attach_scan(head, "sca", "b")
    assert (await svc.compare(base, head))["findings"]["counts"] == {"new": 1, "resolved": 0, "persisting": 1}
    legacy = await _ws(svc, "old")
    await _legacy_sca_row(svc, legacy)
    out = (await svc.compare(legacy, head))["findings"]
    assert out["counts"]["resolved"] == 0 and len(out["unidentified"]) == 1


# --- 3. eligible scanner modules --------------------------------------------

@pytest.mark.asyncio
@pytest.mark.parametrize("module_id", ["sarif-hub", "security-headers", "finding-dedup", None])
async def test_ineligible_module_cannot_evidence_authenticated_testing(svc, monkeypatch, module_id):
    _patch_scans(monkeypatch, svc, {"m": _done(module_id=module_id)})
    wid = await _ws(svc)
    with pytest.raises(SSDLCError):
        await svc.attach_scan(wid, "scanner_module", "m")
    assert _status(await svc.detail(wid), "verify", "authenticated_testing") == "missing"


@pytest.mark.asyncio
async def test_imported_or_different_module_run_cannot_close_a_finding(svc, monkeypatch):
    scans = {"a": _done([{"title": "BOLA", "severity": "high"}])}
    _patch_scans(monkeypatch, svc, scans)
    wid = await _ws(svc)
    fid = (await svc.attach_scan(wid, "scanner_module", "a"))["findings"][0]["finding_id"]
    scans.update(sarif=_done(module_id="sarif-hub"), other=_done(module_id="open-redirect"), clean=_done())
    for bad in ("sarif", "other"):
        with pytest.raises(SSDLCError):
            await svc.retest(wid, fid, "passed", source="scanner_module", scan_id=bad)
    assert (await svc.retest(wid, fid, "passed", source="scanner_module", scan_id="clean"))["findings"][0]["status"] == "closed"


# --- 4. retest target and age ------------------------------------------------

@pytest.mark.asyncio
@pytest.mark.parametrize("source,origin,wrong,right", [
    ("sast", {"file_path": "payments.zip"}, {"file_path": "unrelated.zip"}, {"file_path": "payments.zip"}),
    ("secrets", {"file_path": "git:https://tok@host/org/app.git@aaa"}, {"file_path": "git:https://host/org/other@aaa"},
     {"file_path": "git:https://host/org/app@bbb"}),
    ("scanner_module", {"target": "https://app.example.com"}, {"target": "https://other.example.com"},
     {"target": "https://APP.example.com/"}),
    ("scanner_module", {"config": {}}, {"config": {"target_url": "https://other.example.com"}}, {"config": {}}),
])
async def test_retest_requires_the_same_target(svc, monkeypatch, source, origin, wrong, right):
    scans = {"a": _done([{"title": "XSS", "severity": "high"}], **origin)}
    _patch_scans(monkeypatch, svc, scans)
    wid = await _ws(svc)
    finding = (await svc.attach_scan(wid, source, "a"))["findings"][0]
    assert "tok" not in json.dumps(finding["mappings"])
    scans.update(wrong=_done(**wrong), right=_done(**right))
    with pytest.raises(SSDLCError):
        await svc.retest(wid, finding["finding_id"], "passed", source=source, scan_id="wrong")
    out = await svc.retest(wid, finding["finding_id"], "passed", source=source, scan_id="right")
    assert out["findings"][0]["status"] == "closed"


@pytest.mark.asyncio
async def test_retest_rejects_scan_older_than_finding_and_truncated_scan(svc, monkeypatch):
    scans = {"a": _done([{"title": "XSS", "severity": "high"}]), "old": _done(created_at=time.time() - 3600),
             "cut": _done(results={"findings": [], "truncated": True})}
    _patch_scans(monkeypatch, svc, scans)
    wid = await _ws(svc)
    fid = (await svc.attach_scan(wid, "sast", "a"))["findings"][0]["finding_id"]
    for bad in ("old", "cut"):
        with pytest.raises(SSDLCError):
            await svc.retest(wid, fid, "passed", source="sast", scan_id=bad)


@pytest.mark.asyncio
async def test_legacy_finding_derives_target_from_its_origin_scan(svc, monkeypatch):
    scans = {"a": _done(file_path="payments.zip")}
    _patch_scans(monkeypatch, svc, scans)
    wid = await _ws(svc)

    async def legacy(title, scan_id):
        detail = await svc.finding(wid, {"title": title, "severity": "high", "mappings": {"source": "sast", "scan_id": scan_id}})
        return next(f["finding_id"] for f in detail["findings"] if f["title"] == title)

    known, orphan = await legacy("known", "a"), await legacy("orphan", "deleted")
    scans.update(other=_done(file_path="unrelated.zip"), same=_done(file_path="payments.zip"))
    for fid, scan_id in ((known, "other"), (orphan, "same")):
        with pytest.raises(SSDLCError):
            await svc.retest(wid, fid, "passed", source="sast", scan_id=scan_id)
    await svc.retest(wid, known, "passed", source="sast", scan_id="same")


@pytest.mark.asyncio
async def test_finding_without_originating_scan_cannot_be_closed_by_any_scan(svc, monkeypatch):
    _patch_scans(monkeypatch, svc, {"clean": _done()})
    wid = await _ws(svc)
    fid = (await svc.finding(wid, {"title": "manual", "severity": "critical"}))["findings"][0]["finding_id"]
    with pytest.raises(SSDLCError):
        await svc.retest(wid, fid, "passed", source="sast", scan_id="clean")


# --- 5. pipeline -------------------------------------------------------------

async def _pipeline(svc, monkeypatch):
    from cryptography.fernet import Fernet

    from siorf.api.routers import scanner_modules as router
    from siorf.api.services import saas_intake_service, scanner_modules_service

    monkeypatch.setenv("CREDENTIAL_ENCRYPTION_KEY", Fernet.generate_key().decode())
    intake = {
        "readiness": {"ready_for_authenticated_recon": True}, "domains": ["app.example.com", "admin.example.com"],
        "api_endpoints": [], "rate_limits": {},
        "testing_boundaries": {"in_scope": ["https://app.example.com"],
                               "out_of_scope": ["admin.example.com", "https://app.example.com/billing"]},
    }

    class Intakes:
        async def get_profile(self, _id):
            return intake

    runs = scanner_modules_service.ScannerModulesService(svc.db)
    queued = []

    async def get_intakes():
        return Intakes()

    async def get_runs():
        return runs

    async def background(run_id, payload, service):
        queued.append(payload)

    monkeypatch.setattr(saas_intake_service, "get_saas_intake_service", get_intakes)
    monkeypatch.setattr(scanner_modules_service, "get_scanner_modules_service", get_runs)
    monkeypatch.setattr(router, "_run_background", background)
    return await _ws(svc, intake_id="i1"), runs, queued


@pytest.mark.asyncio
async def test_pipeline_never_stores_credentials_in_plaintext(svc, monkeypatch):
    from siorf.utils.credential_crypto import decrypt_credential

    wid, runs, _ = await _pipeline(svc, monkeypatch)
    out = await svc.pipeline_plan(wid, "app.example.com", ["api-security"], {"auth_header": "Bearer hunter2"})
    stored = await runs.get_run(out["runs"][0]["run_id"])
    assert "hunter2" not in json.dumps(stored)
    assert decrypt_credential(stored["config"]["auth_header"]) == "Bearer hunter2"


@pytest.mark.asyncio
@pytest.mark.parametrize("target,config", [
    ("admin.example.com", {}),
    ("app.example.com", {"target_url": "https://admin.example.com/x"}),
    ("app.example.com", {"target_url": "https://app.example.com/a/../billing/pay"}),
    ("app.example.com", {"target_url": "https://unlisted.example.net"}),
    ("app.example.com", {"target_url": "https://unlisted.example.net\\@app.example.com"}),
    ("app.example.com", {"endpoints": [{"url": "https://admin.example.com", "method": "GET"}]}),
])
async def test_pipeline_honours_out_of_scope(svc, monkeypatch, target, config):
    wid, runs, queued = await _pipeline(svc, monkeypatch)
    with pytest.raises(ValueError):
        await svc.pipeline_plan(wid, target, ["api-security"], config)
    assert await runs.list_runs() == [] and queued == []


@pytest.mark.asyncio
async def test_pipeline_allows_in_scope_config_urls(svc, monkeypatch):
    wid, _, _ = await _pipeline(svc, monkeypatch)
    config = {"target_url": "https://app.example.com/api", "endpoints": [{"url": "/v1/users", "method": "GET"}]}
    assert (await svc.pipeline_plan(wid, "app.example.com", ["api-security"], config))["runs"]


# --- 6. AI inventory ---------------------------------------------------------

_ENTRY = {"framework": "PyTorch", "version": "2", "artifact_sha256": "a" * 64, "training_data_source": "x",
          "prompt_injection_test": True, "access_control_test": True, "drift_monitoring": True}


@pytest.mark.asyncio
async def test_inventory_hash_must_be_hex(svc):
    wid = await _ws(svc)
    assert (await svc.validate_ai_inventory(wid, [{**_ENTRY, "artifact_sha256": "z" * 64}]))["passed"] is False
    assert (await svc.validate_ai_inventory(wid, [_ENTRY]))["passed"] is True


@pytest.mark.asyncio
async def test_sca_detection_only_suggests(svc, monkeypatch):
    from siorf.api.services import sca_service

    scan = _sca_scan([_sca(package="torch"), _sca(package="langchain")])
    _patch_scans(monkeypatch, svc, {"a": scan})

    class Sca:
        async def get_scan(self, _id):
            return scan

    async def get_sca():
        return Sca()

    monkeypatch.setattr(sca_service, "get_sca_service", get_sca)
    wid = await _ws(svc)
    await svc.validate_ai_inventory(wid, [_ENTRY])
    out = await svc.detect_ai_from_sca(wid, "a")
    assert {d["framework"] for d in out["detected"]} == {"PyTorch", "LangChain"}
    detail = await svc.detail(wid)
    assert detail["framework_inventory"] == [_ENTRY] and len(detail["evidence"]) == 1
    assert _status(detail, "ai_ml", "framework_inventory") == "passed"


# --- 7. AI codebase audit ----------------------------------------------------

async def _upload(svc, wid, files):
    from siorf.api.routers.ssdlc import analyze_ai_codebase

    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, text in files.items():
            archive.writestr(name, text)

    class Upload:
        filename = "model.zip"

        async def read(self):
            return buffer.getvalue()

    await analyze_ai_codebase(wid, Upload(), svc, {"user_id": "u"})
    return await svc.detail(wid)


@pytest.mark.asyncio
@pytest.mark.parametrize("files,expected", [
    ({}, "pending"),
    ({"app.py": "print('hello')"}, "pending"),
    ({"app.py": "import torch\nimport pickle\npickle.load(f)"}, "failed"),
    ({"app.py": "import torch"}, "passed"),
])
async def test_ai_security_tests_status_follows_the_audit(svc, files, expected):
    detail = await _upload(svc, await _ws(svc), files)
    assert _status(detail, "ai_ml", "ai_security_tests") == expected


@pytest.mark.asyncio
async def test_ai_reupload_does_not_duplicate_findings(svc):
    wid = await _ws(svc)
    files = {"a.py": "import torch\ntorch.load(p)", "b.py": "torch.load(q)"}
    first = await _upload(svc, wid, files)
    second = await _upload(svc, wid, files)
    assert len(second["findings"]) == len(first["findings"]) > 2
    # Rows imported before identities existed are recognised too.
    for row in second["findings"]:
        mappings = {k: v for k, v in row["mappings"].items() if k != "identity"}
        await svc.db.execute("UPDATE ssdlc_findings SET mappings=? WHERE finding_id=?", (json.dumps(mappings), row["finding_id"]))
    assert len((await _upload(svc, wid, files))["findings"]) == len(first["findings"])


# --- 10. CI templates --------------------------------------------------------

@pytest.mark.parametrize("name", ["ssdlc-gate.yml", "ssdlc-gitlab-gate.yml"])
def test_ci_templates_are_valid_yaml(name):
    yaml = pytest.importorskip("yaml")
    document = yaml.safe_load((ROOT / "docs" / "ci-templates" / name).read_text(encoding="utf-8"))
    assert isinstance(document, dict)
    if "gitlab" in name:
        script = "\n".join(document["ssdlc_release_gate"]["script"])
        compile(re.search(r"<<'PY'\n(.*)\nPY\b", script, re.S).group(1), name, "exec")
