"""The SSDLC release gate must be proof-based: it cannot be passed by assertion."""
import sys
import time
import types

import pytest
import pytest_asyncio

try:  # Some locked-down Windows hosts block asyncpg's native DLL; SQLite is all these tests need.
    import asyncpg  # noqa: F401
except ImportError:
    _stub = types.ModuleType("asyncpg")
    _stub.__path__ = []
    _pool = types.ModuleType("asyncpg.pool")
    _pool.Pool = type("Pool", (), {})
    _stub.Pool = _pool.Pool
    sys.modules.update({"asyncpg": _stub, "asyncpg.pool": _pool})

try:  # Same locked-down hosts can block orjson's DLL; FastAPI only tolerates ModuleNotFoundError, so mark it absent.
    import orjson  # noqa: F401
except ImportError:
    sys.modules["orjson"] = None

import importlib.util
from pathlib import Path

# Load the service module by path so the test depends only on SQLite, not on the whole
# siorf.api package (which pulls in JWT/crypto/asyncpg native wheels at import time).
_SERVICE = Path(__file__).resolve().parents[2] / "siorf" / "api" / "services" / "ssdlc_service.py"
_spec = importlib.util.spec_from_file_location("ssdlc_service_under_test", _SERVICE)
mod = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(mod)
PHASES, SSDLCError, SSDLCNotFound = mod.PHASES, mod.SSDLCError, mod.SSDLCNotFound
SSDLCService, validate_webhook_destination = mod.SSDLCService, mod.validate_webhook_destination
from siorf.storage.database import Database



@pytest_asyncio.fixture
async def svc(tmp_path):
    db = Database(str(tmp_path / "ssdlc.db"))
    await db.connect()
    return SSDLCService(db)


class FakeScan:
    def __init__(self, scans):
        self.scans = scans

    async def get_scan(self, scan_id):
        return self.scans.get(scan_id)


def _patch_scans(monkeypatch, svc, scans):
    async def load(source, scan_id):
        if scan_id not in scans:
            return None
        # What a real record also says: the target it covered and when it was run.
        record = {"file_path": "app.zip", "target": "https://app.example.com", "module_id": "api-security", "created_at": time.time()}
        return {**record, **scans[scan_id]}
    monkeypatch.setattr(svc, "_load_scan", load)


async def _fill_manual_controls(svc, wid):
    SYSTEM_ONLY_CONTROLS = mod.SYSTEM_ONLY_CONTROLS
    for pid, _n, controls in PHASES:
        for cid in controls:
            if (pid, cid) in SYSTEM_ONLY_CONTROLS:
                continue
            ref = "sha256:" + "a" * 64 if cid == "signed_artifact" else "doc"
            await svc.evidence(wid, {"phase_id": pid, "control_id": cid, "evidence_type": "attestation", "reference": ref})


@pytest.mark.asyncio
async def test_system_controls_cannot_be_asserted(svc):
    ws = await svc.create({"name": "rel"})
    for pid, cid in [("build", "sast"), ("build", "sca_sbom"), ("verify", "authenticated_testing"), ("release", "release_approval")]:
        with pytest.raises(SSDLCError):
            await svc.evidence(ws["id"], {"phase_id": pid, "control_id": cid, "evidence_type": "x"})


@pytest.mark.asyncio
async def test_unknown_control_and_status_rejected(svc):
    ws = await svc.create({"name": "rel"})
    with pytest.raises(SSDLCError):
        await svc.evidence(ws["id"], {"phase_id": "nope", "control_id": "x", "evidence_type": "x"})
    with pytest.raises(SSDLCError):
        await svc.evidence(ws["id"], {"phase_id": "design", "control_id": "threat_model", "evidence_type": "x", "status": "whatever"})


@pytest.mark.asyncio
async def test_signed_artifact_needs_digest(svc):
    ws = await svc.create({"name": "rel"})
    with pytest.raises(SSDLCError):
        await svc.evidence(ws["id"], {"phase_id": "release", "control_id": "signed_artifact", "evidence_type": "x", "reference": "trust me"})


@pytest.mark.asyncio
async def test_gate_blocked_by_manual_attestations_alone(svc):
    ws = await svc.create({"name": "rel"})
    await _fill_manual_controls(svc, ws["id"])
    gate = await svc.release_gate(ws["id"])
    assert gate["decision"] == "blocked"
    assert "build:sast" in gate["missing_controls"]


async def _complete_release(svc, monkeypatch, wid, findings=()):
    scans = {s: {"status": "completed", "results": {"findings": list(findings)}} for s in ("s1", "s2", "s3", "s4", "m1")}
    _patch_scans(monkeypatch, svc, scans)
    await _fill_manual_controls(svc, wid)
    for src, sid in [("sast", "s1"), ("sca", "s2"), ("secrets", "s3"), ("container", "s4"), ("scanner_module", "m1")]:
        await svc.attach_scan(wid, src, sid)
    await svc.validate_ai_inventory(wid, [{"framework": "PyTorch", "version": "2", "artifact_sha256": "a" * 64,
                                            "training_data_source": "x", "prompt_injection_test": True,
                                            "access_control_test": True, "drift_monitoring": True}])
    await svc.evidence(wid, {"phase_id": "ai_ml", "control_id": "ai_security_tests", "evidence_type": "t"}, trusted=True)


@pytest.mark.asyncio
async def test_full_flow_needs_scan_evidence_and_approval(svc, monkeypatch):
    ws = await svc.create({"name": "rel"})
    await _complete_release(svc, monkeypatch, ws["id"])
    gate = await svc.release_gate(ws["id"])
    assert gate["decision"] == "blocked" and gate["missing_controls"] == ["release:release_approval"]
    await svc.approval(ws["id"], "approved", "alice", "ok")
    assert (await svc.release_gate(ws["id"]))["decision"] == "approved"


@pytest.mark.asyncio
async def test_rejected_approval_blocks(svc, monkeypatch):
    ws = await svc.create({"name": "rel"})
    await _complete_release(svc, monkeypatch, ws["id"])
    await svc.approval(ws["id"], "approved", "alice", "ok")
    await svc.approval(ws["id"], "rejected", "bob", "no")
    assert (await svc.release_gate(ws["id"]))["decision"] == "blocked"


@pytest.mark.asyncio
async def test_expired_approval_blocks(svc, monkeypatch):
    ws = await svc.create({"name": "rel"})
    await _complete_release(svc, monkeypatch, ws["id"])
    await svc.approval(ws["id"], "exception", "alice", "risk accepted", time.time() + 60)
    assert (await svc.release_gate(ws["id"]))["decision"] == "approved"
    await svc.db.execute("UPDATE ssdlc_approvals SET expires_at=?", (time.time() - 1,))
    assert (await svc.release_gate(ws["id"]))["decision"] == "blocked"


@pytest.mark.asyncio
async def test_cannot_approve_with_open_blockers_but_exception_is_time_boxed(svc, monkeypatch):
    ws = await svc.create({"name": "rel"})
    crit = [{"title": "SQLi", "severity": "critical", "rule_id": "r"}]
    await _complete_release(svc, monkeypatch, ws["id"], findings=crit)
    with pytest.raises(SSDLCError):
        await svc.approval(ws["id"], "approved", "alice", "ship it")
    with pytest.raises(SSDLCError):
        await svc.approval(ws["id"], "exception", "alice", "", None)
    await svc.approval(ws["id"], "exception", "alice", "accepted until patch", time.time() + 3600)
    gate = await svc.release_gate(ws["id"])
    assert gate["decision"] == "approved" and gate["exception_applied"] is True


@pytest.mark.asyncio
async def test_approval_not_recorded_when_audit_fails(svc, monkeypatch):
    ws = await svc.create({"name": "rel"})
    await svc.approval(ws["id"], "rejected", "alice", "no")  # rejection needs no evidence

    async def boom(*a, **k):
        raise OSError("audit down")
    monkeypatch.setattr(svc.db, "add_audit", boom)
    with pytest.raises(RuntimeError):
        await svc.approval(ws["id"], "rejected", "alice", "again")
    rows = await svc.db.fetchall("SELECT * FROM ssdlc_approvals")
    assert len(rows) == 1


@pytest.mark.asyncio
async def test_suppressed_findings_not_imported_and_truncation_noted(svc, monkeypatch):
    ws = await svc.create({"name": "rel"})
    findings = [
        {"title": "real", "severity": "high", "confidence_tier": "needs_review"},
        {"title": "noise", "severity": "critical", "confidence_tier": "suppressed"},
    ]
    _patch_scans(monkeypatch, svc, {"s1": {"status": "completed", "results": {"findings": findings}}})
    detail = await svc.attach_scan(ws["id"], "sast", "s1")
    assert [f["title"] for f in detail["findings"]] == ["real"]
    assert "1 suppressed" in detail["evidence"][0]["notes"]


@pytest.mark.asyncio
async def test_retest_requires_new_clean_scan(svc, monkeypatch):
    ws = await svc.create({"name": "rel"})
    f1 = [{"title": "XSS", "severity": "high"}]
    _patch_scans(monkeypatch, svc, {
        "s1": {"status": "completed", "results": {"findings": f1}},
        "s2": {"status": "completed", "results": {"findings": f1}},
        "s3": {"status": "completed", "results": {"findings": []}},
        "s4": {"status": "running", "results": {}},
    })
    detail = await svc.attach_scan(ws["id"], "sast", "s1")
    fid = detail["findings"][0]["finding_id"]
    with pytest.raises(SSDLCError):
        await svc.retest(ws["id"], fid, "passed")                       # no scan
    with pytest.raises(SSDLCError):
        await svc.retest(ws["id"], fid, "passed", source="sast", scan_id="s1")         # same scan
    with pytest.raises(SSDLCError):
        await svc.retest(ws["id"], fid, "passed", source="sast", scan_id="s2")         # still present
    with pytest.raises(SSDLCError):
        await svc.retest(ws["id"], fid, "passed", source="sast", scan_id="s4")         # not completed
    with pytest.raises(SSDLCError):
        await svc.retest(ws["id"], fid, "bogus")
    with pytest.raises(SSDLCNotFound):
        await svc.retest(ws["id"], "missing", "failed")
    out = await svc.retest(ws["id"], fid, "passed", source="sast", scan_id="s3")
    assert out["findings"][0]["status"] == "closed"


@pytest.mark.asyncio
async def test_release_blocked_flag_is_not_sticky(svc, monkeypatch):
    ws = await svc.create({"name": "rel"})
    _patch_scans(monkeypatch, svc, {
        "s1": {"status": "completed", "results": {"findings": [{"title": "A", "severity": "critical"}]}},
        "s2": {"status": "completed", "results": {"findings": []}},
    })
    detail = await svc.attach_scan(ws["id"], "sast", "s1")
    await svc.retest(ws["id"], detail["findings"][0]["finding_id"], "passed", source="sast", scan_id="s2")
    refreshed = await svc.get(ws["id"])
    assert refreshed["risk_summary"]["open_findings"] == 0


@pytest.mark.parametrize("url", [
    "http://example.com/hook",            # not https
    "https://127.0.0.1/hook",
    "https://169.254.169.254/latest/meta-data",
    "https://10.0.0.5/x",
    "https://[::1]/x",
    "https://user:pw@example.com/x",
])
def test_webhook_destination_rejects_internal_and_insecure(url, monkeypatch):
    monkeypatch.delenv("SIORF_SSDLC_WEBHOOK_ALLOWLIST", raising=False)
    with pytest.raises(SSDLCError):
        validate_webhook_destination(url)


def test_webhook_allowlist(monkeypatch):
    monkeypatch.setenv("SIORF_SSDLC_WEBHOOK_ALLOWLIST", "https://hooks.slack.com/")
    assert validate_webhook_destination("https://hooks.slack.com/services/T/B/x")
    with pytest.raises(SSDLCError):
        validate_webhook_destination("https://evil.example/")


def test_approve_permission_is_admin_only():
    rbac_path = Path(__file__).resolve().parents[2] / "siorf" / "api" / "auth" / "rbac.py"
    spec = importlib.util.spec_from_file_location("rbac_under_test", rbac_path)
    rbac = importlib.util.module_from_spec(spec)
    sys.modules["rbac_under_test"] = rbac
    spec.loader.exec_module(rbac)
    holders = [r for r, perms in rbac.ROLE_PERMISSIONS.items() if rbac.Permission.SSDLC_APPROVE in perms]
    assert holders == [rbac.Role.ADMIN]


