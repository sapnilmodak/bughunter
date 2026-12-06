"""Separation of duties, exception lifetime, incomplete scans, blank evidence and CSV export."""
import csv
import io
import json
import time

import pytest

from tests.api.test_ssdlc_gate_integrity import (  # noqa: F401  (svc is a fixture)
    SSDLCError, _complete_release, _patch_scans, mod, svc,
)

DAY = 86400


async def _ws(svc, creator="maker"):
    return (await svc.create({"name": "rel"}, creator))["id"]


def _status(detail, phase, control):
    return next(c["status"] for p in detail["phases"] if p["id"] == phase for c in p["controls"] if c["id"] == control)


async def _decide(svc, wid, user, decision):
    return await svc.approval(wid, decision, f"name-of-{user}", "because", time.time() + 3600, approver_user_id=user)


async def _audits(svc, action):
    rows = [dict(r) for r in await svc.db.fetchall("SELECT * FROM audits")]
    return [r for r in rows if action in json.dumps(r, default=str)]


# --- separation of duties ----------------------------------------------------

@pytest.mark.asyncio
@pytest.mark.parametrize("decision", ["approved", "exception"])
@pytest.mark.parametrize("who", ["maker", "author", "tester"])
async def test_participants_cannot_release_their_own_work(svc, monkeypatch, who, decision):
    monkeypatch.delenv("SIORF_SSDLC_SEPARATION_OF_DUTIES", raising=False)
    wid = await _ws(svc)
    await _complete_release(svc, monkeypatch, wid)
    await svc.evidence(wid, {"phase_id": "design", "control_id": "threat_model", "evidence_type": "d", "reference": "r"}, "author")
    scans = {s: {"status": "completed", "results": {"findings": []}} for s in ("s1", "s2", "s3", "s4", "m1", "clean")}
    scans["r1"] = {"status": "completed", "results": {"findings": [{"title": "XSS", "severity": "high"}]}}
    _patch_scans(monkeypatch, svc, scans)
    fid = (await svc.attach_scan(wid, "sast", "r1"))["findings"][0]["finding_id"]
    await svc.retest(wid, fid, "passed", "tester", "sast", "clean")
    # Reopening and a second closure by someone else does not erase the first retester.
    await svc.retest(wid, fid, "failed", "other")
    await svc.retest(wid, fid, "passed", "other", "sast", "clean")

    for blocked in (who, "other"):
        with pytest.raises(mod.SSDLCForbidden, match="Separation of duties"):
            await _decide(svc, wid, blocked, decision)
    assert await svc.db.fetchall("SELECT * FROM ssdlc_approvals") == []
    assert (await _decide(svc, wid, who, "rejected"))["decision"] == "rejected"
    done = await _decide(svc, wid, "independent", decision)
    assert done["approver_user_id"] == "independent"
    assert (await svc.release_gate(wid))["approval"]["approver_user_id"] == "independent"


@pytest.mark.asyncio
async def test_a_failed_retest_alone_does_not_disqualify(svc, monkeypatch):
    wid = await _ws(svc)
    fid = (await svc.finding(wid, {"title": "t", "severity": "low"}, "x"))["findings"][0]["finding_id"]
    await svc.retest(wid, fid, "failed", "tester")
    await _decide(svc, wid, "tester", "exception")


@pytest.mark.asyncio
@pytest.mark.parametrize("value,enforced", [("off", False), ("FALSE", False), ("0", False), ("enforced", True), ("typo", True), ("", True)])
async def test_separation_can_be_turned_off_and_the_audit_says_so(svc, monkeypatch, value, enforced):
    monkeypatch.setenv("SIORF_SSDLC_SEPARATION_OF_DUTIES", value)
    wid = await _ws(svc)
    if enforced:
        with pytest.raises(mod.SSDLCForbidden):
            await _decide(svc, wid, "maker", "exception")
        return
    await _decide(svc, wid, "maker", "exception")
    entry = json.dumps(await _audits(svc, "ssdlc:exception"), default=str)
    assert "separation_of_duties" in entry and "disabled" in entry and "created the workspace" in entry


@pytest.mark.asyncio
async def test_enforced_approvals_are_audited_with_the_approver_id(svc):
    wid = await _ws(svc)
    await _decide(svc, wid, "boss", "exception")
    entry = json.dumps(await _audits(svc, "ssdlc:exception"), default=str)
    assert "enforced" in entry and "boss" in entry and "self_approval" not in entry


@pytest.mark.asyncio
async def test_route_refuses_self_approval_with_403(svc):
    from fastapi import HTTPException

    from siorf.api.routers.ssdlc import ApprovalCreate, approval
    from siorf.api.services.ssdlc_service import SSDLCService  # the router's own exception classes

    wid = await _ws(svc)
    payload = ApprovalCreate(decision="exception", reason="r", expires_at=time.time() + 60)
    with pytest.raises(HTTPException) as caught:
        await approval(wid, payload, SSDLCService(svc.db), {"user_id": "maker", "username": "someone"})
    assert caught.value.status_code == 403


# --- exception lifetime ------------------------------------------------------

@pytest.mark.asyncio
@pytest.mark.parametrize("setting,days,allowed", [
    (None, 89, True), (None, 90, True), (None, 91, False), (None, 3650, False),
    ("7", 6, True), ("7", 8, False), ("0", 91, False), ("junk", 91, False), ("inf", 91, False),
])
async def test_exception_lifetime_is_capped(svc, monkeypatch, setting, days, allowed):
    if setting is None:
        monkeypatch.delenv("SIORF_SSDLC_MAX_EXCEPTION_DAYS", raising=False)
    else:
        monkeypatch.setenv("SIORF_SSDLC_MAX_EXCEPTION_DAYS", setting)
    wid = await _ws(svc)
    call = svc.approval(wid, "exception", "boss", "r", time.time() + days * DAY)
    if allowed:
        await call
    else:
        with pytest.raises(SSDLCError, match="at most"):
            await call


@pytest.mark.asyncio
@pytest.mark.parametrize("expiry", [float("inf"), float("nan")])
async def test_exception_expiry_must_be_a_real_time(svc, expiry):
    with pytest.raises(SSDLCError):
        await svc.approval(await _ws(svc), "exception", "boss", "r", expiry)


# --- incomplete scans ----------------------------------------------------------

GAPS = [
    ("sast", {"findings": [], "files_scanned": 0}),
    ("sast", {"findings": [], "files_scanned": 4, "truncated": True}),
    ("sast", {}),
    ("secrets", {"findings": [], "files_scanned": 0, "blobs_scanned": 0}),
    ("secrets", {"findings": [], "files_scanned": 4, "truncated": True}),
    ("sca", {"findings": [], "dependencies_scanned": 0, "manifests_parsed": ["package.json"]}),
    ("sca", {"findings": [], "dependencies_scanned": 9, "dependencies_unchecked": 9}),
    ("sca", {"findings": [], "dependencies_scanned": 9, "truncated": True}),
    ("container", {"scan_mode": "image", "packages_scanned": 0}),
    ("container", {"scan_mode": "image", "packages_scanned": 5, "dependencies_unchecked": 2}),
    ("container", {"scan_mode": "k8s_manifest", "documents_parsed": 0}),
    ("container", {"scan_mode": "compose", "documents_parsed": 0}),
    ("scanner_module", {"findings": [], "execution_summary": {"skipped_reason": "out of scope"}}),
    ("scanner_module", {"findings": [], "execution_summary": {"requests_sent": 0}}),
    ("scanner_module", {"findings": [], "statistics": {"endpoints_tested": 0}}),
    ("scanner_module", {"findings": [], "execution_summary": {"upload_forms_found": 0}}),
    ("scanner_module", {"findings": [], "execution_summary": {"bola_tested": False}}),
    ("scanner_module", {"findings": [], "execution_summary": {"truncated": True}}),
    ("scanner_module", {"findings": [{"id": "api-security-configuration_required", "title": "needs input", "severity": "info"}]}),
    ("scanner_module", {"findings": [{"id": "sqlmap-injection-sqlmap_unavailable", "title": "no engine", "severity": "info"}]}),
    ("scanner_module", {"findings": [{"id": "session-management-target-unreachable", "title": "down", "severity": "info"}]}),
]
COMPLETE = [
    ("sast", {"findings": [], "files_scanned": 4, "truncated": False}),
    ("secrets", {"findings": [], "files_scanned": 0, "blobs_scanned": 12}),
    ("sca", {"findings": [], "dependencies_scanned": 9, "dependencies_unchecked": 0}),
    ("container", {"scan_mode": "dockerfile", "dockerfile_findings": [], "documents_parsed": 0, "packages_scanned": 0}),
    ("container", {"scan_mode": "nginx", "compose_findings": [], "documents_parsed": 1}),
    ("container", {"scan_mode": "image", "packages_scanned": 5, "documents_parsed": 0}),
    ("scanner_module", {"findings": [], "execution_summary": {"requests_sent": 12, "endpoints_tested": 3}}),
    ("scanner_module", {"findings": [{"id": "open-redirect-no-open-redirect-found", "title": "clean", "severity": "info"}]}),
]
CONTROLS = {"sast": ("build", "sast"), "secrets": ("build", "secrets"), "sca": ("build", "sca_sbom"),
            "container": ("build", "iac_container"), "scanner_module": ("verify", "authenticated_testing")}


@pytest.mark.asyncio
@pytest.mark.parametrize("source,results,expected", [(s, r, "pending") for s, r in GAPS] + [(s, r, "passed") for s, r in COMPLETE])
async def test_only_a_complete_scan_passes_its_control(svc, monkeypatch, source, results, expected):
    _patch_scans(monkeypatch, svc, {"s": {"status": "completed", "results": results}})
    wid = await _ws(svc)
    detail = await svc.attach_scan(wid, source, "s")
    assert _status(detail, *CONTROLS[source]) == expected
    assert ("PENDING" in detail["evidence"][0]["notes"]) is (expected == "pending")
    if expected == "pending":
        assert "release:remediation_gate" in (await svc.release_gate(wid))["missing_controls"]


@pytest.mark.asyncio
async def test_a_rescan_that_scanned_nothing_closes_nothing(svc, monkeypatch):
    scans = {"a": {"status": "completed", "results": {"findings": [{"title": "XSS", "severity": "high"}], "files_scanned": 2}},
             "empty": {"status": "completed", "results": {"findings": [], "files_scanned": 0}}}
    _patch_scans(monkeypatch, svc, scans)
    wid = await _ws(svc)
    fid = (await svc.attach_scan(wid, "sast", "a"))["findings"][0]["finding_id"]
    with pytest.raises(SSDLCError, match="incomplete"):
        await svc.retest(wid, fid, "passed", "t", "sast", "empty")


# --- manual evidence -----------------------------------------------------------

@pytest.mark.asyncio
@pytest.mark.parametrize("payload", [
    {"evidence_type": "", "reference": "r"}, {"evidence_type": "  ", "reference": "r"},
    {"evidence_type": "doc", "reference": ""}, {"evidence_type": "doc", "reference": " \t "}, {"evidence_type": "doc"},
    {"evidence_type": "", "reference": "", "status": "failed"},
])
async def test_blank_manual_evidence_is_rejected(svc, payload):
    wid = await _ws(svc)
    with pytest.raises(SSDLCError):
        await svc.evidence(wid, {"phase_id": "design", "control_id": "threat_model", **payload})
    assert (await svc.detail(wid))["evidence"] == []


@pytest.mark.asyncio
async def test_a_failure_or_pending_attestation_needs_no_reference(svc):
    wid = await _ws(svc)
    for status in ("failed", "pending"):
        await svc.evidence(wid, {"phase_id": "design", "control_id": "threat_model", "evidence_type": "doc", "status": status})


# --- CSV export ------------------------------------------------------------------

@pytest.mark.asyncio
async def test_findings_csv_neutralises_formulas(svc):
    from siorf.api.routers.ssdlc import report

    wid = await _ws(svc)
    hostile = ['=HYPERLINK("http://x","y")', "+1+1", "-2+3", "@SUM(A1)", "\t=1"]
    for title in hostile:
        await svc.finding(wid, {"title": title, "severity": "low", "remediation": title})
    response = await report(wid, "csv", svc, {"user_id": "u"})
    rows = list(csv.DictReader(io.StringIO(response.body.decode())))
    assert len(rows) == len(hostile)
    for row in rows:
        assert row["title"].startswith("'") and row["remediation"].startswith("'")
