"""Finding workflow/SLA, compliance mapping, trend, compare and summary for SSDLC."""
import asyncio
import time

import pytest

from tests.api.test_ssdlc_gate_integrity import (  # noqa: F401  (svc is a pytest fixture)
    PHASES, SSDLCError, SSDLCNotFound, _complete_release, _fill_manual_controls, _patch_scans, mod, svc,
)

DAY = 86400


async def _ws(svc, name="rel"):
    return await svc.create({"name": name, "release_name": "1.0"})


async def _add(svc, wid, title="SQLi", severity="high", **extra):
    ws = await svc.finding(wid, {"title": title, "severity": severity, **extra})
    return next(f for f in ws["findings"] if f["title"] == title)


@pytest.mark.asyncio
async def test_default_sla_follows_severity(svc):
    ws = await _ws(svc)
    crit = await _add(svc, ws["id"], "c", "critical")
    low = await _add(svc, ws["id"], "l", "low")
    assert crit["due_is_default"] and low["due_is_default"]
    assert round((crit["due_at"] - crit["created_at"]) / DAY) == 7
    assert round((low["due_at"] - low["created_at"]) / DAY) == 180
    assert crit["sla_state"] in ("due_soon", "on_track") and crit["owner"] is None


@pytest.mark.asyncio
async def test_owner_due_date_and_workflow_update(svc):
    ws = await _ws(svc)
    f = await _add(svc, ws["id"])
    due = time.time() + 2 * DAY
    out = await svc.update_finding(ws["id"], f["finding_id"], {"owner": " alice ", "due_at": due, "workflow_status": "in_progress"}, "u1")
    got = next(x for x in out["findings"] if x["finding_id"] == f["finding_id"])
    assert got["owner"] == "alice" and got["workflow_status"] == "in_progress"
    assert got["due_at"] == pytest.approx(due) and not got["due_is_default"] and got["sla_state"] == "due_soon"


@pytest.mark.asyncio
async def test_overdue_state(svc):
    ws = await _ws(svc)
    f = await _add(svc, ws["id"])
    out = await svc.update_finding(ws["id"], f["finding_id"], {"due_at": time.time() - DAY})
    assert out["findings"][0]["sla_state"] == "overdue" and out["findings"][0]["days_remaining"] < 0


@pytest.mark.asyncio
async def test_finding_cannot_be_closed_through_workflow(svc):
    ws = await _ws(svc)
    f = await _add(svc, ws["id"])
    with pytest.raises(SSDLCError):
        await svc.update_finding(ws["id"], f["finding_id"], {"workflow_status": "closed"})
    with pytest.raises(SSDLCError):
        await svc.update_finding(ws["id"], f["finding_id"], {})
    with pytest.raises(SSDLCNotFound):
        await svc.update_finding(ws["id"], "missing", {"owner": "x"})
    assert await svc.update_finding("nope", f["finding_id"], {"owner": "x"}) is None


@pytest.mark.asyncio
async def test_failed_retest_returns_finding_to_open_queue(svc):
    ws = await _ws(svc)
    f = await _add(svc, ws["id"])
    await svc.update_finding(ws["id"], f["finding_id"], {"workflow_status": "fixed"})
    out = await svc.retest(ws["id"], f["finding_id"], "failed")
    assert out["findings"][0]["workflow_status"] == "open" and out["findings"][0]["status"] == "open"


@pytest.mark.asyncio
async def test_owner_set_at_creation(svc):
    ws = await _ws(svc)
    f = await _add(svc, ws["id"], owner="bob", due_at=time.time() + 40 * DAY)
    assert f["owner"] == "bob" and not f["due_is_default"] and f["sla_state"] == "on_track"


def test_every_compliance_mapping_points_at_a_real_control():
    from siorf.ssdlc_compliance import all_controls_known
    assert all_controls_known(mod.VALID_CONTROLS) == []


@pytest.mark.asyncio
async def test_compliance_tracks_control_state(svc):
    ws = await _ws(svc)
    empty = await svc.compliance(ws["id"])
    assert all(fw["coverage_percent"] == 0 for fw in empty["frameworks"])
    await _fill_manual_controls(svc, ws["id"])
    out = await svc.compliance(ws["id"])
    ssdf = next(f for f in out["frameworks"] if f["id"] == "nist_ssdf")
    po1 = next(r for r in ssdf["requirements"] if r["ref"] == "PO.1")
    assert po1["status"] == "satisfied"
    pw7 = next(r for r in ssdf["requirements"] if r["ref"] == "PW.7")
    assert pw7["status"] == "gap" and "build:sast" in pw7["missing_controls"]
    assert out["disclaimer"]


@pytest.mark.asyncio
async def test_remediation_gate_credit_requires_a_scan_and_no_blockers(svc, monkeypatch):
    def rv2(out):
        return next(r for r in next(f for f in out["frameworks"] if f["id"] == "nist_ssdf")["requirements"] if r["ref"] == "RV.2")

    ws = await _ws(svc)
    # Nothing scanned: an empty findings list proves nothing, so no credit.
    assert rv2(await svc.compliance(ws["id"]))["status"] == "gap"
    _patch_scans(monkeypatch, svc, {"s1": {"status": "completed", "results": {"findings": []}}})
    await svc.attach_scan(ws["id"], "sast", "s1")
    assert rv2(await svc.compliance(ws["id"]))["status"] == "satisfied"
    await _add(svc, ws["id"], "bad", "critical")
    assert rv2(await svc.compliance(ws["id"]))["status"] == "gap"


@pytest.mark.asyncio
async def test_attaching_the_same_scan_twice_is_idempotent(svc, monkeypatch):
    ws = await _ws(svc)
    findings = [{"title": "XSS", "severity": "high"}, {"title": "XSS", "severity": "high"}, {"title": "SQLi", "severity": "critical"}]
    _patch_scans(monkeypatch, svc, {"s1": {"status": "completed", "results": {"findings": findings}}})
    first = await svc.attach_scan(ws["id"], "sast", "s1")
    second = await svc.attach_scan(ws["id"], "sast", "s1")
    assert len(first["findings"]) == len(second["findings"]) == 3   # same-title findings in one scan stay distinct
    assert len(second["evidence"]) == len(first["evidence"]) == 1


async def _views(svc, wid):
    """Every place the platform reports coverage / blocked state, so they can be compared."""
    detail = await svc.detail(wid)
    listed = next(w for w in await svc.list() if w["id"] == wid)
    gate = await svc.release_gate(wid)
    stored = (await svc.get(wid))["risk_summary"]
    trend = (await svc.trend(wid))["points"]
    return detail, listed, gate, stored, trend


def _assert_consistent(detail, listed, gate, stored, trend, check_stored=True):
    cov = detail["risk_summary"]["coverage_percent"]
    blocked = gate["decision"] != "approved"
    assert listed["risk_summary"] == detail["risk_summary"]          # list == detail
    if check_stored:  # the persisted copy is a cache refreshed on mutation; time-driven expiry can outdate it
        assert stored == detail["risk_summary"]
    assert gate["coverage_percent"] == cov
    assert detail["risk_summary"]["release_blocked"] is blocked      # flag == gate decision
    if trend:
        assert trend[-1]["coverage_percent"] == cov                  # graph ends where the number is


@pytest.mark.asyncio
async def test_coverage_reaches_100_only_when_every_control_is_satisfied(svc, monkeypatch):
    ws = await _ws(svc)
    wid = ws["id"]
    await _complete_release(svc, monkeypatch, wid)

    # Everything evidenced but no approval yet: exactly one control (the derived approval) is open.
    views = await _views(svc, wid)
    _assert_consistent(*views)
    total = sum(len(p["controls"]) for p in views[0]["phases"])
    assert views[0]["risk_summary"]["coverage_percent"] == round((total - 1) * 100 / total) < 100
    assert views[0]["risk_summary"]["release_blocked"] is True
    ctrl = {c["id"]: c["status"] for p in views[0]["phases"] for c in p["controls"]}
    assert ctrl["remediation_gate"] == "passed" and ctrl["release_approval"] == "missing"

    await svc.approval(wid, "approved", "alice", "ship it")
    views = await _views(svc, wid)
    _assert_consistent(*views)
    assert views[0]["risk_summary"] == {"open_findings": 0, "coverage_percent": 100, "release_blocked": False}
    assert all(p["status"] == "passed" for p in views[0]["phases"])
    assert (await svc.compliance(wid))["frameworks"][0]["coverage_percent"] == 100


@pytest.mark.asyncio
async def test_new_blocker_after_approval_drops_coverage_and_blocks(svc, monkeypatch):
    ws = await _ws(svc)
    wid = ws["id"]
    await _complete_release(svc, monkeypatch, wid)
    await svc.approval(wid, "approved", "alice", "ship it")
    await _add(svc, wid, "late RCE", "critical")
    views = await _views(svc, wid)
    _assert_consistent(*views)
    assert views[0]["risk_summary"]["coverage_percent"] < 100 and views[0]["risk_summary"]["release_blocked"] is True
    assert "release:remediation_gate" in views[2]["missing_controls"]


@pytest.mark.asyncio
async def test_expired_and_rejected_approvals_remove_coverage(svc, monkeypatch):
    ws = await _ws(svc)
    wid = ws["id"]
    await _complete_release(svc, monkeypatch, wid)
    await svc.approval(wid, "exception", "alice", "accepted", time.time() + 1.0)
    assert (await svc.detail(wid))["risk_summary"]["coverage_percent"] == 100
    await asyncio.sleep(1.2)  # a real expiry, not a mutation
    views = await _views(svc, wid)
    _assert_consistent(*views, check_stored=False)
    assert views[0]["risk_summary"]["coverage_percent"] < 100 and views[0]["risk_summary"]["release_blocked"] is True

    await svc.approval(wid, "approved", "alice", "again")
    await svc.approval(wid, "rejected", "bob", "no")
    views = await _views(svc, wid)
    _assert_consistent(*views)
    ctrl = {c["id"]: c["status"] for p in views[0]["phases"] for c in p["controls"]}
    assert ctrl["release_approval"] == "failed" and views[0]["risk_summary"]["release_blocked"] is True


@pytest.mark.asyncio
async def test_exception_release_is_not_blocked_even_with_gaps(svc, monkeypatch):
    ws = await _ws(svc)
    wid = ws["id"]
    crit = [{"title": "SQLi", "severity": "critical", "rule_id": "r"}]
    await _complete_release(svc, monkeypatch, wid, findings=crit)
    await svc.approval(wid, "exception", "alice", "accepted until patch", time.time() + 3600)
    views = await _views(svc, wid)
    _assert_consistent(*views)
    assert views[0]["risk_summary"]["release_blocked"] is False   # matches the gate, as before
    assert views[0]["risk_summary"]["coverage_percent"] < 100     # but the open blocker is still visible


@pytest.mark.asyncio
async def test_fresh_and_partial_workspaces_stay_consistent(svc, monkeypatch):
    ws = await _ws(svc)
    wid = ws["id"]
    _assert_consistent(*await _views(svc, wid))
    assert (await svc.detail(wid))["risk_summary"]["coverage_percent"] == 0
    await _fill_manual_controls(svc, wid)
    views = await _views(svc, wid)
    _assert_consistent(*views)
    assert 0 < views[0]["risk_summary"]["coverage_percent"] < 100 and views[0]["risk_summary"]["release_blocked"] is True


@pytest.mark.asyncio
async def test_trend_replays_approval_and_its_expiry(svc, monkeypatch):
    ws = await _ws(svc)
    wid = ws["id"]
    await _complete_release(svc, monkeypatch, wid)
    await svc.approval(wid, "exception", "alice", "accepted", time.time() + 1.0)
    pts = (await svc.trend(wid))["points"]
    assert pts[-1]["coverage_percent"] == 100
    await asyncio.sleep(1.2)
    pts = (await svc.trend(wid))["points"]
    assert pts[-1]["coverage_percent"] < 100 and max(p["coverage_percent"] for p in pts) == 100


@pytest.mark.asyncio
async def test_trend_reflects_evidence_and_findings(svc):
    ws = await _ws(svc)
    await svc.evidence(ws["id"], {"phase_id": "requirements", "control_id": "security_requirements", "evidence_type": "doc", "reference": "r"})
    await _add(svc, ws["id"], "a", "critical")
    pts = (await svc.trend(ws["id"]))["points"]
    assert pts and pts[-1]["open_findings"] == 1 and pts[-1]["blocking_findings"] == 1
    assert pts[-1]["coverage_percent"] > 0
    assert [p["t"] for p in pts] == sorted(p["t"] for p in pts)


@pytest.mark.asyncio
async def test_trend_empty_workspace_and_missing(svc):
    ws = await _ws(svc)
    assert (await svc.trend(ws["id"]))["points"] == []
    assert await svc.trend("nope") is None


@pytest.mark.asyncio
async def test_compare_reports_new_resolved_persisting(svc, monkeypatch):
    base = await _ws(svc, "r1"); head = await _ws(svc, "r2")
    await _add(svc, base["id"], "Old bug", "high"); await _add(svc, base["id"], "Shared", "medium")
    await _add(svc, head["id"], "Shared", "medium"); await _add(svc, head["id"], "Fresh", "critical")
    await svc.evidence(head["id"], {"phase_id": "requirements", "control_id": "security_requirements", "evidence_type": "doc", "reference": "r"})
    out = await svc.compare(base["id"], head["id"])
    c = out["findings"]["counts"]
    assert c == {"new": 1, "resolved": 1, "persisting": 1}
    assert out["findings"]["new"][0]["title"] == "Fresh" and out["findings"]["resolved"][0]["title"] == "Old bug"
    assert out["coverage_delta"] > 0
    assert {"control": "requirements:security_requirements", "from": "missing", "to": "passed"} in out["controls_changed"]
    assert await svc.compare(base["id"], "nope") is None


@pytest.mark.asyncio
async def test_summary_prioritises_blockers_and_is_rule_based(svc):
    ws = await _ws(svc)
    await _add(svc, ws["id"], "RCE in upload", "critical")
    out = await svc.summary(ws["id"])
    assert out["posture"] == "critical" and out["generated_by"] == "rules-engine"
    assert "blocked from release" in out["headline"]
    assert out["next_actions"][0]["priority"] == "high" and "RCE in upload" in out["next_actions"][0]["text"]
    assert "no owner assigned" in out["next_actions"][0]["text"]
    assert out["text"].startswith(out["headline"])
    assert await svc.summary("nope") is None
