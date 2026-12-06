import asyncio

import pytest

from siorf.campaigns.governance import evaluate_scope, normalize_scope, validate_roe
from siorf.intelligence.errors import IntelligenceError
from tests.campaigns.conftest import ADMIN, APPR1, APPR2, LEAD, OBS, OP, OUT, ROE, make_active

pytestmark = pytest.mark.asyncio


async def test_full_lifecycle_and_replay_matches_live_state(svc, clock):
    c = await make_active(svc, clock)
    cid = c["campaign_id"]
    assert c["status"] == "active"
    await svc.record_event("w1", OP, cid, "op.note", {"text": "started recon"})
    await svc.check_scope("w1", OP, cid, "https://www.example.com/login")
    s = await svc.suspend("w1", APPR1, cid, "customer reported an outage")
    assert s["status"] == "suspended"
    req = await svc.request_resume("w1", LEAD, cid, "outage unrelated")
    await svc.vote("w1", APPR1, req["approval_id"], "approve", None)
    assert (await svc.get_campaign("w1", cid))["status"] == "active"
    await svc.complete("w1", LEAD, cid)
    r = await svc.replay("w1", cid)
    assert r["integrity"]["ok"] and r["deterministic"] and r["state"]["status"] == "completed"
    assert r["consistent_with_live"], r["drift_vs_live"]
    assert r["valid"]
    assert [e["type"] for e in r["timeline"]][0] == "campaign.created"


async def test_activation_requires_scope_roe_and_second_person(svc, clock):
    c = await svc.create_campaign("w1", LEAD, "x", ["o"], None, None, clock() + 1000)
    cid = c["campaign_id"]
    with pytest.raises(IntelligenceError, match="in-scope"):
        await svc.request_activation("w1", LEAD, cid)
    await svc.change_scope("w1", LEAD, cid, [{"kind": "include", "target_type": "domain", "value": "example.com"}], [], None)
    with pytest.raises(IntelligenceError, match="rules of engagement"):
        await svc.request_activation("w1", LEAD, cid)
    await svc.propose_roe("w1", LEAD, cid, ROE)
    await svc.add_member("w1", LEAD, cid, "appr1", "approver")
    req = await svc.request_activation("w1", LEAD, cid)
    with pytest.raises(IntelligenceError) as e:                       # the requester (not an approver anyway) cannot approve
        await svc.vote("w1", LEAD, req["approval_id"], "approve", None)
    assert e.value.status_code == 403
    with pytest.raises(IntelligenceError, match="not 'approved'|requires status"):
        await svc.activate("w1", LEAD, cid)
    await svc.vote("w1", APPR1, req["approval_id"], "approve", None)
    with pytest.raises(IntelligenceError, match="already"):
        await svc.vote("w1", APPR1, req["approval_id"], "approve", None)
    assert (await svc.activate("w1", LEAD, cid))["status"] == "active"


async def test_admin_cannot_approve_own_request(svc, clock):
    camp = await svc.create_campaign("w1", ADMIN, "adm", ["o"], None, None, clock() + 1000)
    cid = camp["campaign_id"]
    await svc.change_scope("w1", ADMIN, cid, [{"kind": "include", "target_type": "ip", "value": "10.0.0.7"}], [], None)
    await svc.propose_roe("w1", ADMIN, cid, ROE)
    req = await svc.request_activation("w1", ADMIN, cid)
    with pytest.raises(IntelligenceError, match="segregation") as e:
        await svc.vote("w1", ADMIN, req["approval_id"], "approve", None)
    assert e.value.status_code == 403


async def test_two_approvals_required_by_roe(svc, clock):
    camp = await svc.create_campaign("w1", LEAD, "dual", ["o"], None, None, clock() + 1000)
    cid = camp["campaign_id"]
    for a in ("appr1", "appr2"):
        await svc.add_member("w1", LEAD, cid, a, "approver")
    await svc.change_scope("w1", LEAD, cid, [{"kind": "include", "target_type": "ip", "value": "10.0.0.5"}], [], None)
    await svc.propose_roe("w1", LEAD, cid, {**ROE, "required_approvals": 2})
    req = await svc.request_activation("w1", LEAD, cid)
    assert req["required_approvals"] == 2
    await svc.vote("w1", APPR1, req["approval_id"], "approve", None)
    assert (await svc.get_campaign("w1", cid))["status"] == "pending_approval"
    await svc.vote("w1", APPR2, req["approval_id"], "approve", None)
    assert (await svc.get_campaign("w1", cid))["status"] == "approved"


async def test_rejection_returns_to_draft_and_scope_edit_invalidates_approval(svc, clock):
    camp = await svc.create_campaign("w1", LEAD, "rej", ["o"], None, None, clock() + 1000)
    cid = camp["campaign_id"]
    await svc.add_member("w1", LEAD, cid, "appr1", "approver")
    await svc.change_scope("w1", LEAD, cid, [{"kind": "include", "target_type": "domain", "value": "example.org"}], [], None)
    await svc.propose_roe("w1", LEAD, cid, ROE)
    req = await svc.request_activation("w1", LEAD, cid)
    await svc.vote("w1", APPR1, req["approval_id"], "reject", "scope too wide")
    assert (await svc.get_campaign("w1", cid))["status"] == "draft"
    req = await svc.request_activation("w1", LEAD, cid)
    await svc.vote("w1", APPR1, req["approval_id"], "approve", None)
    assert (await svc.get_campaign("w1", cid))["status"] == "approved"
    await svc.change_scope("w1", LEAD, cid, [{"kind": "include", "target_type": "domain", "value": "evil.example.org"}], [], None)   # widening after approval
    c = await svc.get_campaign("w1", cid)
    assert c["status"] == "draft" and all(r["status"] == "pending" for r in c["roe"])
    with pytest.raises(IntelligenceError):
        await svc.activate("w1", LEAD, cid)
    assert (await svc.replay("w1", cid))["consistent_with_live"]


async def test_live_scope_change_needs_approval(svc, clock):
    cid = (await make_active(svc, clock))["campaign_id"]
    r = await svc.change_scope("w1", LEAD, cid, [{"kind": "include", "target_type": "domain", "value": "extra.net"}], [], "new subsidiary")
    assert r["pending_approval"] and not any(s["value"] == "extra.net" for s in (await svc.get_campaign("w1", cid))["scope"])
    await svc.vote("w1", APPR1, r["approval_id"], "approve", None)
    assert any(s["value"] == "extra.net" for s in (await svc.get_campaign("w1", cid))["scope"])
    assert (await svc.replay("w1", cid))["consistent_with_live"]


async def test_operator_rbac(svc, clock):
    cid = (await make_active(svc, clock))["campaign_id"]
    for actor, fn in ((OBS, lambda a: svc.record_event("w1", a, cid, "op.x", {})), (OP, lambda a: svc.change_scope("w1", a, cid, [{"kind": "include", "target_type": "ip", "value": "10.1.1.1"}], [], None)),
                      (OP, lambda a: svc.suspend("w1", a, cid, "because")), (OUT, lambda a: svc.record_event("w1", a, cid, "op.x", {})), (OBS, lambda a: svc.complete("w1", a, cid))):
        with pytest.raises(IntelligenceError) as e:
            await fn(actor)
        assert e.value.status_code == 403
    await svc.record_event("w1", OP, cid, "op.note", {"t": 1})                        # operator may write
    req = await svc.request_extension("w1", LEAD, cid, (await svc.get_campaign("w1", cid))["expires_at"] + 100, "need more time")
    with pytest.raises(IntelligenceError) as e:
        await svc.vote("w1", OP, req["approval_id"], "approve", None)                  # operator may not approve
    assert e.value.status_code == 403


async def test_suspension_blocks_operations_immediately_and_is_audited(svc, clock):
    cid = (await make_active(svc, clock))["campaign_id"]
    await svc.suspend("w1", ADMIN, cid, "emergency stop")
    for call in (svc.record_event("w1", OP, cid, "op.note", {}), svc.store_artifact("w1", OP, "e", "log", b"data", campaign_id=cid), svc.link_finding("w1", OP, cid, "f")):
        with pytest.raises(IntelligenceError, match="suspended"):
            await call
    assert (await svc.check_scope("w1", OP, cid, "www.example.com"))["in_scope"] is False
    trail = await svc.audit_trail("w1", cid)
    assert trail["integrity"]["ok"]
    last = [e for e in trail["events"] if e["event_type"] == "status.changed"][-1]
    assert last["payload"]["to"] == "suspended" and last["actor"] == "root"
    other = (await make_active(svc, clock))["campaign_id"]
    with pytest.raises(IntelligenceError, match="reason"):
        await svc.suspend("w1", ADMIN, other, " ")


async def test_audit_filters_preserve_full_chain_and_cursor(svc, clock):
    cid = (await make_active(svc, clock))["campaign_id"]
    for correlation in ("first-note", "second-note"):
        await svc.record_event("w1", OP, cid, "op.note", {"note": correlation}, correlation)

    full = await svc.audit_trail("w1", cid)
    first = await svc.audit_trail("w1", cid, actor=OP.user_id, event_type="op.note", limit=1)
    assert first["integrity"] == full["integrity"] and first["integrity"]["ok"]
    assert first["events"][0]["correlation_id"] == "first-note"
    assert first["next_after_seq"] == first["events"][0]["seq"]
    second = await svc.audit_trail("w1", cid, actor=OP.user_id, event_type="op.note", after_seq=first["next_after_seq"], limit=1)
    assert second["events"][0]["correlation_id"] == "second-note"
    assert second["next_after_seq"] is None
    assert (await svc.audit_trail("w1", cid, correlation_id="second-note"))["events"] == second["events"]

    with pytest.raises(IntelligenceError) as exc:
        await svc.audit_trail("w2", cid, limit=1)
    assert exc.value.status_code == 404

    clock.advance(86400 * 31)
    assert await svc.audit_trail("w1", cid) == full


async def test_expiry_is_enforced_on_access(svc, clock):
    cid = (await make_active(svc, clock))["campaign_id"]
    clock.advance(86400 * 31)
    with pytest.raises(IntelligenceError, match="expired"):
        await svc.store_artifact("w1", OP, "late", "log", b"x", campaign_id=cid)
    assert (await svc.get_campaign("w1", cid))["status"] == "expired"
    r = await svc.replay("w1", cid)
    assert r["state"]["status"] == "expired" and r["consistent_with_live"]


async def test_concurrent_activation_only_one_wins(svc, clock):
    camp = await svc.create_campaign("w1", LEAD, "race", ["o"], None, None, clock() + 1000)
    cid = camp["campaign_id"]
    await svc.add_member("w1", LEAD, cid, "appr1", "approver")
    await svc.change_scope("w1", LEAD, cid, [{"kind": "include", "target_type": "ip", "value": "10.0.0.1"}], [], None)
    await svc.propose_roe("w1", LEAD, cid, ROE)
    req = await svc.request_activation("w1", LEAD, cid)
    await svc.vote("w1", APPR1, req["approval_id"], "approve", None)
    res = await asyncio.gather(svc.activate("w1", LEAD, cid), svc.activate("w1", LEAD, cid), return_exceptions=True)
    assert sum(1 for r in res if isinstance(r, dict)) == 1 and sum(1 for r in res if isinstance(r, IntelligenceError)) == 1
    assert (await svc.replay("w1", cid))["valid"]


async def test_operators_cannot_forge_governance_events(svc, clock):
    cid = (await make_active(svc, clock))["campaign_id"]
    for bad in ("status.changed", "approval.decided", "op", "OP.x", "op.x y"):
        with pytest.raises(IntelligenceError):
            await svc.record_event("w1", OP, cid, bad, {"to": "completed"})


async def test_tenant_isolation(svc, clock):
    cid = (await make_active(svc, clock))["campaign_id"]
    a = await svc.store_artifact("w1", OP, "e", "log", b"secret", campaign_id=cid)
    for coro in (svc.get_campaign("w2", cid), svc.audit_trail("w2", cid), svc.replay("w2", cid), svc.get_artifact("w2", a["artifact_id"]), svc.executive_report("w2", cid, ADMIN),
                 svc.read_artifact("w2", ADMIN, a["artifact_id"]), svc.require_operational("w2", cid, ADMIN)):
        with pytest.raises(IntelligenceError) as e:
            await coro
        assert e.value.status_code == 404
    assert await svc.list_campaigns("w2") == [] and await svc.list_artifacts("w2") == []
    assert (await svc.custody_trail("w2"))["count"] == 0
    with pytest.raises(IntelligenceError):                                              # w2 member cannot be added to a w1 campaign
        await svc.add_member("w1", LEAD, cid, "w2user", "operator")


async def test_scope_evaluation_default_deny_and_exclusion_wins(svc, clock):
    cid = (await make_active(svc, clock))["campaign_id"]
    chk = lambda t: svc.check_scope("w1", OP, cid, t)
    assert (await chk("https://shop.example.com/x"))["in_scope"]
    assert not (await chk("https://pay.example.com/"))["in_scope"]
    assert not (await chk("https://evil.com"))["in_scope"]
    assert not (await chk("notexample.com"))["in_scope"]


async def test_execution_gate_authorizes_only_active_in_scope_and_logs_both_outcomes(svc, clock):
    cid = (await make_active(svc, clock))["campaign_id"]
    ok = await svc.authorize_execution("w1", OP, cid, "https://shop.example.com")
    assert ok["in_scope"]
    for target in ("https://pay.example.com", "https://evil.com"):
        with pytest.raises(IntelligenceError) as e:
            await svc.authorize_execution("w1", OP, cid, target)
        assert e.value.status_code == 403
    with pytest.raises(IntelligenceError) as e:                                       # observers may not start work
        await svc.authorize_execution("w1", OBS, cid, "https://shop.example.com")
    assert e.value.status_code == 403
    types = [e["event_type"] for e in (await svc.audit_trail("w1", cid))["events"]]
    assert types.count("scan.authorized") == 1 and types.count("scan.refused") == 2
    await svc.suspend("w1", ADMIN, cid, "stop")
    with pytest.raises(IntelligenceError, match="suspended"):
        await svc.authorize_execution("w1", OP, cid, "https://shop.example.com")
    with pytest.raises(IntelligenceError) as e:                                       # other tenant cannot use the campaign
        await svc.authorize_execution("w2", ADMIN, cid, "https://shop.example.com")
    assert e.value.status_code == 404
    assert (await svc.replay("w1", cid))["valid"]


async def test_roe_can_forbid_active_scanning(svc, clock):
    cid = (await make_active(svc, clock, roe={**ROE, "forbidden_actions": ["active_scanning"]}))["campaign_id"]
    with pytest.raises(IntelligenceError, match="forbid"):
        await svc.authorize_execution("w1", OP, cid, "https://shop.example.com")


def test_scope_helpers():
    items = [{"scope_id": "1", "kind": "include", "target_type": "cidr", "value": "10.0.0.0/24"}, {"scope_id": "2", "kind": "exclude", "target_type": "ip", "value": "10.0.0.9"},
             {"scope_id": "3", "kind": "include", "target_type": "url", "value": "https://a.test/app"}]
    assert evaluate_scope(items, "10.0.0.5")["in_scope"] and not evaluate_scope(items, "10.0.0.9")["in_scope"] and not evaluate_scope(items, "10.0.1.5")["in_scope"]
    assert evaluate_scope(items, "https://a.test/app/x")["in_scope"] and not evaluate_scope(items, "https://a.test/application")["in_scope"]
    assert normalize_scope("domain", "Example.COM.") == "example.com"
    for t, v in (("domain", "not a domain"), ("cidr", "999.1.1.1/8"), ("url", "ftp://x"), ("ip", "x")):
        with pytest.raises(IntelligenceError):
            normalize_scope(t, v)
    with pytest.raises(IntelligenceError):
        validate_roe({"allowed_actions": ["recon"], "forbidden_actions": ["recon"]})
    with pytest.raises(IntelligenceError):
        validate_roe({"allowed_actions": ["recon"], "bogus": 1})


async def test_expiry_required_and_bounded(svc, clock):
    with pytest.raises(IntelligenceError):
        await svc.create_campaign("w1", LEAD, "n", ["o"], None, None, clock() - 5)
    with pytest.raises(IntelligenceError):
        await svc.create_campaign("w1", LEAD, "n", ["o"], None, None, clock() + 86400 * 4000)
