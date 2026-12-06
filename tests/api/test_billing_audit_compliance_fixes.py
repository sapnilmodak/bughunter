"""Regression tests: scan diff comparability, evidence pack honesty and escaping,
Stripe billing lifecycle and checkout rules, compliance mapping input, compliance score."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import sys
import threading
import time
from types import SimpleNamespace

import httpx
import pytest
import pytest_asyncio
from fastapi import FastAPI

import siorf.api.dependencies as api_dependencies
from siorf.api.auth.dependencies import get_current_user_dependency
from siorf.api.auth.rbac import get_permissions_for_role
from siorf.api.models import AuditEntry, AuditListResponse
from siorf.api.routers import analytics, audits, billing, reports
from siorf.api.services import sast_service
from siorf.api.services.audit_service import get_audit_service
from siorf.api.services.scan_diff_service import ScanDiffService, get_scan_diff_service
from siorf.billing import stripe_billing
from siorf.reporting import module_report
from siorf.storage.database import Database
from siorf.utils.audit_chain import ChainVerificationResult


def user(user_id, role="operator", **extra):
    return {
        "user_id": user_id,
        "username": user_id,
        "role": role,
        "permissions": [p.value for p in get_permissions_for_role(role)],
        **extra,
    }


ADMIN = user("root", "admin")


async def call(app, method, path, **kwargs):
    transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        return await client.request(method, path, **kwargs)


def app_for(module, current_user=ADMIN, overrides=None):
    app = FastAPI()
    app.include_router(module.router)
    app.dependency_overrides[get_current_user_dependency] = lambda: current_user
    app.dependency_overrides.update(overrides or {})
    return app


# --------------------------------------------------------------------------- scan diff


def stored_scan(scan_id, status="completed", path="app.zip", findings=(), file_hash=None):
    return {
        "scan_id": scan_id,
        "status": status,
        "file_path": path,
        "file_hash": file_hash or f"hash-{scan_id}",
        "results": {"findings": list(findings)},
    }


FINDING = {"rule_id": "sqli", "file": "a.py", "line": 3}


@pytest.fixture()
def sast_scans(monkeypatch):
    scans = {}

    async def factory():
        async def get_scan(scan_id):
            return scans.get(scan_id)
        return SimpleNamespace(get_scan=get_scan)

    monkeypatch.setattr(sast_service, "get_sast_service", factory)

    def add(*rows):
        scans.update({r["scan_id"]: r for r in rows})

    return add


@pytest.mark.asyncio
@pytest.mark.parametrize("current", [
    stored_scan("new", status="failed"),
    stored_scan("new", status="running"),
    stored_scan("new", path="other-project.zip"),
    stored_scan("new", path="git:https://example.com/other.git@bbbbbbbbbbbb"),
])
async def test_diff_refuses_to_report_fixed_against_unusable_scan(sast_scans, current):
    sast_scans(stored_scan("old", findings=[FINDING]), current)
    with pytest.raises(ValueError):
        await ScanDiffService(None).diff_scans("sast", "old", "new")


@pytest.mark.asyncio
async def test_diff_refuses_an_unfinished_baseline(sast_scans):
    sast_scans(stored_scan("old", status="failed"), stored_scan("new", findings=[FINDING]))
    with pytest.raises(ValueError):
        await ScanDiffService(None).diff_scans("sast", "old", "new")


@pytest.mark.asyncio
@pytest.mark.parametrize("old_path,new_path", [
    ("app.zip", "app.zip"),
    ("git:https://example.com/app.git@aaaaaaaaaaaa", "git:https://example.com/app.git@bbbbbbbbbbbb"),
    ("git:git@example.com:org/app@aaaaaaaaaaaa", "git:git@example.com:org/app@bbbbbbbbbbbb"),
])
async def test_diff_compares_completed_scans_of_one_target(sast_scans, old_path, new_path):
    sast_scans(stored_scan("old", path=old_path, findings=[FINDING]), stored_scan("new", path=new_path))
    result = await ScanDiffService(None).diff_scans("sast", "old", "new")
    assert result["summary"]["fixed_count"] == 1


# --------------------------------------------------------------------------- evidence pack


def audit_entry(i=1, **extra):
    return {"id": i, "actor": "alice", "action": "scan.create", "detail": {}, "created_at": time.time(),
            "entry_hash": None, "previous_hash": None, **extra}


@pytest.fixture()
def pdf_text(monkeypatch):
    """Every string handed to ReportLab, as Paragraph markup or table cell."""
    import reportlab.platypus as platypus

    seen = []
    real_paragraph, real_table = platypus.Paragraph, platypus.Table

    def paragraph(text, *args, **kwargs):
        seen.append(text)
        return real_paragraph(text, *args, **kwargs)

    class Table(real_table):
        def __init__(self, data, *args, **kwargs):
            seen.extend(c for row in data for c in row if isinstance(c, str))
            super().__init__(data, *args, **kwargs)

    monkeypatch.setattr(platypus, "Paragraph", paragraph)
    monkeypatch.setattr(platypus, "Table", Table)
    return lambda: "\n".join(seen)


def evidence_app(entries, total=None, chain=None):
    class Audits:
        async def list_audits(self, limit=100, offset=0, actor=None, action=None):
            return AuditListResponse(items=[AuditEntry(**e) for e in entries[:limit]],
                                     total=len(entries) if total is None else total)

        async def verify_chain_integrity(self):
            return chain or ChainVerificationResult(valid=True)

    return app_for(audits, overrides={
        get_audit_service: lambda: Audits(),
        get_scan_diff_service: lambda: ScanDiffService(None),
        api_dependencies.get_database: lambda: None,  # an administrator needs no membership lookup
    })


@pytest.mark.asyncio
@pytest.mark.parametrize("target", [
    '<img src="http://127.0.0.1:9/x.png" width="10" height="10"/>',
    "<b>unclosed",
    "a & <nope>",
    "उदाहरण.com",
])
async def test_evidence_pack_target_is_text_not_markup(monkeypatch, pdf_text, target):
    import reportlab.lib.utils as rl_utils

    fetched = []
    real_open = rl_utils.open_for_read

    def open_for_read(name, *args, **kwargs):
        fetched.append(name)
        return real_open(name, *args, **kwargs)

    monkeypatch.setattr(rl_utils, "open_for_read", open_for_read)
    response = await call(evidence_app([audit_entry()]), "POST", "/api/v1/audits/evidence-pack",
                          json={"target": target})
    assert response.status_code == 200, response.text
    assert response.content.startswith(b"%PDF")
    assert not [n for n in fetched if "127.0.0.1" in str(n)]
    assert "<img" not in pdf_text()


@pytest.mark.asyncio
async def test_evidence_pack_states_unavailable_comparison(sast_scans, pdf_text):
    sast_scans(stored_scan("old", findings=[FINDING]), stored_scan("new", status="failed"))
    response = await call(evidence_app([audit_entry()]), "POST", "/api/v1/audits/evidence-pack",
                          params={"workspace_id": "A"}, json={
        "target": "app",
        "scan_diffs": [
            {"scan_type": "sast", "baseline_scan_id": "old", "current_scan_id": "new"},
            {"scan_type": "sast", "baseline_scan_id": "<img src='x'/>", "current_scan_id": "missing"},
        ],
    })
    assert response.status_code == 200, response.text
    text = pdf_text()
    assert "comparison unavailable" in text and "not completed" in text
    assert "<img" not in text


@pytest.mark.parametrize("chain,expected", [
    ({"valid": True, "entries_verified": 0, "legacy_unverified_count": 0}, "NOT VERIFIED"),
    ({"valid": True, "entries_verified": 0, "legacy_unverified_count": 4}, "NOT VERIFIED"),
    ({"valid": True, "entries_verified": 2, "legacy_unverified_count": 4}, "PARTIALLY VERIFIED"),
    ({"valid": True, "entries_verified": 2, "legacy_unverified_count": 0}, "VERIFIED - no tampering"),
    ({"valid": False, "entries_verified": 2, "legacy_unverified_count": 0}, "INTEGRITY VIOLATION"),
])
def test_evidence_pack_chain_label(pdf_text, chain, expected):
    module_report.build_compliance_evidence_pack_pdf(
        target="t", audit_entries=[], chain_verification=chain, scan_summaries=[])
    status_line = next(l for l in pdf_text().splitlines() if "Audit chain status" in l)
    assert f">{expected}" in status_line


@pytest.mark.asyncio
async def test_evidence_pack_states_scope_and_truncation(pdf_text):
    entries = [audit_entry(i) for i in range(1, 251)]
    response = await call(evidence_app(entries, total=900), "POST", "/api/v1/audits/evidence-pack",
                          json={"target": "app"})
    assert response.status_code == 200
    text = pdf_text()
    assert "NOT filtered by target" in text
    assert "200 most recent of 900" in text and "700 older matching entries are NOT included" in text
    assert "Who Authorized What" not in text


def test_evidence_pack_markdown_fallback_is_honest(monkeypatch):
    monkeypatch.setitem(sys.modules, "reportlab.platypus", None)
    content, media_type, _ = module_report.build_compliance_evidence_pack_pdf(
        target="<img src=x>\n## forged", audit_entries=[audit_entry()],
        chain_verification={"valid": True, "entries_verified": 0}, scan_summaries=[], audit_total=5)
    text = content.decode()
    assert media_type == "text/markdown"
    assert "NOT VERIFIED" in text and "NOT filtered by target" in text and "1 most recent of 5" in text
    assert "<img" not in text and "\n## forged" not in text


# --------------------------------------------------------------------------- billing

SECRET = "whsec_unit"


@pytest.fixture()
def stripe_env(monkeypatch):
    monkeypatch.setenv("STRIPE_SECRET_KEY", "sk_test_unit")
    monkeypatch.setenv("STRIPE_WEBHOOK_SECRET", SECRET)
    monkeypatch.setenv("STRIPE_PRICE_ID", "price_base")
    monkeypatch.setenv("STRIPE_PRICE_PACKS", json.dumps({"price_pro": ["core_scans", "asm"]}))


@pytest_asyncio.fixture()
async def db(tmp_path):
    database = Database(str(tmp_path / "billing.db"))
    await database.connect()
    now = time.time()
    for user_id, role in (("owner", "owner"), ("wsadmin", "admin"), ("member", "member")):
        await database.execute(
            "INSERT INTO workspace_members (workspace_id, user_id, role, joined_at) VALUES (?, ?, ?, ?)",
            ("ws-1", user_id, role, now))
    yield database
    await database.close()


def billing_app(db, current_user=ADMIN):
    return app_for(billing, current_user, {api_dependencies.get_database: lambda: db})


async def deliver(db, event):
    payload = json.dumps(event).encode()
    ts = int(time.time())
    digest = hmac.new(SECRET.encode(), f"{ts}.".encode() + payload, hashlib.sha256).hexdigest()
    response = await call(billing_app(db), "POST", "/api/v1/billing/webhook", content=payload,
                          headers={"Stripe-Signature": f"t={ts},v1={digest}"})
    assert response.status_code == 200, response.text
    return response.json()["entitlement_updated"]


def event(event_type, created, obj, event_id=None):
    return {"id": event_id or f"evt_{event_type}_{created}", "type": event_type, "created": created,
            "data": {"object": obj}}


def session(created, kind="completed", sub="sub_1", paid="paid", price="price_base"):
    return event(f"checkout.session.{kind}", created, {
        "id": f"cs_{sub}", "payment_status": paid, "status": "complete", "customer": "cus_1",
        "subscription": sub, "metadata": {"workspace_id": "ws-1", "price_id": price},
    })


def sub_event(created, state="active", sub="sub_1", kind="updated", price="price_base"):
    return event(f"customer.subscription.{kind}", created, {
        "id": sub, "status": state, "customer": "cus_1", "metadata": {"workspace_id": "ws-1"},
        "items": {"data": [{"price": {"id": price}}]},
    })


async def row(db):
    return await db.fetchone("SELECT * FROM subscriptions WHERE workspace_id = ?", ("ws-1",))


async def state(db):
    return (await row(db) or {}).get("status")


@pytest.mark.asyncio
async def test_unpaid_session_activates_only_after_async_success(stripe_env, db):
    assert await deliver(db, session(100, paid="unpaid")) is False
    assert await row(db) is None
    assert await deliver(db, session(200, kind="async_payment_succeeded")) is True
    assert await state(db) == "active"


@pytest.mark.asyncio
async def test_async_failure_never_activates(stripe_env, db):
    await deliver(db, session(100, paid="unpaid"))
    await deliver(db, session(200, kind="async_payment_failed", paid="unpaid"))
    assert await state(db) != "active"


@pytest.mark.asyncio
async def test_lifecycle_events_change_state(stripe_env, db):
    await deliver(db, session(100))
    assert await deliver(db, event("invoice.payment_failed", 200, {"subscription": "sub_1"}))
    assert await state(db) == "past_due"
    assert await deliver(db, sub_event(300, "active", price="price_pro"))
    assert await state(db) == "active"
    assert json.loads((await row(db))["module_packs_json"])["asm"] is True
    assert await deliver(db, event("invoice.payment_failed", 400, {
        "parent": {"subscription_details": {"subscription": "sub_1"}}}))
    assert await state(db) == "past_due"
    assert await deliver(db, sub_event(500, "canceled", kind="deleted"))
    assert await state(db) == "canceled"


@pytest.mark.asyncio
async def test_stale_and_replayed_events_are_ignored(stripe_env, db):
    paid = session(100)
    await deliver(db, paid)
    await deliver(db, sub_event(300, "past_due"))
    assert await deliver(db, sub_event(200, "active")) is False
    assert await deliver(db, paid) is False
    assert await deliver(db, sub_event(300, "active", price="price_pro")) is False  # same second
    assert await state(db) == "past_due"
    await deliver(db, sub_event(400, "canceled", kind="deleted"))
    assert await deliver(db, sub_event(900, "active")) is False
    assert await deliver(db, session(901)) is False
    assert await state(db) == "canceled"
    # A new paid subscription after cancellation is accepted.
    assert await deliver(db, session(1000, sub="sub_2")) is True
    assert await state(db) == "active"
    # Late events about the old subscription do not touch the new one.
    assert await deliver(db, sub_event(1100, "canceled", kind="deleted")) is False
    assert await state(db) == "active"


@pytest.mark.asyncio
async def test_cancellation_before_checkout_event_is_remembered(stripe_env, db):
    await deliver(db, sub_event(200, "canceled", kind="deleted"))
    await deliver(db, session(100))
    assert await state(db) == "canceled"


@pytest.mark.asyncio
async def test_packs_follow_the_price(stripe_env, db):
    await deliver(db, session(100, price="price_unknown"))
    packs = json.loads((await row(db))["module_packs_json"])
    assert not any(packs[p] for p in stripe_billing.MODULE_PACKS)
    await deliver(db, sub_event(200, price="price_pro"))
    packs = json.loads((await row(db))["module_packs_json"])
    assert packs["asm"] and not packs["sast"]


@pytest.mark.asyncio
async def test_non_ascii_signature_is_400(stripe_env, db, monkeypatch):
    monkeypatch.setitem(sys.modules, "stripe", None)  # exercise the built-in verifier too
    response = await call(billing_app(db), "POST", "/api/v1/billing/webhook", content=b"{}",
                          headers=[(b"stripe-signature", f"t={int(time.time())},v1=é".encode("latin-1"))])
    assert response.status_code == 400, response.text


@pytest.fixture()
def stripe_calls(monkeypatch):
    calls = []

    def fake(**kwargs):
        calls.append({**kwargs, "thread": threading.current_thread()})
        return {"available": True, "ok": True, "url": "https://stripe.invalid/s", "session_id": "cs_1"}

    monkeypatch.setattr(billing, "create_checkout_session", fake)
    return calls


async def checkout(db, current_user, **body):
    return await call(billing_app(db, current_user), "POST", "/api/v1/billing/checkout",
                      json={"workspace_id": "ws-1", **body})


@pytest.mark.asyncio
async def test_checkout_needs_workspace_owner_or_admin(stripe_env, db, stripe_calls):
    assert (await checkout(db, user("member"))).status_code == 403
    assert not stripe_calls
    for allowed in (user("owner"), user("wsadmin"), ADMIN):
        assert (await checkout(db, allowed)).status_code == 200


@pytest.mark.asyncio
async def test_checkout_rejects_unlisted_price(stripe_env, db, stripe_calls):
    assert (await checkout(db, user("owner"), price_id="price_cheap")).status_code == 400
    assert not stripe_calls
    assert (await checkout(db, user("owner"), price_id="price_pro")).status_code == 200


@pytest.mark.asyncio
@pytest.mark.parametrize("existing", ["active", "past_due"])
async def test_checkout_refuses_a_second_subscription(stripe_env, db, stripe_calls, existing):
    await db.execute(
        "INSERT INTO subscriptions (workspace_id, status, created_at, updated_at) VALUES (?, ?, ?, ?)",
        ("ws-1", existing, 1.0, 1.0))
    assert (await checkout(db, user("owner"))).status_code == 409
    assert not stripe_calls


@pytest.mark.asyncio
async def test_checkout_blank_workspace_is_422(stripe_env, db, stripe_calls):
    response = await call(billing_app(db), "POST", "/api/v1/billing/checkout", json={"workspace_id": "   "})
    assert response.status_code == 422


@pytest.mark.asyncio
async def test_checkout_email_and_off_loop_call(stripe_env, db, stripe_calls):
    await checkout(db, user("owner"))
    assert stripe_calls[-1]["customer_email"] is None
    assert stripe_calls[-1]["thread"] is not threading.current_thread()
    await checkout(db, user("owner", email="o@example.com"), customer_email="not-an-email")
    assert stripe_calls[-1]["customer_email"] == "o@example.com"


@pytest.mark.asyncio
async def test_owner_without_settings_permission_can_read_status(stripe_env, db):
    response = await call(billing_app(db, user("owner")), "GET", "/api/v1/billing/status")
    assert response.status_code == 200, response.text


def test_checkout_request_carries_price_metadata_to_subscription(stripe_env, monkeypatch):
    monkeypatch.setitem(sys.modules, "stripe", None)
    sent = {}

    class Client:
        def __init__(self, **_):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *_):
            return False

        def post(self, url, data, auth):
            sent.update(data)
            return SimpleNamespace(status_code=200, json=lambda: {"id": "cs", "url": "u"})

    monkeypatch.setattr(stripe_billing.httpx, "Client", Client)
    assert stripe_billing.create_checkout_session(workspace_id="ws-1")["ok"]
    assert sent["metadata[price_id]"] == "price_base"
    assert sent["subscription_data[metadata][workspace_id]"] == "ws-1"
    assert stripe_billing.create_checkout_session(price_id="price_cheap", workspace_id="ws-1")["ok"] is False


# --------------------------------------------------------------------------- compliance mapping


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ["map", "annotate"])
async def test_compliance_map_accepts_string_evidence(mode):
    finding = {"title": "x", "severity": "high", "evidence": "raw response text", "extra": 1}
    response = await call(app_for(reports), "POST", "/api/v1/reports/compliance-packs/map",
                          json={"findings": [finding], "mode": mode})
    assert response.status_code == 200, response.text
    if mode == "annotate":
        assert response.json()["findings"][0]["extra"] == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("body", [
    {"findings": ["text"]},
    {"findings": [None]},
    {"finding": "text"},
    {"findings": "text"},
    {"findings": [{}], "pack_ids": "soc2"},
    {"findings": [{}] * 1001},
    {},
])
async def test_compliance_map_rejects_bad_input_with_400(body):
    response = await call(app_for(reports), "POST", "/api/v1/reports/compliance-packs/map", json=body)
    assert response.status_code == 400, response.text


# --------------------------------------------------------------------------- compliance score


def scores(monkeypatch, scans):
    """scans: list of (state, findings)."""
    jobs = [SimpleNamespace(job_id=str(i), state=state) for i, (state, _) in enumerate(scans)]

    class Service:
        async def list_scans(self, **_):
            return jobs, len(jobs)

        async def get_findings(self, scan_id, **_):
            return scans[int(scan_id)][1]

    monkeypatch.setattr(analytics, "scan_service", Service())
    return asyncio.ensure_future(call(app_for(analytics), "GET", "/api/v1/analytics/compliance"))


@pytest.mark.asyncio
@pytest.mark.parametrize("scans", [[], [("failed", [])], [("running", [{"severity": "critical"}])]])
async def test_compliance_without_completed_scan_is_not_assessed(monkeypatch, scans):
    body = (await scores(monkeypatch, scans)).json()
    assert body["status"] == "not_assessed" and body["compliance_score"] is None


@pytest.mark.asyncio
@pytest.mark.parametrize("severity,count", [("critical", 1), ("critical", 2), ("high", 1), ("high", 4)])
async def test_open_critical_or_high_is_never_compliant(monkeypatch, severity, count):
    body = (await scores(monkeypatch, [("completed", [{"severity": severity}] * count)])).json()
    assert body["status"] == "needs-improvement"


@pytest.mark.asyncio
async def test_compliance_ignores_resolved_findings(monkeypatch):
    findings = [
        {"severity": "critical", "status": "fixed"},
        {"severity": "critical", "status": "false_positive"},
        {"severity": "high", "lifecycle": {"status": "false-positive"}},
    ]
    body = (await scores(monkeypatch, [("completed", findings)])).json()
    assert (body["status"], body["compliance_score"], body["critical_findings"]) == ("compliant", 100, 0)
    assert body["total_findings"] == 0 and body["resolved_findings"] == 3


@pytest.mark.asyncio
async def test_verified_and_accepted_risk_stay_open(monkeypatch):
    findings = [{"severity": "high", "status": "verified"}, {"severity": "high", "status": "accepted-risk"}]
    body = (await scores(monkeypatch, [("completed", findings)])).json()
    assert body["high_findings"] == 2 and body["status"] != "compliant"
