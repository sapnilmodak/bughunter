"""Evidence storage (encryption/retention/download), AI gateway, operations snapshot and the event worker."""
import time

import pytest

from siorf.intelligence.ai_gateway import AIGateway
from siorf.intelligence.errors import IntelligenceError
from siorf.intelligence.records import AssetIn, EvidenceIn, FindingIn, asset_ref
from siorf.intelligence.worker import IntelligenceEventLoop
from tests.intelligence.helpers import FakeAdapter, rec

pytestmark = pytest.mark.asyncio
SECRET = "AKI\x41ABCDEFGHIJKLMNOP"


def finding(fp="fp1", desc="plain description", ev=None):
    return FindingIn(asset_ref("url", "https://a.example.com/"), "vuln", "Issue", "high", "high", "confirmed", fp, "dast", 200.0, desc, evidence=ev or [EvidenceIn("note", {"x": 1})])


async def load(svc, **kw):
    b = await svc.ingest(FakeAdapter([rec("1", assets=[AssetIn("url", "https://a.example.com/", "a", 200.0, identifiers=[("url", "https://a.example.com/")])], findings=[finding(**kw)])]), "w1", "alice", {})
    assert b["status"] == "completed", b
    return (await svc.list_findings("w1"))["items"][0]


class FakeProvider:
    name, model = "fake-local", "fake-1"

    def __init__(self, reply="Looks serious [{id}]", ready=None):
        self.reply, self.ready, self.prompts = reply, ready, []

    async def available(self):
        return self.ready

    async def generate(self, prompt, max_tokens):
        self.prompts.append(prompt)
        return self.reply.format(id=prompt.split('"finding_id": "')[1][:36]) if "{id}" in self.reply else self.reply


# ------------------------------------------------------------------ AI gateway
async def test_ai_disabled_by_default_then_answers_labelled_and_audited(svc):
    f = await load(svc, desc=f"leaked key {SECRET} in config")
    prov = FakeProvider()
    gw = AIGateway(svc, prov)
    with pytest.raises(IntelligenceError) as e:
        await gw.ask("w1", "alice", "explain_finding", f["finding_id"])
    assert e.value.status_code == 403 and prov.prompts == []                              # nothing reached the model
    await svc.set_setting("w1", "ai_enabled", True, "alice")
    out = await gw.ask("w1", "alice", "explain_finding", f["finding_id"])
    assert out["kind"] == "ai_generated" and out["verified"] is False and out["unverified_citations"] == []
    assert SECRET not in prov.prompts[0]                                                    # secrets redacted BEFORE leaving the process
    rows = await gw.audit_log("w1")
    assert rows[0]["outcome"] == "ok" and rows[0]["prompt_hash"] and "prompt" not in rows[0]
    assert await svc.get_finding("w1", f["finding_id"]) is not None and (await svc.get_finding("w1", f["finding_id"]))["version"] == 1   # AI never writes to records


async def test_ai_never_sends_evidence_content_and_flags_made_up_citations(svc):
    f = await load(svc, ev=[EvidenceIn("note", {"marker": "EVIDENCE-BODY-TEXT"})])
    await svc.set_setting("w1", "ai_enabled", True, "alice")
    prov = FakeProvider(reply="See [00000000-0000-0000-0000-000000000000]")
    out = await AIGateway(svc, prov).ask("w1", "alice", "explain_finding", f["finding_id"])
    assert "EVIDENCE-BODY-TEXT" not in prov.prompts[0]
    assert out["unverified_citations"] == ["00000000-0000-0000-0000-000000000000"]


async def test_ai_unavailable_is_honest_503_and_audited_and_tenant_scoped(svc):
    f = await load(svc)
    await svc.set_setting("w1", "ai_enabled", True, "alice")
    gw = AIGateway(svc, FakeProvider(ready="model not pulled"))
    with pytest.raises(IntelligenceError) as e:
        await gw.ask("w1", "alice", "explain_finding", f["finding_id"])
    assert e.value.status_code == 503 and "model not pulled" in str(e.value)
    assert (await gw.audit_log("w1"))[0]["outcome"] == "unavailable"
    await svc.set_setting("w2", "ai_enabled", True, "bob")
    with pytest.raises(IntelligenceError) as e2:
        await AIGateway(svc, FakeProvider()).ask("w2", "bob", "explain_finding", f["finding_id"])
    assert e2.value.status_code == 404                                                      # other tenant's id is invisible
    assert (await gw.status("w1"))["ready"] is False


# ------------------------------------------------------------------ evidence retention / download
async def test_retention_keeps_active_evidence_expires_resolved_and_download_is_audited(svc, db, audit):
    f = await load(svc)
    ev = (await svc.list_evidence("w1"))["items"][0]
    await db.execute("UPDATE ic_evidence SET collected_at=? WHERE evidence_id=?", (time.time() - 400 * 86400, ev["evidence_id"]))
    dry = await svc.apply_retention("w1", "alice")
    assert dry["dry_run"] and dry["evidence_affected"] == 0                                 # linked to an ACTIVE finding: kept
    await svc.transition_finding("w1", f["finding_id"], "false_positive", "alice", "no", None)
    assert (await svc.apply_retention("w1", "alice", dry_run=True))["evidence_affected"] == 1
    assert (await svc.get_evidence("w1", ev["evidence_id"]))["content"] is not None         # dry run changed nothing
    d = await svc.download_evidence("w1", ev["evidence_id"], "alice")
    assert d["sha256"] == ev["content_hash"] and d["content"]
    assert any(a[1] == "intelligence.evidence.download" for a in audit.entries)
    assert (await svc.apply_retention("w1", "alice", dry_run=False))["evidence_affected"] == 1
    gone = await svc.get_evidence("w1", ev["evidence_id"])
    assert gone["content"] is None and gone["content_hash"] == ev["content_hash"] and gone["links"]
    assert (await svc.verify_evidence("w1", ev["evidence_id"]))["integrity_status"] == "expired"
    with pytest.raises(IntelligenceError) as e:
        await svc.download_evidence("w1", ev["evidence_id"], "alice")
    assert e.value.status_code == 410


async def test_download_refuses_tampered_evidence_and_other_tenants(svc, db):
    await load(svc)
    ev = (await svc.list_evidence("w1"))["items"][0]
    with pytest.raises(IntelligenceError):
        await svc.download_evidence("w2", ev["evidence_id"], "bob")
    await db.execute("UPDATE ic_evidence SET content='tampered' WHERE evidence_id=?", (ev["evidence_id"],))
    with pytest.raises(IntelligenceError) as e:
        await svc.download_evidence("w1", ev["evidence_id"], "alice")
    assert e.value.status_code == 409


async def test_encryption_at_rest_roundtrip_and_failure_modes(svc, db, monkeypatch):
    try:
        from cryptography import fernet
    except ImportError as exc:
        pytest.skip(f"cryptography unavailable on this host ({exc}); runs in the container")
    monkeypatch.setenv("INTELLIGENCE_EVIDENCE_KEY", fernet.Fernet.generate_key().decode())
    await load(svc, ev=[EvidenceIn("note", {"marker": "PLAINTEXT-MARKER"})])
    row = await db.fetchone("SELECT * FROM ic_evidence")
    assert row["storage_kind"] == "encrypted" and "PLAINTEXT-MARKER" not in row["content"]      # not readable straight from the database
    assert "PLAINTEXT-MARKER" in (await svc.get_evidence("w1", row["evidence_id"]))["content"]
    assert (await svc.verify_evidence("w1", row["evidence_id"]))["integrity_status"] == "verified"
    monkeypatch.delenv("INTELLIGENCE_EVIDENCE_KEY")
    with pytest.raises(IntelligenceError) as e:
        await svc.get_evidence("w1", row["evidence_id"])
    assert e.value.status_code == 503                                                           # missing key is reported, not treated as tampering
    monkeypatch.setenv("INTELLIGENCE_EVIDENCE_KEY", fernet.Fernet.generate_key().decode())      # WRONG key
    assert (await svc.verify_evidence("w1", row["evidence_id"]))["integrity_status"] == "failed"
    monkeypatch.setenv("INTELLIGENCE_EVIDENCE_KEY", "not-a-key")
    with pytest.raises(IntelligenceError):                                                      # invalid key never falls back to plaintext
        svc._encode_content("x")


# ------------------------------------------------------------------ operations + worker
async def test_operations_reports_real_problems_and_worker_drains_events(svc, db):
    await load(svc)
    ops = await svc.operations("w1")
    assert ops["healthy"] is False and any("event loop is not running" in p for p in ops["problems"])
    assert ops["events"]["by_status"].get("pending", 0) >= 1 and ops["events"]["oldest_pending_age_s"] is not None
    loop = IntelligenceEventLoop(db, {"interval_seconds": 1})
    loop.service = svc
    res = await loop.run_once()
    assert res["processed"] >= 1 and loop.state["runs"] == 1
    assert (await svc.list_risks("w1", "finding"))["total"] == 1                                # the consumer really scored the finding
    await loop.run_once()                                                                       # handlers emit risk.recalculated events; a 2nd pass drains those
    assert (await svc.operations("w1"))["events"]["by_status"].get("pending", 0) == 0
    await db.execute("UPDATE ic_events SET status='dead' WHERE workspace_id='w1' AND event_id=(SELECT event_id FROM ic_events LIMIT 1)")
    assert any("dead-lettered" in p for p in (await svc.operations("w1"))["problems"])
    assert (await svc.operations("w2"))["events"]["by_status"] == {}
    await db.execute("UPDATE ic_batches SET status='running', started_at=?", (time.time() - 7200,))
    assert (await svc.operations("w1"))["ingestion"]["stuck_running"] >= 1
