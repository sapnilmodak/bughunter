"""END-TO-END ACCEPTANCE (Phase 4E §23), against a real Object-Lock object store:

Approved campaign -> approved signed validation module -> validation plan -> scope check -> authorization -> execution -> result -> evidence ingestion (server-side hash)
-> immutable storage -> signed manifest -> custody events -> integrity verification (VERIFIED) -> finding association -> attack-graph correlation -> campaign journal ->
recorded-event replay -> evidence export -> offline package verification -> report availability.
Execution uses the non-destructive in-process 4C runner (Phase 4D, the isolated execution engine, is not part of this repository), which is stated in the completion report."""
import json
import os
import time
import uuid

import pytest
import pytest_asyncio

from siorf.campaigns.store import S3Store
from siorf.evidence_intel import exports as ex
from siorf.evidence_intel.anchor import DirAnchor
from siorf.evidence_intel.service import EvidenceIntelService
from tests.campaigns.conftest import ADMIN, APPR1, LEAD, OP, make_active
from tests.evidence_intel.conftest import add_root_user, real
from tests.evidence_intel.test_exports_ops import independent_verify
from tests.evidence_intel.test_graph import put_path, step
from tests.reasoning.conftest import put_asset, put_finding
from tests.validation.conftest import APR, REG, REV, config_module, publish

pytestmark = pytest.mark.asyncio


@real
async def test_full_acceptance_pipeline(svc, vs, pubkey, clock, s3client, bucket, tmp_path, monkeypatch):
    monkeypatch.setenv("EVIDENCE_EXPORT_DIR", str(tmp_path / "exports"))
    svc._store = S3Store(s3client, bucket, "COMPLIANCE")
    ei = EvidenceIntelService(svc, DirAnchor(str(tmp_path / "anchor"), independent=True))
    await ei.ensure_schema()
    await add_root_user(svc.db)                    # an export is built with the requester's current account rights

    # 1. approved campaign + assets + a reported (unconfirmed) finding
    camp = await make_active(svc, clock, "w1")
    cid = camp["campaign_id"]
    await put_asset(svc.db, "w1", "h1", "host", "app1.example.com", "app1.example.com", "critical", json.dumps({"os": "Linux", "config": {"mfa_enforced": False}}))
    await put_finding(svc.db, "w1", "f1", "h1", "MFA not enforced", 287, verification="unverified")

    # 2. approved, signed validation module
    await publish(vs, pubkey, config_module())

    # 3-6. plan -> scope verification -> approval -> authorization + execution
    plan = await vs.create_plan("w1", LEAD, cid, "mfa check", [{"asset_id": "h1", "module_id": "mfa-config", "input": {"asset_id": "h1"}, "finding_id": "f1", "update_finding": True}], "lab")
    assert (await vs.validate_plan("w1", LEAD, plan["plan_id"]))["ok"]
    await vs.submit_plan("w1", LEAD, plan["plan_id"])
    await vs.decide_plan("w1", APPR1, plan["plan_id"], True, "approved")
    res = (await vs.execute_plan("w1", OP, plan["plan_id"]))["results"][0]
    assert res["status"] == "VALIDATED" and res["verification_level"] == "verified_non_destructive"
    aid = res["evidence_artifact_id"]
    assert aid

    # 7-9. evidence: server-side hash, immutable storage, signed manifest AT ingestion (hook), custody events
    art = await svc.get_artifact("w1", aid)
    sha = art["versions"][0]["sha256"]
    row = await svc.db.fetchone("SELECT storage_key FROM cg_artifact_versions WHERE artifact_id=?", (aid,))
    assert svc.store.retention_state(row["storage_key"])["mode"] == "COMPLIANCE"
    with pytest.raises(Exception):
        svc.store.delete(row["storage_key"])                                                  # storage-level: deletion inside retention is refused
    man = await ei.get_manifest("w1", ADMIN, aid)
    assert man["at_ingestion"] is True and man["signature_valid"] and man["manifest"]["sha256"] == sha and man["manifest"]["campaign_id"] == cid
    acts = [e["action"] for e in (await svc.custody_trail("w1", aid))["events"]]
    assert acts[:3] == ["created", "collected", "ingested"] and "verified" in acts

    # 10. finding association (the result already updated the finding; the artifact is linked to it explicitly)
    await svc.link_artifact("w1", ADMIN, aid, "finding", "f1")
    assert (await svc.db.fetchone("SELECT verification_status FROM ic_findings WHERE finding_id='f1'"))["verification_status"] == "verified"

    # 11. integrity verification over the pinned (anchored, signed) custody chain
    cp = await ei.create_checkpoint("w1", ADMIN)
    assert cp["created"] and cp["checkpoint"]["anchor_status"] == "anchored"
    v = await ei.verify_integrity("w1", ADMIN, aid)
    assert v["status"] == "VERIFIED", v["checks"]
    assert all(c["ok"] is True for c in v["checks"].values())

    # 12. attack-graph correlation: one step of a path is validated; the path is NOT proven
    await put_path(svc.db, "w1", "an1", "p1", [step(0, "MFA bypass on app1", refs={"finding_id": "f1"}), step(1, "lateral movement", ev="MISSING", sc="HYPOTHETICAL")], goal_asset="h1")
    await ei.link_result("w1", ADMIN, "an1", "p1", "edge", "", res["result_id"], step_index=0)
    pe = await ei.path_evidence("w1", ADMIN, "p1", "an1")
    assert pe["steps"][0]["state"] == "VALIDATED" and pe["steps"][1]["state"] == "HYPOTHETICAL" and pe["chain_proven"] is False
    assert pe["steps"][0]["evidence"]["artifacts"][0]["artifact_id"] == aid
    assert pe["business_impact"]["level"] == "critical" and pe["business_impact"]["evidence_strength"]["findings_with_validated_result"] == 1

    # 13-14. journal + recorded-event replay: the validation result is in the reconstructed state, nothing was re-executed
    j = await ei.journal("w1", ADMIN, cid)
    assert j["trusted"] and {"plan.approved", "result.recorded", "evidence.attached"} <= {e["event_type"] for e in j["entries"]}
    rid = (await ei.start_replay("w1", ADMIN, cid))["replay_id"]
    before_results = (await svc.db.fetchone("SELECT COUNT(*) AS n FROM vm_results"))["n"]
    st = await ei.replay_state("w1", ADMIN, rid, position=len(j["entries"]))
    assert st["state"]["validation"]["results"][res["result_id"]]["status"] == "VALIDATED"
    assert any(e["sha256"] == sha for e in st["state"]["campaign"]["evidence"]) and st["deterministic"]
    assert (await svc.db.fetchone("SELECT COUNT(*) AS n FROM vm_results"))["n"] == before_results         # replay executed nothing
    snap = await ei.create_snapshot("w1", ADMIN, cid)
    assert (await ei.state_at("w1", ADMIN, cid, len(j["entries"])))["snapshot_used"] == snap["snapshot_id"]
    pos_plan = next(e["position"] for e in j["entries"] if e["event_type"] == "plan.approved")
    cmp = await ei.replay_compare("w1", ADMIN, rid, pos_plan, len(j["entries"]))
    assert cmp["identical"] is False and any("results" in d["path"] for d in cmp["differences"])

    # 15-17. export job -> package -> offline verification (independent code path)
    await ei.create_checkpoint("w1", ADMIN)
    e = await ei.request_export("w1", ADMIN, campaign_id=cid)
    done = await ei.run_export("w1", e["export_id"])
    assert done["status"] == "done" and done["verification"]["ok"]
    assert done["verification"]["integrity_by_status"] == {"VERIFIED": 1}
    dl = await ei.export_download("w1", ADMIN, e["export_id"])
    assert independent_verify(dl["path"], svc.signer.public_pem)
    assert ex.verify_package(dl["path"], svc.signer.public_pem)["ok"]

    # 18. report availability
    rep = await svc.executive_report("w1", cid, ADMIN, str(uuid.uuid4()))
    assert rep["digest_sha256"] and rep["campaign"]["campaign_id"] == cid if "campaign" in rep else rep["digest_sha256"]

    # final: the whole chain still verifies and the anchor still matches
    assert (await ei.verify_checkpoints("w1"))["status"] == "VERIFIED" and (await ei.journal_consistency("w1", ADMIN, cid))["ok"]
