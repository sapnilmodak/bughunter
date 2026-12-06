"""Integrity verifier: VERIFIED only when every mandatory check ran and passed; each failure mode gets its own status."""
import os
import stat
import uuid

import pytest

from siorf.campaigns.store import S3Store, scope_tag
from siorf.evidence_intel.anchor import DirAnchor
from siorf.evidence_intel.service import EvidenceIntelService
from tests.evidence_intel.conftest import ADMIN, OBS, drop_triggers, real, rewrite_custody_chain

pytestmark = pytest.mark.asyncio


async def put(ei, svc, data=b"evidence bytes", ws="w1", **kw):
    return await ei.ingest(ws, ADMIN, "doc", "log", data, retain_days=30, **kw)


async def blob(svc, art):
    row = await svc.db.fetchone("SELECT storage_key FROM cg_artifact_versions WHERE artifact_id=? ORDER BY version DESC", (art["artifact_id"],))
    return svc.store._path(row["storage_key"])


async def test_local_backend_can_never_be_fully_verified(svc, ei):
    """No storage-level write-once retention on the local backend: the verifier says so instead of passing."""
    a = await put(ei, svc)
    await ei.create_checkpoint("w1", ADMIN)
    r = await ei.verify_integrity("w1", ADMIN, a["artifact_id"])
    assert r["status"] == "STORAGE_POLICY_UNVERIFIED"
    assert r["checks"]["digest"]["ok"] and r["checks"]["manifest"]["ok"] and r["checks"]["manifest_signature"]["ok"] and r["checks"]["custody_chain"]["ok"]
    assert "does not enforce write-once" in r["checks"]["storage_policy"]["problems"][0]


async def test_without_an_anchored_checkpoint_the_result_is_anchor_unverified(svc, ei_noanchor):
    e = ei_noanchor
    a = await put(e, svc)
    r = await e.verify_integrity("w1", ADMIN, a["artifact_id"])
    assert r["status"] in ("STORAGE_POLICY_UNVERIFIED",)                              # local storage outranks; the anchor problem is still reported
    assert r["checks"]["checkpoint"]["status"] == "NO_CHECKPOINTS" and r["checks"]["checkpoint"]["ok"] is False


async def test_blob_tampering_is_tamper_detected(svc, ei):
    a = await put(ei, svc)
    p = await blob(svc, a)
    os.chmod(p, stat.S_IWUSR | stat.S_IRUSR)
    open(p, "wb").write(b"forged evidence")
    r = await ei.verify_integrity("w1", ADMIN, a["artifact_id"])
    assert r["status"] == "TAMPER_DETECTED" and r["checks"]["digest"]["ok"] is False and r["checks"]["availability"]["ok"] is True


async def test_missing_blob_is_missing_not_tamper(svc, ei):
    a = await put(ei, svc)
    p = await blob(svc, a)
    os.chmod(p, stat.S_IWUSR)
    os.remove(p)
    r = await ei.verify_integrity("w1", ADMIN, a["artifact_id"])
    assert r["status"] == "MISSING" and r["checks"]["digest"]["ok"] is None            # digest was NOT checked, and says so


async def test_manifest_tampering_and_bad_signature(svc, ei):
    a = await put(ei, svc)
    await drop_triggers(svc.db, "ei_manifests")
    m = await svc.db.fetchone("SELECT * FROM ei_manifests WHERE artifact_id=?", (a["artifact_id"],))
    await svc.db.execute("UPDATE ei_manifests SET body=? WHERE manifest_id=?", (m["body"].replace('"size_bytes":14', '"size_bytes":15'), m["manifest_id"]))
    r = await ei.verify_integrity("w1", ADMIN, a["artifact_id"])
    assert r["status"] == "TAMPER_DETECTED" and r["checks"]["manifest"]["ok"] is False
    b = await put(ei, svc, b"second evidence")
    m2 = await svc.db.fetchone("SELECT * FROM ei_manifests WHERE artifact_id=?", (b["artifact_id"],))
    await svc.db.execute("UPDATE ei_manifests SET signature=? WHERE manifest_id=?", ("AAAA" + m2["signature"][4:], m2["manifest_id"]))
    r2 = await ei.verify_integrity("w1", ADMIN, b["artifact_id"])
    assert r2["status"] == "SIGNATURE_INVALID" and r2["checks"]["manifest_signature"]["ok"] is False


async def test_manifest_that_describes_other_bytes_is_tamper(svc, ei):
    """A validly signed manifest for DIFFERENT content (copied from another artifact) must not pass for this artifact."""
    a = await put(ei, svc, b"first evidence")
    b = await put(ei, svc, b"other evidence!")
    ma = await svc.db.fetchone("SELECT * FROM ei_manifests WHERE artifact_id=?", (a["artifact_id"],))
    await drop_triggers(svc.db, "ei_manifests")
    await svc.db.execute("UPDATE ei_manifests SET body=?, body_sha256=?, signature=?, key_id=? WHERE artifact_id=?", (ma["body"], ma["body_sha256"], ma["signature"], ma["key_id"], b["artifact_id"]))
    r = await ei.verify_integrity("w1", ADMIN, b["artifact_id"])
    assert r["status"] == "TAMPER_DETECTED" and "does not describe this version" in str(r["checks"]["manifest"]["detail"])


async def test_custody_rewrite_is_detected_through_the_anchored_checkpoint(svc, ei):
    a = await put(ei, svc)
    await ei.create_checkpoint("w1", ADMIN)
    await drop_triggers(svc.db, "cg_custody")
    await rewrite_custody_chain(svc.db, "w1", lambda r: r.update(actor="mallory") if r["seq"] == 1 else None)
    r = await ei.verify_integrity("w1", ADMIN, a["artifact_id"])
    assert r["status"] == "CUSTODY_CHAIN_BROKEN" and r["checks"]["checkpoint"]["status"] == "CHECKPOINT_MISMATCH"


async def test_broken_hash_chain_is_custody_chain_broken(svc, ei):
    a = await put(ei, svc)
    await drop_triggers(svc.db, "cg_custody")
    await svc.db.execute("UPDATE cg_custody SET actor='mallory' WHERE workspace_id='w1' AND seq=1")
    r = await ei.verify_integrity("w1", ADMIN, a["artifact_id"])
    assert r["status"] == "CUSTODY_CHAIN_BROKEN" and r["checks"]["custody_chain"]["ok"] is False


async def test_a_link_to_a_vanished_finding_or_campaign_is_a_relationship_failure(svc, ei):
    from tests.reasoning.conftest import put_finding, put_asset
    await put_asset(svc.db, "w1", "h1", "host", "h1.example.com", "h1.example.com", "high")
    await put_finding(svc.db, "w1", "f-real", "h1", "real finding", 79)
    a = await ei.ingest("w1", ADMIN, "doc", "log", b"linked evidence", retain_days=30, finding_ids=["f-real"])
    ok = await ei.verify_integrity("w1", ADMIN, a["artifact_id"])
    assert ok["checks"]["relationships"]["ok"] is True
    await svc.db.execute("INSERT INTO cg_artifact_links (link_id,workspace_id,artifact_id,entity_kind,entity_id,linked_by,created_at) VALUES (?,?,?,?,?,?,?)", ("lk-x", "w1", a["artifact_id"], "finding", "f-ghost", "t", svc._now()))
    bad = await ei.verify_integrity("w1", ADMIN, a["artifact_id"])
    assert bad["status"] == "TAMPER_DETECTED" and bad["checks"]["relationships"]["ok"] is False and "f-ghost" in bad["checks"]["relationships"]["problems"][0]
    await svc.db.execute("INSERT INTO cg_artifact_links (link_id,workspace_id,artifact_id,entity_kind,entity_id,linked_by,created_at) VALUES (?,?,?,?,?,?,?)", ("lk-y", "w1", a["artifact_id"], "campaign", "c-ghost", "t", svc._now()))
    assert any("c-ghost" in p for p in (await ei.verify_integrity("w1", ADMIN, a["artifact_id"]))["checks"]["relationships"]["problems"])


async def test_ownership_and_visibility_are_enforced(svc, ei):
    a = await put(ei, svc)
    with pytest.raises(Exception) as ei_:
        await ei.verify_integrity("w2", ADMIN, a["artifact_id"])                       # another tenant cannot even learn it exists
    assert getattr(ei_.value, "status_code", None) == 404
    camp_art = await ei.ingest("w1", ADMIN, "camp", "log", b"campaign bound", retain_days=30)
    assert (await ei.integrity_history("w1", ADMIN, camp_art["artifact_id"]))["items"] == []


async def test_deleted_evidence_reports_missing_and_every_verification_is_persisted_and_audited(svc, ei, clock):
    a = await ei.ingest("w1", ADMIN, "short", "log", b"short lived", retain_days=0.00001)
    clock.advance(30)
    await svc.request_deletion("w1", ADMIN, a["artifact_id"], "retention elapsed")
    r = await ei.verify_integrity("w1", ADMIN, a["artifact_id"])
    assert r["status"] == "MISSING" and "deleted" in r["checks"]
    h = await ei.integrity_history("w1", ADMIN, a["artifact_id"])
    assert h["items"][0]["status"] == "MISSING"
    with pytest.raises(Exception):
        await svc.db.execute("UPDATE ei_verifications SET status='VERIFIED'")
    acts = [e["action"] for e in (await svc.custody_trail("w1", a["artifact_id"]))["events"]]
    assert "verification_failed" in acts


async def test_verify_all_summarises_and_shares_the_chain_checks(svc, ei):
    for i in range(3):
        await put(ei, svc, f"evidence {i}".encode())
    await ei.create_checkpoint("w1", ADMIN)
    out = await ei.verify_all("w1", ADMIN)
    assert out["checked"] == 3 and out["by_status"] == {"STORAGE_POLICY_UNVERIFIED": 3} and out["custody_chain_ok"] is True
    s = await ei.integrity_summary("w1")
    assert s["live_artifacts"] == 3 and s["never_verified"] == 0 and s["failed"] == 3


async def test_derived_copy_is_a_separate_linked_artifact_and_original_bytes_are_untouched(svc, ei):
    orig = await put(ei, svc, b"password=hunter2 in the original")
    red = await ei.ingest("w1", ADMIN, "redacted", "log", b"password=[REDACTED] in the original", retain_days=30, derived_from=orig["artifact_id"])
    assert red["artifact_id"] != orig["artifact_id"]
    assert (await svc.read_artifact("w1", ADMIN, orig["artifact_id"]))["data"] == b"password=hunter2 in the original"
    links = await svc.db.fetchall("SELECT entity_kind, entity_id FROM cg_artifact_links WHERE artifact_id=?", (red["artifact_id"],))
    assert {"entity_kind": "derived_from", "entity_id": orig["artifact_id"]} in [dict(l) for l in links]


async def test_ingest_makes_a_signed_manifest_at_ingestion_with_the_required_fields(svc, ei):
    a = await put(ei, svc, b"manifest me", collection={"source": "scanner", "method": "http-capture"})
    m = await ei.get_manifest("w1", ADMIN, a["artifact_id"])
    body = m["manifest"]
    assert m["signature_valid"] is True and m["at_ingestion"] is True
    for f in ("schema_version", "evidence_id", "sha256", "size_bytes", "media_type", "ingested_at", "source_system", "campaign_id", "storage", "retention", "custody_ref", "key_id", "finding_ids"):
        assert f in body, f
    assert body["source_system"] == "scanner" and body["sha256"] == a["versions"][0]["sha256"] and body["custody_ref"]["entry_hash"]
    assert body["storage"]["key_sha256"] and "storage_key" not in body["storage"]               # no raw internal key leaked into a portable manifest


# ------------------------------------------------------------------ REAL Object Lock: the only configuration that can reach VERIFIED
@real
async def test_full_verification_passes_only_on_enforced_storage_with_an_anchor(svc, s3client, bucket, tmp_path):
    svc._store = S3Store(s3client, bucket, "COMPLIANCE")
    e = EvidenceIntelService(svc, DirAnchor(str(tmp_path / "anchor"), independent=True))
    await e.ensure_schema()
    a = await e.ingest("w1", ADMIN, "doc", "log", b"real evidence " + uuid.uuid4().bytes, retain_days=30)
    await e.create_checkpoint("w1", ADMIN)
    r = await e.verify_integrity("w1", ADMIN, a["artifact_id"])
    assert r["status"] == "VERIFIED", r["checks"]
    assert all(c["ok"] is True for c in r["checks"].values())
    # DB claims a longer retention than the storage enforces -> not verified
    await svc.db.execute("UPDATE cg_artifact_state SET retain_until=? WHERE artifact_id=?", (svc._now() + 5 * 365 * 86400, a["artifact_id"]))
    r2 = await e.verify_integrity("w1", ADMIN, a["artifact_id"])
    assert r2["status"] == "STORAGE_POLICY_UNVERIFIED" and "storage enforces only" in r2["checks"]["storage_policy"]["problems"][0]


@real
async def test_open_database_hold_without_storage_hold_is_flagged(svc, s3client, bucket, tmp_path):
    svc._store = S3Store(s3client, bucket, "COMPLIANCE")
    e = EvidenceIntelService(svc, DirAnchor(str(tmp_path / "anchor"), independent=True))
    await e.ensure_schema()
    a = await e.ingest("w1", ADMIN, "doc", "log", b"held evidence " + uuid.uuid4().bytes, retain_days=30)
    await svc.db.execute("INSERT INTO cg_legal_holds (hold_id,workspace_id,artifact_id,campaign_id,reason,placed_by,placed_at) VALUES (?,?,?,?,?,?,?)", ("h-x", "w1", a["artifact_id"], None, "case", "t", svc._now()))
    await e.create_checkpoint("w1", ADMIN)
    r = await e.verify_integrity("w1", ADMIN, a["artifact_id"])
    assert r["status"] == "STORAGE_POLICY_UNVERIFIED" and "no legal hold" in " ".join(r["checks"]["storage_policy"]["problems"])
    # the proper path (place_hold) applies the hold at the provider and verifies clean
    b = await e.ingest("w1", ADMIN, "doc2", "log", b"held properly " + uuid.uuid4().bytes, retain_days=30)
    await svc.place_hold("w1", ADMIN, "case 2", artifact_id=b["artifact_id"])
    await e.create_checkpoint("w1", ADMIN)
    assert (await e.verify_integrity("w1", ADMIN, b["artifact_id"]))["status"] == "VERIFIED"
