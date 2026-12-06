"""Signed custody checkpoints anchored outside the database: what a privileged attacker can and cannot get away with."""
import asyncio
import json
import os
import stat

import pytest

from siorf.campaigns import chain
from siorf.campaigns.store import canonical
from siorf.evidence_intel.anchor import AnchorError, DirAnchor, S3Anchor
from tests.evidence_intel.conftest import ADMIN, drop_triggers, real, rewrite_custody_chain

pytestmark = pytest.mark.asyncio


async def add_evidence(svc, n=3):
    out = []
    for i in range(n):
        out.append(await svc.store_artifact("w1", ADMIN, f"doc{i}", "log", f"content {i}".encode(), retain_days=30))
    return out


async def test_checkpoint_is_signed_chained_idempotent_and_verifies(svc, ei):
    await add_evidence(svc)
    c1 = await ei.create_checkpoint("w1", ADMIN)
    assert c1["created"] and c1["checkpoint"]["anchor_status"] == "anchored" and c1["checkpoint"]["heads"]["custody"]["seq"] >= 9
    again = await ei.create_checkpoint("w1", ADMIN)
    assert again["created"] is False                                                 # nothing changed
    await svc.store_artifact("w1", ADMIN, "more", "log", b"more", retain_days=30)
    c2 = await ei.create_checkpoint("w1", ADMIN)
    assert c2["created"] and c2["checkpoint"]["checkpoint_seq"] == 2
    v = await ei.verify_checkpoints("w1")
    assert v["status"] == "VERIFIED" and v["checkpoints"] == 2 and v["anchored_checkpoints"] == 2
    assert "not marked independent" in v["limitation"]                               # a plain directory anchor is honest about what it is


async def test_without_an_anchor_nothing_is_called_verified(svc, ei_noanchor):
    await add_evidence(svc)
    c = await ei_noanchor.create_checkpoint("w1", ADMIN)
    assert c["checkpoint"]["anchor_status"] == "unanchored"
    v = await ei_noanchor.verify_checkpoints("w1")
    assert v["status"] == "UNANCHORED" and "forge a consistent history" in v["limitation"]
    assert (await ei_noanchor.verify_checkpoints("w2"))["status"] == "NO_CHECKPOINTS"


async def test_a_consistently_rewritten_custody_chain_is_caught_by_the_anchor(svc, ei):
    await add_evidence(svc)
    await ei.create_checkpoint("w1", ADMIN)
    assert chain.verify(await svc.db.fetchall("SELECT * FROM cg_custody WHERE workspace_id='w1' ORDER BY seq"), "workspace_id", "w1", chain.CUSTODY_HASHED)["ok"]
    await drop_triggers(svc.db, "cg_custody")

    def falsify(r):
        if r["seq"] == 2:
            r["actor"] = "someone-else"                                              # rewrite history: who collected the evidence
    await rewrite_custody_chain(svc.db, "w1", falsify)
    chk = chain.verify(await svc.db.fetchall("SELECT * FROM cg_custody WHERE workspace_id='w1' ORDER BY seq"), "workspace_id", "w1", chain.CUSTODY_HASHED)
    assert chk["ok"] is True                                                         # the chain ALONE is fooled: every hash was recomputed
    v = await ei.verify_checkpoints("w1")
    assert v["status"] == "CHECKPOINT_MISMATCH" and any("rewritten or truncated" in p["detail"] for p in v["problems"])


async def test_truncated_chain_tail_is_detected(svc, ei):
    await add_evidence(svc)
    await ei.create_checkpoint("w1", ADMIN)
    await drop_triggers(svc.db, "cg_custody")
    await svc.db.execute("DELETE FROM cg_custody WHERE workspace_id='w1' AND seq > 4")
    v = await ei.verify_checkpoints("w1")
    assert v["status"] == "CHECKPOINT_MISMATCH"


async def test_deleting_a_checkpoint_locally_is_detected_from_the_anchor(svc, ei):
    await add_evidence(svc)
    await ei.create_checkpoint("w1", ADMIN)
    await svc.store_artifact("w1", ADMIN, "more", "log", b"more", retain_days=30)
    await ei.create_checkpoint("w1", ADMIN)
    await drop_triggers(svc.db, "ei_checkpoints")
    await svc.db.execute("DELETE FROM ei_checkpoints WHERE workspace_id='w1' AND checkpoint_seq=2")
    v = await ei.verify_checkpoints("w1")
    assert v["status"] == "CHECKPOINT_MISSING" and any("not in the database" in p["detail"] for p in v["problems"])


async def test_a_resigned_database_checkpoint_does_not_match_the_anchored_copy(svc, ei):
    """The attacker owns the database AND the signing key: they can mint a valid-looking replacement checkpoint, but not touch the anchor."""
    await add_evidence(svc)
    await ei.create_checkpoint("w1", ADMIN)
    row = await svc.db.fetchone("SELECT * FROM ei_checkpoints WHERE workspace_id='w1'")
    forged = json.loads(row["body"])
    forged["heads"]["custody"] = {"seq": 1, "hash": "0" * 64}
    raw = canonical(forged)
    sig = svc.signer.sign(raw)
    import hashlib
    await drop_triggers(svc.db, "ei_checkpoints")
    await svc.db.execute("UPDATE ei_checkpoints SET body=?, body_sha256=?, signature=? WHERE checkpoint_id=?", (raw.decode(), hashlib.sha256(raw).hexdigest(), sig, row["checkpoint_id"]))
    v = await ei.verify_checkpoints("w1")
    assert v["status"] in ("CHECKPOINT_MISMATCH", "ANCHOR_MISMATCH") and any(p["code"] == "ANCHOR_MISMATCH" for p in v["problems"])


async def test_tampered_checkpoint_body_and_bad_signature_are_distinguished(svc, ei):
    await add_evidence(svc)
    await ei.create_checkpoint("w1", ADMIN)
    row = await svc.db.fetchone("SELECT * FROM ei_checkpoints WHERE workspace_id='w1'")
    await drop_triggers(svc.db, "ei_checkpoints")
    await svc.db.execute("UPDATE ei_checkpoints SET signature=? WHERE checkpoint_id=?", ("AAAA" + row["signature"][4:], row["checkpoint_id"]))
    v = await ei.verify_checkpoints("w1")
    assert any(p["code"] == "SIGNATURE_INVALID" for p in v["problems"]) and v["status"] in ("SIGNATURE_INVALID", "ANCHOR_MISMATCH")


async def test_revoked_signing_key_invalidates_its_checkpoints(svc, ei):
    await add_evidence(svc)
    await ei.create_checkpoint("w1", ADMIN)
    assert (await ei.verify_checkpoints("w1"))["status"] == "VERIFIED"
    await ei.revoke_key(svc.signer.key_id, "key compromised")
    v = await ei.verify_checkpoints("w1")
    assert v["status"] == "SIGNATURE_INVALID" and "revoked" in v["problems"][0]["detail"]


async def test_key_rotation_keeps_old_checkpoints_valid(svc, ei):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from siorf.campaigns.store import Signer
    await add_evidence(svc)
    await ei.create_checkpoint("w1", ADMIN)
    old = svc.signer.key_id
    svc._signer = Signer(Ed25519PrivateKey.generate())                              # rotate
    await svc.store_artifact("w1", ADMIN, "after-rotation", "log", b"x", retain_days=30)
    c = await ei.create_checkpoint("w1", ADMIN)
    assert c["checkpoint"]["key_id"] != old
    keys = {k["key_id"]: k["status"] for k in await ei.list_keys()}
    assert keys[old] == "retired" and keys[svc.signer.key_id] == "active"
    assert (await ei.verify_checkpoints("w1"))["status"] == "VERIFIED"


async def test_anchor_copy_cannot_be_silently_replaced(tmp_path):
    a = DirAnchor(str(tmp_path / "a"))
    ref = a.put("checkpoints/x/1.json", b"original")
    assert a.put("checkpoints/x/1.json", b"original") == ref                        # idempotent
    with pytest.raises(AnchorError):
        a.put("checkpoints/x/1.json", b"replacement")                               # refuses to change an anchored object
    assert stat.S_IMODE(os.stat(a._p(ref)).st_mode) & 0o222 == 0
    with pytest.raises(AnchorError):
        a.put("../escape.json", b"x")


async def test_tampering_with_the_anchor_file_is_detected(svc, ei, tmp_path):
    await add_evidence(svc)
    c = await ei.create_checkpoint("w1", ADMIN)
    p = ei.anchor._p(c["checkpoint"]["anchor_ref"])
    os.chmod(p, stat.S_IWUSR | stat.S_IRUSR)
    doc = json.loads(open(p).read())
    doc["signature"] = "AAAA" + doc["signature"][4:]
    open(p, "w").write(json.dumps(doc))
    assert (await ei.verify_checkpoints("w1"))["status"] == "ANCHOR_MISMATCH"


async def test_checkpoints_are_tenant_scoped(svc, ei):
    await add_evidence(svc)
    await svc.store_artifact("w2", ADMIN, "other", "log", b"other tenant", retain_days=30)
    a = await ei.create_checkpoint("w1", ADMIN)
    b = await ei.create_checkpoint("w2", ADMIN)
    assert a["checkpoint"]["anchor_ref"] != b["checkpoint"]["anchor_ref"]
    assert (await ei.list_checkpoints("w2"))["total"] == 1 and (await ei.list_checkpoints("w1"))["total"] == 1


async def test_append_only_triggers_block_checkpoint_edits(svc, ei):
    await add_evidence(svc)
    await ei.create_checkpoint("w1", ADMIN)
    with pytest.raises(Exception):
        await svc.db.execute("UPDATE ei_checkpoints SET anchor_status='anchored' WHERE workspace_id='w1'")
    with pytest.raises(Exception):
        await svc.db.execute("DELETE FROM ei_checkpoints WHERE workspace_id='w1'")


async def test_a_slow_writer_cannot_orphan_its_anchored_checkpoint(svc, ei, monkeypatch):
    """The anchor is written before the row: a second writer overtaking the insert used to leave an anchored object with no row (CHECKPOINT_MISSING for ever, since anchors are write-once)."""
    await add_evidence(svc)
    real_execute, delayed = ei.db.execute, []

    async def slow_first_insert(sql, *a, **k):
        if sql.startswith("INSERT INTO ei_checkpoints") and not delayed:
            delayed.append(True)
            await asyncio.sleep(0.5)
        return await real_execute(sql, *a, **k)
    monkeypatch.setattr(ei.db, "execute", slow_first_insert)
    outs = await asyncio.gather(*[ei.create_checkpoint("w1", ADMIN, force=True) for _ in range(3)])
    assert [o["checkpoint"]["anchor_status"] for o in outs] == ["anchored"] * 3
    assert sorted(o["checkpoint"]["checkpoint_seq"] for o in outs) == [1, 2, 3]
    assert (await ei.verify_checkpoints("w1"))["status"] == "VERIFIED"


# ------------------------------------------------------------------ real Object-Locked anchor
@real
async def test_s3_anchor_is_object_locked_and_refuses_overwrite_and_delete(svc, s3client, bucket, tmp_path):
    from siorf.evidence_intel.service import EvidenceIntelService
    anchor = S3Anchor(s3client, bucket, "COMPLIANCE", retention_days=1)
    assert anchor.describe()["immutability_enforced"] is True
    e = EvidenceIntelService(svc, anchor)
    await add_evidence(svc)
    c = await e.create_checkpoint("w1", ADMIN)
    ref = c["checkpoint"]["anchor_ref"]
    assert c["checkpoint"]["anchor_status"] == "anchored" and (await e.verify_checkpoints("w1"))["status"] == "VERIFIED"
    assert (await e.verify_checkpoints("w1")).get("limitation") is None             # S3 anchor is independent
    vid = s3client.head_object(Bucket=bucket, Key=ref)["VersionId"]
    with pytest.raises(Exception):
        s3client.delete_object(Bucket=bucket, Key=ref, VersionId=vid)                # storage refuses deletion
    s3client.put_object(Bucket=bucket, Key=ref, Body=b"forged")                      # an overwrite only creates a new version...
    assert s3client.get_object(Bucket=bucket, Key=ref, VersionId=vid)["Body"].read() != b"forged"   # ...the original anchored bytes are intact
    assert (await e.verify_checkpoints("w1"))["status"] == "ANCHOR_MISMATCH"         # and the verifier notices the latest version is not what was anchored


async def test_s3_anchor_refuses_a_bucket_without_object_lock(svc, s3client=None):
    class NoLock:
        def get_object_lock_configuration(self, Bucket):
            return {"ObjectLockConfiguration": {"ObjectLockEnabled": "Disabled"}}

        def get_bucket_versioning(self, Bucket):
            return {"Status": "Enabled"}
    a = S3Anchor(NoLock(), "b")
    assert a.describe()["immutability_enforced"] is False
    with pytest.raises(AnchorError, match="not Object-Lock enabled"):
        a.put("k", b"x")
