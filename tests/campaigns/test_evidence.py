import io
import json
import os
import stat
import zipfile

import pytest

from siorf.campaigns import chain
from siorf.campaigns.evidence import verify_bundle
from siorf.campaigns.store import LocalStore, S3Store, StoreError, sha256_hex
from siorf.intelligence.errors import IntelligenceError
from tests.campaigns.conftest import ADMIN, LEAD, OP, make_active
from tests.reasoning.conftest import put_asset, put_finding

pytestmark = pytest.mark.asyncio


def blob_path(svc, sha, ws="w1"):
    """Blobs are stored under a tenant-scoped key (Phase 4E): identical bytes in two workspaces are two separate objects."""
    from siorf.campaigns.store import scope_tag
    return svc.store._path(f"{scope_tag(ws)}:{sha}")


def force_write(path, data):
    os.chmod(path, stat.S_IWUSR | stat.S_IRUSR)
    with open(path, "wb") as f:
        f.write(data)


async def test_content_addressed_versions_are_immutable_and_dedup(svc):
    a = await svc.store_artifact("w1", ADMIN, "req.txt", "http_capture", b"GET / HTTP/1.1", "text/plain", collection={"source": "proxy", "method": "mitm"})
    assert a["versions"][0]["sha256"] == sha256_hex(b"GET / HTTP/1.1")
    v2 = await svc.store_artifact("w1", ADMIN, "req.txt", "http_capture", b"GET /v2", "text/plain", artifact_id=a["artifact_id"])
    assert [v["version"] for v in v2["versions"]] == [1, 2]
    assert v2["versions"][0]["sha256"] == a["versions"][0]["sha256"]                        # v1 untouched
    assert (await svc.read_artifact("w1", ADMIN, a["artifact_id"], 1))["data"] == b"GET / HTTP/1.1"
    b = await svc.store_artifact("w1", ADMIN, "copy", "log", b"GET / HTTP/1.1", "text/plain")
    assert b["versions"][0]["sha256"] == a["versions"][0]["sha256"]                        # same bytes -> same blob
    with pytest.raises(Exception, match="append-only"):
        await svc.db.execute("UPDATE cg_artifact_versions SET sha256='00' WHERE artifact_id=?", (a["artifact_id"],))
    with pytest.raises(Exception, match="append-only"):
        await svc.db.execute("DELETE FROM cg_artifact_versions WHERE artifact_id=?", (a["artifact_id"],))
    if os.name != "nt":
        assert os.stat(blob_path(svc, a["versions"][0]["sha256"])).st_mode & 0o222 == 0        # mode bits only: root can still write (that is the documented limitation)


async def test_custody_events_for_ingest_access_verify_export(svc):
    a = await svc.store_artifact("w1", ADMIN, "e", "log", b"hello", collection={"source": "scanner"}, corr="corr-1")
    await svc.read_artifact("w1", LEAD, a["artifact_id"], corr="corr-2")
    await svc.verify_artifact("w1", ADMIN, a["artifact_id"])
    await svc.transfer("w1", ADMIN, a["artifact_id"], "customer-legal", "handover")
    await svc.export_bundle("w1", ADMIN, artifact_ids=[a["artifact_id"]], include_content=False)
    t = await svc.custody_trail("w1", a["artifact_id"])
    assert [e["action"] for e in t["events"]] == ["created", "collected", "ingested", "verified", "accessed", "verified", "transferred", "exported"]
    assert t["integrity"]["ok"]
    for e in t["events"]:
        assert e["actor"] and e["occurred_at"] and e["correlation_id"] and e["entry_hash"] and e["sha256"] and e["detail"]["_actor"]["user_id"]
    assert {e["correlation_id"] for e in t["events"] if e["action"] in ("created", "collected")} == {"corr-1"}
    assert t["events"][4]["actor"] == "lead"


async def test_tamper_of_blob_detected_on_read_job_and_export(svc):
    a = await svc.store_artifact("w1", ADMIN, "e", "log", b"original evidence")
    sha = a["versions"][0]["sha256"]
    force_write(blob_path(svc, sha), b"forged evidence!!")
    with pytest.raises(IntelligenceError, match="integrity") as e:
        await svc.read_artifact("w1", ADMIN, a["artifact_id"])
    assert e.value.status_code == 409
    r = await svc.run_integrity_job("w1", ADMIN)
    assert r["status"] == "FAILED" and r["failed"] >= 1 and r["problems"][0]["artifact_id"] == a["artifact_id"]
    with pytest.raises(IntelligenceError, match="export refused"):
        await svc.export_bundle("w1", ADMIN, artifact_ids=[a["artifact_id"]])
    acts = [x["action"] for x in (await svc.custody_trail("w1", a["artifact_id"]))["events"]]
    assert "verification_failed" in acts
    assert (await svc.list_integrity_runs("w1"))[0]["status"] == "FAILED"


async def test_deleted_blob_detected(svc):
    a = await svc.store_artifact("w1", ADMIN, "e", "log", b"will vanish")
    os.chmod(blob_path(svc, a["versions"][0]["sha256"]), stat.S_IWUSR)
    os.remove(blob_path(svc, a["versions"][0]["sha256"]))
    assert (await svc.verify_artifact("w1", ADMIN, a["artifact_id"]))["status"] == "FAILED"


async def test_custody_chain_detects_edit_delete_and_reorder(svc):
    a = await svc.store_artifact("w1", ADMIN, "e", "log", b"x")
    await svc.read_artifact("w1", ADMIN, a["artifact_id"])
    rows = await svc.db.fetchall("SELECT * FROM cg_custody WHERE workspace_id='w1' ORDER BY seq")
    assert chain.verify(rows, "workspace_id", "w1", chain.CUSTODY_HASHED)["ok"]
    edited = [dict(r) for r in rows]
    edited[1]["actor"] = "someone-else"
    assert chain.verify(edited, "workspace_id", "w1", chain.CUSTODY_HASHED)["first_bad_seq"] == 2
    gap = [r for r in rows if r["seq"] != 2]
    assert "gap" in chain.verify(gap, "workspace_id", "w1", chain.CUSTODY_HASHED)["reason"]
    swapped = [dict(r) for r in rows]
    swapped[0]["seq"], swapped[1]["seq"] = swapped[1]["seq"], swapped[0]["seq"]
    assert not chain.verify(swapped, "workspace_id", "w1", chain.CUSTODY_HASHED)["ok"]
    moved = [dict(r, workspace_id="w2") for r in rows]
    assert not chain.verify(moved, "workspace_id", "w1", chain.CUSTODY_HASHED)["ok"]


async def test_db_triggers_block_history_rewrites_and_tamper_still_detected_if_triggers_dropped(svc):
    await svc.store_artifact("w1", ADMIN, "e", "log", b"x")
    for sql in ("UPDATE cg_custody SET actor='evil'", "DELETE FROM cg_custody"):
        with pytest.raises(Exception, match="append-only"):
            await svc.db.execute(sql)
    await svc.db.execute("DROP TRIGGER cg_custody_no_update")           # a DBA with schema rights removes the guard ...
    await svc.db.execute("UPDATE cg_custody SET actor='evil' WHERE seq=1")
    assert not (await svc.custody_trail("w1"))["integrity"]["ok"]       # ... the hash chain still exposes the rewrite
    assert (await svc.run_integrity_job("w1", ADMIN))["status"] == "FAILED"


async def test_concurrent_custody_appends_never_fork(svc):
    import asyncio
    a = await svc.store_artifact("w1", ADMIN, "e", "log", b"x")
    await asyncio.gather(*[svc.read_artifact("w1", ADMIN, a["artifact_id"]) for _ in range(12)])
    t = await svc.custody_trail("w1")
    assert t["integrity"]["ok"] and [e["seq"] for e in t["events"]] == list(range(1, len(t["events"]) + 1))


async def test_retention_legal_hold_and_deletion_outcomes(svc, clock):
    a = await svc.store_artifact("w1", ADMIN, "e", "log", b"keep me", retain_days=10)
    aid, sha = a["artifact_id"], a["versions"][0]["sha256"]
    r = await svc.request_deletion("w1", ADMIN, aid, "cleanup")
    assert r["outcome"] == "denied" and "retention" in r["reason"] and os.path.exists(blob_path(svc, sha))
    with pytest.raises(IntelligenceError, match="extended"):
        await svc.set_retention("w1", ADMIN, aid, clock() + 5, "shorter")
    await svc.set_retention("w1", ADMIN, aid, clock() + 86400 * 20, "extended for case 42")
    hold = await svc.place_hold("w1", LEAD, "litigation", artifact_id=aid)
    clock.advance(86400 * 30)
    assert (await svc.request_deletion("w1", ADMIN, aid, "cleanup"))["reason"].startswith("legal hold")
    with pytest.raises(IntelligenceError) as e:                                            # the person who placed a hold cannot release it
        await svc.release_hold("w1", LEAD, hold["hold_id"])
    assert e.value.status_code == 403
    await svc.release_hold("w1", OP, hold["hold_id"])
    out = await svc.request_deletion("w1", ADMIN, aid, "retention elapsed")
    assert out["outcome"] == "deleted" and not os.path.exists(blob_path(svc, sha))
    with pytest.raises(IntelligenceError) as e:
        await svc.read_artifact("w1", ADMIN, aid)
    assert e.value.status_code == 410
    acts = [x["action"] for x in (await svc.custody_trail("w1", aid))["events"]]
    assert acts.count("deletion_requested") == 3 and acts.count("deletion_denied") == 2 and acts[-1] == "deletion_completed"
    assert "retention_changed" in acts and "legal_hold_placed" in acts and "legal_hold_released" in acts
    assert (await svc.get_artifact("w1", aid))["versions"]                                 # metadata survives deletion


async def test_campaign_hold_covers_campaign_artifacts_and_shared_blob_survives(svc, clock):
    c = await make_active(svc, clock)
    cid = c["campaign_id"]
    a = await svc.store_artifact("w1", OP, "e1", "log", b"same bytes", campaign_id=cid, retain_days=1)
    other = await svc.store_artifact("w1", ADMIN, "e2", "log", b"same bytes", retain_days=1)
    await svc.place_hold("w1", ADMIN, "investigation", campaign_id=cid)
    clock.advance(86400 * 3)
    assert (await svc.request_deletion("w1", ADMIN, a["artifact_id"], "x"))["outcome"] == "denied"
    assert (await svc.request_deletion("w1", ADMIN, other["artifact_id"], "x"))["outcome"] == "deleted"
    assert os.path.exists(blob_path(svc, a["versions"][0]["sha256"]))                     # still referenced by the held artifact


async def test_signed_export_verifies_and_detects_tampering(svc):
    c = await svc.store_artifact("w1", ADMIN, "e", "log", b"proof")
    exp = await svc.export_bundle("w1", ADMIN, artifact_ids=[c["artifact_id"]])
    assert verify_bundle(exp["zip"], exp["public_key_pem"])["valid"]
    assert verify_bundle(exp["zip"])["key_source"].startswith("embedded")
    files = {n: zipfile.ZipFile(io.BytesIO(exp["zip"])).read(n) for n in zipfile.ZipFile(io.BytesIO(exp["zip"])).namelist()}

    def rebuild(**over):
        b = io.BytesIO()
        with zipfile.ZipFile(b, "w") as z:
            for n, d in {**files, **over}.items():
                z.writestr(n, d)
        return b.getvalue()

    sha = sha256_hex(b"proof")
    assert not verify_bundle(rebuild(**{f"blobs/{sha}": b"forged"}), exp["public_key_pem"])["blobs_ok"]
    m = json.loads(files["manifest.json"])
    m["artifacts"][0]["name"] = "renamed"
    assert not verify_bundle(rebuild(**{"manifest.json": json.dumps(m, sort_keys=True, separators=(",", ":"))}), exp["public_key_pem"])["signature_valid"]
    cust = json.loads(files["custody.json"])
    cust.pop()
    assert not verify_bundle(rebuild(**{"custody.json": json.dumps(cust)}), exp["public_key_pem"])["custody_ok"]
    other_key = __import__("siorf.campaigns.store", fromlist=["Signer"]).Signer(__import__("cryptography.hazmat.primitives.asymmetric.ed25519", fromlist=["x"]).Ed25519PrivateKey.generate())
    assert not verify_bundle(exp["zip"], other_key.public_pem)["valid"]
    assert (await svc.manifests("w1"))[0]["manifest_id"] == exp["manifest"]["manifest_id"]
    assert exp["manifest"]["storage"]["immutability_enforced"] is False                    # the manifest states the truth about local storage


async def test_artifact_relationships_to_finding_and_campaign(svc, db, clock):
    await put_asset(db, "w1", "a1", "server", "web1", "web1")
    await put_finding(db, "w1", "f1", "a1", "RCE", 94)
    cid = (await make_active(svc, clock))["campaign_id"]
    a = await svc.store_artifact("w1", OP, "shot", "screenshot", b"png", "image/png", campaign_id=cid, finding_ids=["f1"])
    assert {(l["entity_kind"], l["entity_id"]) for l in a["links"]} == {("campaign", cid), ("finding", "f1")}
    assert [x["artifact_id"] for x in await svc.list_artifacts("w1", finding_id="f1")] == [a["artifact_id"]]
    assert [x["artifact_id"] for x in await svc.list_artifacts("w1", campaign_id=cid)] == [a["artifact_id"]]
    with pytest.raises(IntelligenceError) as e:
        await svc.store_artifact("w1", ADMIN, "bad", "log", b"x", finding_ids=["nope"])
    assert e.value.status_code == 404
    r = await svc.replay("w1", cid)
    assert r["evidence_association"]["ok"] and r["state"]["evidence"][0]["artifact_id"] == a["artifact_id"]
    await put_asset(db, "w2", "a2", "server", "x", "x")
    await put_finding(db, "w2", "f2", "a2", "other tenant", 1)
    with pytest.raises(IntelligenceError):
        await svc.store_artifact("w1", ADMIN, "x", "log", b"y", finding_ids=["f2"])        # another tenant's finding


async def test_input_validation(svc):
    for kw in ({"name": ""}, {"kind": "weird"}, {"data": b""}, {"media_type": "nope"}):
        args = {"name": "n", "kind": "log", "data": b"x", "media_type": "text/plain", **kw}
        with pytest.raises(IntelligenceError):
            await svc.store_artifact("w1", ADMIN, args["name"], args["kind"], args["data"], args["media_type"])


async def test_local_store_refuses_to_dedupe_onto_tampered_blob(tmp_path):
    s = LocalStore(str(tmp_path / "s"))
    sha = sha256_hex(b"abc")
    s.put(sha, b"abc")
    force_write(s._path(sha), b"zzz")
    with pytest.raises(StoreError, match="tampered"):
        s.put(sha, b"abc")
    with pytest.raises(StoreError):
        s.put("0" * 64, b"abc")
    with pytest.raises(StoreError):
        s._path("../../etc/passwd")


class FakeS3:
    def __init__(self, lock=True, versioning=True):
        self.objs, self.calls, self.lock, self.ver = {}, [], lock, versioning

    def get_object_lock_configuration(self, Bucket):
        return {"ObjectLockConfiguration": {"ObjectLockEnabled": "Enabled" if self.lock else "Disabled"}}

    def get_bucket_versioning(self, Bucket):
        return {"Status": "Enabled" if self.ver else "Suspended"}

    def head_object(self, Bucket, Key):
        if Key not in self.objs:
            raise KeyError(Key)

    def put_object(self, **kw):
        self.calls.append(kw)
        self.objs[kw["Key"]] = kw["Body"]

    def get_object(self, Bucket, Key):
        return {"Body": io.BytesIO(self.objs[Key])}

    def list_object_versions(self, Bucket, Prefix):
        return {"Versions": [{"Key": k, "VersionId": "v1"} for k in self.objs if k.startswith(Prefix)]}

    def delete_object(self, Bucket, Key, VersionId=None):
        self.calls.append({"delete": Key, "VersionId": VersionId})
        if VersionId is None:
            return {}                                                                 # what real S3 does on a versioned bucket: adds a delete marker, no error
        raise PermissionError("object locked")                                        # deleting a specific version inside the lock is refused


async def test_s3_object_lock_backend_contract_with_stub_client(svc):
    fake = FakeS3()
    s3 = S3Store(fake, "bkt", "COMPLIANCE")
    svc._store = s3
    a = await svc.store_artifact("w1", ADMIN, "e", "log", b"locked", retain_days=30)
    call = fake.calls[0]
    assert call["ObjectLockMode"] == "COMPLIANCE" and call["ObjectLockRetainUntilDate"] and call["ChecksumSHA256"]
    assert a["versions"][0]["lock_mode"] == "COMPLIANCE" and s3.immutability_enforced
    assert (await svc.read_artifact("w1", ADMIN, a["artifact_id"]))["data"] == b"locked"
    svc._store = S3Store(FakeS3(lock=False), "bkt")
    assert svc._store.immutability_enforced is False and "NOT write-once" in svc._store.verify_bucket()["note"]
    assert S3Store(FakeS3(versioning=False), "b").immutability_enforced is False
    with pytest.raises(StoreError):
        S3Store(fake, "b", "WEAK")
    svc._store = s3
    r = await svc.request_deletion("w1", ADMIN, a["artifact_id"], "x")                     # retention still running -> denied before storage is even asked
    assert r["outcome"] == "denied"
    with pytest.raises(PermissionError):                                                    # storage-level: the delete targets the VERSION, so the lock bites
        s3.delete(next(iter(fake.objs)))
    assert fake.calls[-1]["VersionId"] == "v1"
