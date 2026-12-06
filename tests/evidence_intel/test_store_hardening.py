"""Phase 4E store fixes: tenant-scoped blob keys (no cross-tenant dedup / deletion), retention and legal hold that reach the STORAGE layer.
Real Object Lock tests run against a disposable S3-compatible server when EVIDENCE_TEST_S3_ENDPOINT is set."""
import io
import os
import time
import uuid

import pytest

from siorf.campaigns.store import LocalStore, S3Store, StoreError, scope_tag, sha256_hex
from tests.campaigns.test_evidence import FakeS3
from tests.evidence_intel.conftest import ADMIN, ADMIN2

pytestmark = pytest.mark.asyncio


async def key_of(svc, art):
    row = await svc.db.fetchone("SELECT storage_key FROM cg_artifact_versions WHERE artifact_id=? ORDER BY version DESC", (art["artifact_id"],))
    return row["storage_key"]


# ------------------------------------------------------------------ tenant isolation (SQLite + LocalStore)
async def test_identical_bytes_in_two_tenants_are_separate_objects_and_dedup_is_not_leaked(svc, clock):
    a = await svc.store_artifact("w1", ADMIN, "doc", "log", b"same bytes", retain_days=0.00001)
    b = await svc.store_artifact("w2", ADMIN, "doc", "log", b"same bytes", retain_days=365)
    ka, kb = await key_of(svc, a), await key_of(svc, b)
    assert ka != kb and scope_tag("w1") in ka and scope_tag("w2") in kb
    cust = await svc.custody_trail("w2", b["artifact_id"])
    ing = next(e for e in cust["events"] if e["action"] == "ingested")
    assert ing["detail"]["deduplicated"] is False                                    # w2 learns nothing about w1 holding the same bytes
    again = await svc.store_artifact("w1", ADMIN, "doc2", "log", b"same bytes", retain_days=365)
    ing1 = next(e for e in (await svc.custody_trail("w1", again["artifact_id"]))["events"] if e["action"] == "ingested")
    assert ing1["detail"]["deduplicated"] is True                                    # same tenant: reuse is fine and visible to that tenant only


async def test_deleting_one_tenants_evidence_never_removes_another_tenants_blob(svc, clock):
    a = await svc.store_artifact("w1", ADMIN, "doc", "log", b"shared content", retain_days=0.00001)
    b = await svc.store_artifact("w2", ADMIN, "doc", "log", b"shared content", retain_days=0.00001)
    clock.advance(30)
    out = await svc.request_deletion("w1", ADMIN, a["artifact_id"], "retention elapsed")
    assert out["outcome"] == "deleted" and out["blobs_removed"] == 1
    assert (await svc.read_artifact("w2", ADMIN, b["artifact_id"]))["data"] == b"shared content"


async def test_legacy_unscoped_blob_shared_across_tenants_is_not_removed(svc, clock):
    """Objects written before tenant scoping have a global key. If two tenants point at one, deleting for one tenant must keep the bytes."""
    data = b"legacy shared"
    sha = sha256_hex(data)
    key = svc.store.put(sha, data)["key"]                                           # no scope: the old, global key
    now = clock()
    for ws, aid in (("w1", "legacy-a"), ("w2", "legacy-b")):
        await svc.ensure_schema()
        await svc.db.execute("INSERT INTO cg_artifacts (artifact_id,workspace_id,name,kind,campaign_id,created_by,created_at) VALUES (?,?,?,?,?,?,?)", (aid, ws, "x", "log", None, "t", now))
        await svc.db.execute("INSERT INTO cg_artifact_state (artifact_id,workspace_id,status,retain_until,updated_at) VALUES (?,?,?,?,?)", (aid, ws, "active", now - 1, now))
        await svc.db.execute("INSERT INTO cg_artifact_versions (artifact_id,version,workspace_id,sha256,size_bytes,media_type,storage_backend,storage_key,lock_mode,created_by,created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                             (aid, 1, ws, sha, len(data), "text/plain", "local", key, None, "t", now))
    out = await svc.request_deletion("w1", ADMIN, "legacy-a", "done")
    assert out["outcome"] == "deleted" and out["blobs_removed"] == 0 and out["blobs_retained_shared"] == 1
    assert svc.store.get(key) == data


async def test_local_backend_is_honest_that_it_has_no_storage_retention_or_hold(svc):
    a = await svc.store_artifact("w1", ADMIN, "doc", "log", b"x", retain_days=1)
    r = await svc.set_retention("w1", ADMIN, a["artifact_id"], clock_plus(svc, 40 * 86400), "extend")
    ev = [e for e in (await svc.custody_trail("w1", a["artifact_id"]))["events"] if e["action"] == "retention_changed"][-1]
    assert ev["detail"]["storage_lock_extended"] is False and "metadata retention only" in ev["detail"]["note"]
    h = await svc.place_hold("w1", ADMIN, "case 1", artifact_id=a["artifact_id"])
    assert h["storage"]["supported"] is False and h["storage"]["applied"] == 0


def clock_plus(svc, secs):
    return svc._now() + secs


# ------------------------------------------------------------------ provider refusal must not leave an overstated retention
class RetentionFake(FakeS3):
    def __init__(self, refuse=False, **kw):
        super().__init__(**kw)
        self.refuse, self.retention, self.holds = refuse, {}, {}

    def head_object(self, Bucket, Key):
        if Key not in self.objs:
            raise KeyError(Key)
        return {}

    def list_object_versions(self, Bucket, Prefix):
        return {"Versions": [{"Key": k, "VersionId": "v1"} for k in self.objs if k.startswith(Prefix)]}

    def get_object_retention(self, Bucket, Key, VersionId):
        return {"Retention": {"RetainUntilDate": self.retention[Key]}} if Key in self.retention else {}

    def put_object_retention(self, Bucket, Key, VersionId, Retention):
        if self.refuse:
            raise PermissionError("provider refuses")
        self.retention[Key] = Retention["RetainUntilDate"]

    def put_object_legal_hold(self, Bucket, Key, VersionId, LegalHold):
        self.holds[Key] = LegalHold["Status"]


async def test_failed_storage_extension_does_not_record_a_longer_retention(svc):
    fake = RetentionFake(refuse=True)
    svc._store = S3Store(fake, "bkt", "COMPLIANCE")
    a = await svc.store_artifact("w1", ADMIN, "doc", "log", b"locked", retain_days=1)
    before = (await svc.get_artifact("w1", a["artifact_id"]))["state"]["retain_until"]
    with pytest.raises(Exception) as ei:
        await svc.set_retention("w1", ADMIN, a["artifact_id"], before + 99999, "extend")
    assert getattr(ei.value, "status_code", None) == 502
    assert (await svc.get_artifact("w1", a["artifact_id"]))["state"]["retain_until"] == before
    assert any(e["action"] == "retention_change_failed" for e in (await svc.custody_trail("w1", a["artifact_id"]))["events"])


async def test_retention_and_hold_are_pushed_to_the_storage_provider(svc):
    fake = RetentionFake()
    svc._store = S3Store(fake, "bkt", "COMPLIANCE")
    a = await svc.store_artifact("w1", ADMIN, "doc", "log", b"locked", retain_days=1)
    key = await key_of(svc, a)
    target = svc._now() + 30 * 86400
    await svc.set_retention("w1", ADMIN, a["artifact_id"], target, "extend")
    assert abs(fake.retention[key].timestamp() - target) < 1
    h = await svc.place_hold("w1", ADMIN, "case", artifact_id=a["artifact_id"])
    assert fake.holds[key] == "ON" and h["storage"]["applied"] == 1
    await svc.release_hold("w1", ADMIN2, h["hold_id"])
    assert fake.holds[key] == "OFF"


async def test_releasing_one_hold_keeps_the_storage_hold_while_another_hold_covers_the_blob(svc):
    fake = RetentionFake()
    svc._store = S3Store(fake, "bkt", "COMPLIANCE")
    a = await svc.store_artifact("w1", ADMIN, "doc", "log", b"locked", retain_days=1)
    key = await key_of(svc, a)
    h1 = await svc.place_hold("w1", ADMIN, "case 1", artifact_id=a["artifact_id"])
    h2 = await svc.place_hold("w1", ADMIN, "case 2", artifact_id=a["artifact_id"])
    await svc.release_hold("w1", ADMIN2, h1["hold_id"])
    assert fake.holds[key] == "ON"
    await svc.release_hold("w1", ADMIN2, h2["hold_id"])
    assert fake.holds[key] == "OFF"


# ------------------------------------------------------------------ REAL Object Lock provider
EP = os.getenv("EVIDENCE_TEST_S3_ENDPOINT")
real = pytest.mark.skipif(not EP, reason="set EVIDENCE_TEST_S3_ENDPOINT to a disposable S3-compatible server")


@pytest.fixture
def s3client():
    import boto3
    from botocore.client import Config
    return boto3.client("s3", endpoint_url=EP, aws_access_key_id=os.getenv("EVIDENCE_TEST_S3_KEY", "admin"), aws_secret_access_key=os.getenv("EVIDENCE_TEST_S3_SECRET", "admin12345"),
                        region_name="us-east-1", config=Config(s3={"addressing_style": "path"}, retries={"max_attempts": 1}))


@pytest.fixture
def bucket(s3client):
    name = f"ei-{uuid.uuid4().hex[:12]}"
    s3client.create_bucket(Bucket=name, ObjectLockEnabledForBucket=True)
    return name


@real
async def test_real_provider_enforces_retention_extension_and_legal_hold(svc, s3client, bucket):
    svc._store = S3Store(s3client, bucket, "COMPLIANCE")
    assert svc.store.immutability_enforced is True
    a = await svc.store_artifact("w1", ADMIN, "doc", "log", b"real evidence " + uuid.uuid4().bytes, retain_days=0.00005)       # ~4 s
    key = await key_of(svc, a)
    st0 = svc.store.retention_state(key)
    assert st0["mode"] == "COMPLIANCE" and st0["retain_until"] > time.time()
    with pytest.raises(Exception):
        svc.store.delete(key)                                                                                                  # storage refuses inside retention
    # extend retention: the provider's date really moves (and is what we then record)
    target = time.time() + 600
    await svc.set_retention("w1", ADMIN, a["artifact_id"], target, "extend")
    assert abs(svc.store.retention_state(key)["retain_until"] - target) < 2
    # legal hold: provider-level
    h = await svc.place_hold("w1", ADMIN, "litigation", artifact_id=a["artifact_id"])
    assert h["storage"]["applied"] >= 1 and not h["storage"]["errors"]
    assert svc.store.retention_state(key)["legal_hold"] == "ON"
    with pytest.raises(Exception):
        svc.store.delete(key)                                                                                                  # held AND retained
    # the platform also refuses, with a reason
    out = await svc.request_deletion("w1", ADMIN, a["artifact_id"], "try")
    assert out["outcome"] == "denied"
    await svc.release_hold("w1", ADMIN2, h["hold_id"])
    assert svc.store.retention_state(key)["legal_hold"] == "OFF"
    with pytest.raises(Exception):
        svc.store.delete(key)                                                                                                  # still inside the extended retention


@real
async def test_real_provider_two_tenants_same_bytes_are_two_locked_objects(svc, s3client, bucket):
    svc._store = S3Store(s3client, bucket, "COMPLIANCE")
    data = b"cross tenant " + uuid.uuid4().bytes
    a = await svc.store_artifact("w1", ADMIN, "doc", "log", data, retain_days=0.00005)
    b = await svc.store_artifact("w2", ADMIN, "doc", "log", data, retain_days=30)
    ka, kb = await key_of(svc, a), await key_of(svc, b)
    assert ka != kb
    ra, rb = svc.store.retention_state(ka)["retain_until"], svc.store.retention_state(kb)["retain_until"]
    assert rb - ra > 20 * 86400                                                           # w2's 30-day retention is enforced on ITS object, not capped by w1's few seconds
    ing = next(e for e in (await svc.custody_trail("w2", b["artifact_id"]))["events"] if e["action"] == "ingested")
    assert ing["detail"]["deduplicated"] is False


@real
async def test_real_provider_overwrite_cannot_replace_locked_bytes(svc, s3client, bucket):
    svc._store = S3Store(s3client, bucket, "COMPLIANCE")
    data = b"original " + uuid.uuid4().bytes
    a = await svc.store_artifact("w1", ADMIN, "doc", "log", data, retain_days=1)
    key = await key_of(svc, a)
    vid = svc.store.retention_state(key)["version_id"]
    s3client.put_object(Bucket=bucket, Key=key, Body=b"forged")                            # an attacker with write access can only add a NEW version...
    orig = s3client.get_object(Bucket=bucket, Key=key, VersionId=vid)["Body"].read()
    assert orig == data                                                                    # ...the original version is intact
    with pytest.raises(Exception):
        s3client.delete_object(Bucket=bucket, Key=key, VersionId=vid)                      # and cannot be deleted
    # the integrity job notices the forged latest version because it re-hashes what the store returns
    res = await svc.verify_artifact("w1", ADMIN, a["artifact_id"])
    assert res["status"] == "FAILED" and "digest mismatch" in res["versions"][0]["reason"]
