"""Export jobs + offline verification, retention policies, reconciliation, overview and worker behaviour."""
import asyncio
import base64
import hashlib
import io
import json
import os
import stat
import uuid
import zipfile

import pytest
import pytest_asyncio
from cryptography.hazmat.primitives import serialization

from siorf.campaigns.store import S3Store, canonical
from siorf.evidence_intel import exports as ex
from siorf.evidence_intel import workers
from siorf.evidence_intel.anchor import DirAnchor
from siorf.evidence_intel.service import EvidenceIntelService
from tests.campaigns.conftest import LEAD, make_active
from tests.evidence_intel.conftest import ADMIN, OBS, OUT, drop_triggers, real

pytestmark = pytest.mark.asyncio


@pytest_asyncio.fixture(autouse=True)
async def export_dir(tmp_path, monkeypatch):
    monkeypatch.setenv("EVIDENCE_EXPORT_DIR", str(tmp_path / "exports"))


@pytest_asyncio.fixture
async def camp(svc, clock, ei):
    c = await make_active(svc, clock, "w1")
    ids = []
    for i in range(3):
        a = await ei.ingest("w1", ADMIN, f"evidence {i}", "log", f"original bytes {i}".encode() * 50, campaign_id=c["campaign_id"], retain_days=30)
        ids.append(a["artifact_id"])
    w = type("W", (), {})()
    w.cid, w.ids = c["campaign_id"], ids
    return w


def independent_verify(zip_path, public_pem):
    """Offline verification using ONLY hashlib + cryptography: nothing from the platform. This is what a third party would do from VERIFY.txt."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    pub = serialization.load_pem_public_key(public_pem.encode())
    assert isinstance(pub, Ed25519PublicKey)
    with zipfile.ZipFile(zip_path) as z:
        pm_raw, pm_sig = z.read("package_manifest.json"), z.read("package_manifest.sig")
        pub.verify(base64.b64decode(pm_sig), pm_raw)                                              # 2. package signature (raises if invalid)
        pm = json.loads(pm_raw)
        for name, digest in pm["files"].items():                                                 # 1. every file hash
            assert hashlib.sha256(z.read(name)).hexdigest() == digest, name
        m_raw = z.read("manifest.json")
        pub.verify(base64.b64decode(z.read("manifest.sig")), m_raw)                              # 3. bundle manifest signature
        m = json.loads(m_raw)
        for a in m["artifacts"]:
            for v in a["versions"]:
                assert hashlib.sha256(z.read(f"blobs/{v['sha256']}")).hexdigest() == v["sha256"]
        cust = json.loads(z.read("custody.json"))                                                # 4. custody events match the signed digest
        assert hashlib.sha256(json.dumps(cust, sort_keys=True, separators=(",", ":"), default=str).encode()).hexdigest() == m["custody_events_sha256"]
    return True


async def build(ei, camp, **kw):
    e = await ei.request_export("w1", ADMIN, campaign_id=camp.cid, **kw)
    return await ei.run_export("w1", e["export_id"])


async def test_campaign_export_job_builds_a_signed_streamed_package_that_verifies_offline(svc, ei, camp):
    e = await ei.request_export("w1", ADMIN, campaign_id=camp.cid)
    assert e["status"] == "queued" and e["file_sha256"] is None
    d = await ei.run_export("w1", e["export_id"])
    assert d["status"] == "done" and d["size_bytes"] > 0 and d["verification"]["ok"] is True and d["verification"]["artifacts"] == 3
    dl = await ei.export_download("w1", ADMIN, e["export_id"])
    assert os.path.exists(dl["path"]) and not os.path.exists(dl["path"] + ".part") and dl["sha256"] == ex.ExportMixin._file_sha(dl["path"])
    with zipfile.ZipFile(dl["path"]) as z:
        names = set(z.namelist())
        assert {"manifest.json", "manifest.sig", "public_key.pem", "custody.json", "integrity_report.json", "relationships.json", "campaign.json", "VERIFY.txt", "package_manifest.json", "package_manifest.sig"} <= names
        assert sum(1 for n in names if n.startswith("blobs/")) == 3
        allbytes = b"".join(z.read(n) for n in names if not n.startswith("blobs/"))
        assert b"PRIVATE KEY" not in allbytes                                                    # no key material in the package
        rep = json.loads(z.read("integrity_report.json"))
        assert rep["by_status"] and "STORAGE_POLICY_UNVERIFIED" in rep["by_status"]              # honest: local storage cannot reach VERIFIED
        camp_json = json.loads(z.read("campaign.json"))
        assert camp_json["journal_consistent"] is True and camp_json["state_digest"]
    assert independent_verify(dl["path"], svc.signer.public_pem)
    v = ex.verify_package(dl["path"], svc.signer.public_pem)
    assert v["ok"] and v["key_source"] == "trusted"
    assert ex.verify_package(dl["path"])["key_source"].startswith("embedded")
    exported = [x for x in (await svc.custody_trail("w1", camp.ids[0]))["events"] if x["action"] == "exported"]
    assert exported and exported[0]["detail"]["manifest_id"] == d["manifest_id"]               # every export is a custody event


async def _rewrite(path, mutate):
    with zipfile.ZipFile(path) as z:
        files = {n: z.read(n) for n in z.namelist()}
    mutate(files)
    os.chmod(path, stat.S_IWUSR | stat.S_IRUSR)
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        for n, b in files.items():
            z.writestr(n, b)


async def test_package_tampering_of_every_kind_is_detected(svc, ei, camp):
    d = await build(ei, camp)
    base = (await ei.export_download("w1", ADMIN, d["export_id"]))["path"]
    pem = svc.signer.public_pem
    import shutil

    def case(name, mutate):
        p = base + f".{name}"
        shutil.copy(base, p)
        asyncio.get_event_loop().run_until_complete(_rewrite(p, mutate)) if False else None
        return p
    results = {}
    for name, mutate in {
        "blob": lambda f: f.update({next(n for n in f if n.startswith("blobs/")): b"forged"}),
        "report": lambda f: f.update({"integrity_report.json": b'{"by_status":{"VERIFIED":3}}'}),
        "extra": lambda f: f.update({"extra.txt": b"smuggled"}),
        "custody": lambda f: f.update({"custody.json": b"[]"}),
        "pkgsig": lambda f: f.update({"package_manifest.sig": base64.b64encode(b"x" * 64)}),
    }.items():
        p = base + f".{name}"
        shutil.copy(base, p)
        await _rewrite(p, mutate)
        results[name] = ex.verify_package(p, pem)
    assert results["blob"]["ok"] is False and results["blob"]["files_ok"] is False
    assert results["report"]["ok"] is False and any("integrity_report.json was altered" in x for x in results["report"]["problems"])
    assert results["extra"]["ok"] is False and any("not covered" in x for x in results["extra"]["problems"])
    assert results["custody"]["ok"] is False
    assert results["pkgsig"]["ok"] is False and results["pkgsig"]["package_signature_valid"] is False
    other = (await asyncio.to_thread(lambda: __import__("cryptography.hazmat.primitives.asymmetric.ed25519", fromlist=["Ed25519PrivateKey"]).Ed25519PrivateKey.generate()))
    wrong = other.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    assert ex.verify_package(base, wrong)["ok"] is False                                         # a different trusted key does not validate it


async def test_export_refuses_when_evidence_failed_integrity_and_leaves_no_file(svc, ei, camp):
    row = await svc.db.fetchone("SELECT storage_key FROM cg_artifact_versions WHERE artifact_id=?", (camp.ids[0],))
    p = svc.store._path(row["storage_key"])
    os.chmod(p, stat.S_IWUSR | stat.S_IRUSR)
    open(p, "wb").write(b"forged")
    d = await build(ei, camp)
    assert d["status"] == "failed" and "integrity" in d["error"] and d["attempts"] == 1          # a refusal is final, not retried
    assert not any(n.endswith(".zip") or n.endswith(".part") for _, _, fs in os.walk(os.environ["EVIDENCE_EXPORT_DIR"]) for n in fs)


async def test_export_authorization_visibility_and_expiry(svc, ei, camp, clock):
    e = await ei.request_export("w1", ADMIN, campaign_id=camp.cid, ttl_seconds=120)
    await ei.run_export("w1", e["export_id"])
    with pytest.raises(Exception) as x:
        await ei.get_export("w1", OUT, e["export_id"])                                           # someone else's export is invisible
    assert x.value.status_code == 404
    with pytest.raises(Exception) as x2:
        await ei.request_export("w1", OUT, campaign_id=camp.cid)                                 # a non-member cannot even request it
    assert x2.value.status_code == 403
    with pytest.raises(Exception) as x3:
        await ei.get_export("w2", ADMIN, e["export_id"])                                         # other tenant
    assert x3.value.status_code == 404
    assert (await ei.list_exports("w1", OUT))["total"] == 0 and (await ei.list_exports("w1", ADMIN))["total"] == 1
    clock.advance(500)                                                                           # authorization lapses
    with pytest.raises(Exception) as x4:
        await ei.export_download("w1", ADMIN, e["export_id"])
    assert x4.value.status_code == 410
    assert (await ei.get_export("w1", ADMIN, e["export_id"]))["status"] == "expired"
    assert not os.path.exists(os.path.join(os.environ["EVIDENCE_EXPORT_DIR"], f"{e['export_id']}.zip"))


async def test_download_refuses_a_file_that_no_longer_matches_its_recorded_hash(svc, ei, camp):
    d = await build(ei, camp)
    p = (await ei.export_download("w1", ADMIN, d["export_id"]))["path"]
    os.chmod(p, stat.S_IWUSR | stat.S_IRUSR)
    open(p, "ab").write(b"junk")
    with pytest.raises(Exception) as x:
        await ei.export_download("w1", ADMIN, d["export_id"])
    assert x.value.status_code == 409


async def test_concurrent_workers_build_an_export_exactly_once(svc, ei, camp):
    e = await ei.request_export("w1", ADMIN, campaign_id=camp.cid)
    outs = await asyncio.gather(*[ei.run_export("w1", e["export_id"]) for _ in range(4)])
    assert sum(1 for o in outs if o.get("status") == "done" and not o.get("skipped")) == 1
    assert (await ei.get_export("w1", ADMIN, e["export_id"]))["attempts"] == 1


async def test_transient_failure_is_retried_then_succeeds_and_a_dead_worker_is_recovered(svc, ei, camp, monkeypatch, clock):
    e = await ei.request_export("w1", ADMIN, campaign_id=camp.cid)
    real_export = svc.export_bundle
    calls = {"n": 0}

    async def flaky(*a, **k):
        calls["n"] += 1
        if calls["n"] == 1:
            raise RuntimeError("storage hiccup")
        return await real_export(*a, **k)
    monkeypatch.setattr(svc, "export_bundle", flaky)
    first = await ei.run_export("w1", e["export_id"])
    assert first["status"] == "queued" and first["attempts"] == 1 and "RuntimeError" in first["error"]
    second = await ei.run_export("w1", e["export_id"])
    assert second["status"] == "done" and second["attempts"] == 2 and second["error"] is None
    # a worker that died mid-build
    e2 = await ei.request_export("w1", ADMIN, campaign_id=camp.cid)
    await svc.db.execute("UPDATE ei_exports SET status='running', started_at=?, attempts=1 WHERE export_id=?", (svc._now() - 5000, e2["export_id"]))
    assert await ei.requeue_stuck_exports() == 1
    assert (await ei.get_export("w1", ADMIN, e2["export_id"]))["status"] == "queued"
    # permanent infrastructure failure gives up after the bounded attempts
    e3 = await ei.request_export("w1", ADMIN, campaign_id=camp.cid)

    async def boom(*a, **k):
        raise RuntimeError("always down")
    monkeypatch.setattr(svc, "export_bundle", boom)
    for _ in range(ex.MAX_ATTEMPTS):
        last = await ei.run_export("w1", e3["export_id"])
    assert last["status"] == "failed" and last["attempts"] == ex.MAX_ATTEMPTS


async def test_manifest_only_export_is_a_single_signed_json(svc, ei, camp):
    d = await build(ei, camp, include_content=False)
    dl = await ei.export_download("w1", ADMIN, d["export_id"])
    assert dl["filename"].endswith(".json")
    doc = json.load(open(dl["path"]))
    from siorf.campaigns.store import verify_signature
    assert verify_signature(doc["public_key_pem"], canonical(doc["manifest"]), doc["signature"]) and len(doc["manifest"]["artifacts"]) == 3


async def test_export_of_selected_artifacts_respects_campaign_membership(svc, ei, camp):
    e = await ei.request_export("w1", ADMIN, artifact_ids=camp.ids[:2])
    assert (await ei.run_export("w1", e["export_id"]))["verification"]["artifacts"] == 2
    with pytest.raises(Exception) as x:
        await ei.request_export("w1", OUT, artifact_ids=camp.ids[:1])
    assert x.value.status_code == 403
    for bad in ({}, {"campaign_id": camp.cid, "artifact_ids": camp.ids}):
        with pytest.raises(Exception):
            await ei.request_export("w1", ADMIN, **bad)


# ------------------------------------------------------------------ retention policies
async def test_retention_policies_extend_never_shorten(svc, ei, camp):
    p = await ei.create_policy("w1", ADMIN, "seven-years", 2555, "regulatory")
    with pytest.raises(Exception) as dup:
        await ei.create_policy("w1", ADMIN, "seven-years", 10)
    assert dup.value.status_code == 409
    for bad in (0, 40000):
        with pytest.raises(Exception):
            await ei.create_policy("w1", ADMIN, "bad", bad)
    a = await ei.apply_policy("w1", ADMIN, camp.ids[0], p["policy_id"])
    assert a["state"]["retain_until"] > svc._now() + 2500 * 86400
    short = await ei.create_policy("w1", ADMIN, "short", 5)
    with pytest.raises(Exception) as x:
        await ei.apply_policy("w1", ADMIN, camp.ids[0], short["policy_id"])                      # would shorten the active retention
    assert x.value.status_code == 409
    assert [q["name"] for q in await ei.list_policies("w1")] == ["seven-years", "short"] and await ei.list_policies("w2") == []
    rep = await ei.retention_report("w1")
    assert rep["active"] == 3 and rep["retained"] == 3 and rep["open_holds"] == 0


# ------------------------------------------------------------------ overview / custody summary
async def test_overview_numbers_come_from_stored_records(svc, ei, camp):
    await ei.create_checkpoint("w1", ADMIN)
    await ei.verify_all("w1", ADMIN)
    await svc.place_hold("w1", ADMIN, "case", artifact_id=camp.ids[0])
    o = await ei.overview("w1", ADMIN)
    assert o["artifacts"]["active"] == 3 and o["artifacts"]["bytes"] > 0 and o["artifacts"]["by_kind"] == {"log": 3}
    assert o["legal_holds_active"] == 1 and o["failed_integrity"] == 3 and o["pending_verification"] == 0   # local storage: verified-but-unproven shows as failed, honestly
    assert o["checkpoints"]["count"] == 1 and o["replay"]["campaigns_with_events"] >= 1
    assert (await ei.overview("w2", ADMIN))["artifacts"]["active"] == 0
    assert (await ei.overview("w1", OUT))["artifacts"]["active"] == 0                              # campaign evidence is invisible to a non-member
    c = await ei.custody_summary("w1", ADMIN)
    assert c["chain"]["ok"] and c["by_action"]["created"] == 3 and c["by_action"]["legal_hold_placed"] == 1


# ------------------------------------------------------------------ worker
async def test_worker_pass_checkpoints_verifies_reconciles_and_builds_exports(svc, ei, camp):
    e = await ei.request_export("w1", ADMIN, campaign_id=camp.cid)
    out = await workers.run_once(svc.db, ei)
    assert out["errors"] == [] and out["workspaces"] >= 1 and out["checkpoints_created"] == 1 and out["exports_built"] == 1
    assert (await ei.get_export("w1", ADMIN, e["export_id"]))["status"] == "done"
    second = await workers.run_once(svc.db, ei, verify=False)
    assert second["checkpoints_created"] == 1                                                        # the first pass's verification wrote custody events: they get pinned now
    third = await workers.run_once(svc.db, ei, verify=False)
    assert third["checkpoints_created"] == 0 and third["errors"] == []                               # nothing changed: idempotent, no checkpoint spam
    assert (await ei.verify_checkpoints("w1"))["status"] == "VERIFIED"


async def test_worker_isolates_failures_and_dead_letters_after_repeated_errors(svc, ei, camp, monkeypatch):
    async def bad(*a, **k):
        raise RuntimeError("verify exploded")
    monkeypatch.setattr(ei, "verify_all", bad)
    workers._failures.clear()
    last = None
    for _ in range(workers.MAX_STEP_FAILURES):
        last = await workers.run_once(svc.db, ei)
    assert any("verify:w1" in x for x in last["errors"]) and "verify:w1" in last["dead_lettered"]
    assert last["checkpoints_created"] >= 0 and "checkpoint:w1" not in " ".join(last["errors"])    # the other steps still ran
    log = await ei.reconcile_log("w1")
    assert any(l["kind"] == "dead_letter" for l in log)


async def test_worker_snapshots_logs_journal_problems_and_links_graph_evidence(svc, ei, camp, monkeypatch):
    from siorf.validation.service import ValidationService
    from tests.evidence_intel.test_graph import put_path, step
    monkeypatch.setenv("EVIDENCE_SNAPSHOT_EVERY", "3")
    vs = ValidationService(svc)
    await vs.ensure_schema()
    # a path whose step was validated through the 4C flow (edge validation row + result)
    await put_path(svc.db, "w1", "an1", "p1", [step(0, "s0")])
    await svc.db.execute("INSERT INTO vm_results (result_id,workspace_id,campaign_id,asset_id,module_id,module_version,manifest_sha256,execution_environment,started_at,ended_at,status,verification_level,confidence,preconditions,cleanup_status,executed_by,correlation_id) "
                         "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", ("rw", "w1", camp.cid, "h1", "m", "1", "0" * 64, "lab", 1.0, 1.0, "VALIDATED", "verified_non_destructive", "high", "{}", "not_required", "op", "c"))
    await svc.db.execute("INSERT INTO vm_edge_validations (link_id,workspace_id,analysis_id,path_id,step_index,result_id,outcome,created_by,created_at) VALUES (?,?,?,?,?,?,?,?,?)", ("lw", "w1", "an1", "p1", 0, "rw", "validated", "t", 1.0))
    out = await workers.run_once(svc.db, ei, verify=False)
    assert out["errors"] == [] and out["graph_links_created"] == 1 and out["snapshots_created"] >= 1
    assert (await ei.path_evidence("w1", ADMIN, "p1", "an1"))["steps"][0]["state"] == "VALIDATED"
    again = await workers.run_once(svc.db, ei, verify=False)
    assert again.get("graph_links_created", 0) == 0 and again.get("snapshots_created", 0) == 0                 # idempotent
    await drop_triggers(svc.db, "cg_events")
    await svc.db.execute("DELETE FROM cg_events WHERE campaign_id=? AND seq=2", (camp.cid,))
    bad = await workers.run_once(svc.db, ei, verify=False)
    assert bad["journal_problems"] >= 1 and any(l["kind"] == "journal_inconsistent" for l in await ei.reconcile_log("w1"))


# ------------------------------------------------------------------ reconciliation against a REAL object store
@real
async def test_reconcile_repairs_retention_and_holds_in_the_safe_direction(svc, s3client, bucket, tmp_path):
    svc._store = S3Store(s3client, bucket, "COMPLIANCE")
    e = EvidenceIntelService(svc, DirAnchor(str(tmp_path / "anchor"), independent=True))
    await e.ensure_schema()
    a = await e.ingest("w1", ADMIN, "doc", "log", b"reconcile me " + uuid.uuid4().bytes, retain_days=1)
    key = (await svc.db.fetchone("SELECT storage_key FROM cg_artifact_versions WHERE artifact_id=?", (a["artifact_id"],)))["storage_key"]
    longer = svc._now() + 90 * 86400
    await svc.db.execute("UPDATE cg_artifact_state SET retain_until=? WHERE artifact_id=?", (longer, a["artifact_id"]))                    # DB says 90 days, storage 1
    await svc.db.execute("INSERT INTO cg_legal_holds (hold_id,workspace_id,artifact_id,campaign_id,reason,placed_by,placed_at) VALUES (?,?,?,?,?,?,?)", ("h1", "w1", a["artifact_id"], None, "x", "t", svc._now()))
    r = await e.reconcile("w1", ADMIN)
    assert r["retention_repaired"] == 1 and r["holds_repaired"] == 1 and r["errors"] == 0
    st = svc.store.retention_state(key)
    assert abs(st["retain_until"] - longer) < 2 and st["legal_hold"] == "ON"
    assert (await e.reconcile("w1", ADMIN))["retention_repaired"] == 0                               # idempotent
    log = await e.reconcile_log("w1")
    assert {l["kind"] for l in log} == {"retention", "legal_hold"}
    with pytest.raises(Exception):
        await svc.db.execute("DELETE FROM ei_reconcile_log")


async def test_reconcile_is_honest_on_a_backend_without_storage_retention(svc, ei, camp):
    r = await ei.reconcile("w1", ADMIN)
    assert "no storage-level retention" in r["skipped"]
