"""SCA / SAST / secrets adapters, fed rows shaped exactly like the engines' stored `results` (see sca/engine.py, sast/engine.py, secrets_scan/engine.py)."""
import pytest

from siorf.intelligence.adapters import ADAPTERS
from tests.intelligence.helpers import add_upload_scan

pytestmark = pytest.mark.asyncio
OPEN = {"assign_unscoped": True}

SCA = {"findings": [
    {"package": "Django", "ecosystem": "PyPI", "installed_version": "3.0", "vulnerability_id": "GHSA-xxxx", "aliases": ["CVE-2024-0001", "bogus"], "summary": "bad", "severity": "high",
     "cvss_score": 8.1, "cvss_vector": "CVSS:3.1/AV:N", "fixed_version": "3.2", "manifest_file": "requirements.txt", "direct": True, "references": []},
    {"package": "left-pad", "ecosystem": "npm", "installed_version": "1.0.0", "vulnerability_id": "CVE-2024-0002", "aliases": [], "severity": "weird", "cvss_score": None}]}
SAST = {"findings": [
    {"rule_id": "py.sqli", "cwe": "CWE-89", "category": "injection", "file": "app/db.py", "line": 12, "language": "python", "severity": "high", "description": "d", "snippet": "execute(q)", "confidence": "high", "engine": "builtin", "confidence_tier": "confirmed"},
    {"rule_id": "py.kw", "cwe": "", "category": "x", "file": "app/db.py", "line": 30, "severity": "low", "confidence_tier": "suppressed"}]}
SECRETS = {"findings": [{"rule_id": "aws-key", "category": "cloud", "file": "cfg.py", "line": 3, "severity": "critical", "description": "AWS key", "redacted_snippet": "AKIA****", "confidence": "high"}]}


async def run(svc, db, aid, results, **kw):
    table = ADAPTERS[aid].source_table
    await add_upload_scan(db, table, results, **kw)
    return await svc.ingest(ADAPTERS[aid], "w1", "alice", OPEN)


async def test_sca_builds_repo_package_finding_with_cvss_kept_separately(svc, db):
    b = await run(svc, db, "sca-scans", SCA)
    assert b["status"] == "completed" and b["counts"]["findings_created"] == 2
    fs = (await svc.list_findings("w1"))["items"]
    d = await svc.get_finding("w1", next(f for f in fs if "Django" in f["title"])["finding_id"])
    assert ("CVE", "CVE-2024-0001") in {(r["ref_type"], r["ref_value"]) for r in d["refs"]}          # alias CVE extracted, bogus alias dropped
    sc = await db.fetchall("SELECT score_type, score, source FROM ic_finding_scores")
    assert [(s["score_type"], s["score"]) for s in sc] == [("cvss3", 8.1)]                           # the only CVSS in the data; none invented for left-pad
    unk = next(f for f in fs if "left-pad" in f["title"])
    assert unk["severity"] == "unknown"
    rels = (await svc.list_relationships("w1", rel_type="DEPENDS_ON"))["items"]
    assert len(rels) == 2 and all(r["status"] == "observed" for r in rels)


async def test_same_upload_scanned_by_three_engines_is_one_repository(svc, db):
    await run(svc, db, "sca-scans", SCA)
    b = await run(svc, db, "sast-scans", SAST)
    assert b["counts"]["findings_created"] == 1 and b["counts"]["warnings"] == 1                      # suppressed match reported, not ingested
    await run(svc, db, "secrets-scans", SECRETS)
    assert (await svc.list_assets("w1", asset_type="repository"))["total"] == 1
    assert (await svc.list_assets("w1", asset_type="source_file"))["total"] == 2
    ev = (await svc.list_evidence("w1", evidence_type="redacted_snippet"))["items"]
    assert len(ev) == 1 and "AKIA****" in (await svc.get_evidence("w1", ev[0]["evidence_id"]))["content"]


async def test_reingest_idempotent_and_failed_scans_ignored(svc, db):
    await run(svc, db, "sast-scans", SAST)
    await add_upload_scan(db, "sast_scans", SAST, file_hash="zzz", status="failed")
    again = await svc.ingest(ADAPTERS["sast-scans"], "w1", "alice", {})
    assert again["counts"]["findings_created"] == 0 and again["counts"]["records_ok"] == 1
    assert (await svc.list_findings("w1"))["total"] == 1


async def test_bad_rows_are_reported_not_skipped(svc, db):
    await add_upload_scan(db, "sca_scans", {"findings": "nope"})
    await db.execute("INSERT INTO sca_scans (scan_id,file_path,file_hash,status,results,progress,statistics,created_at,updated_at,tenant_workspace_id) "
                     "VALUES ('s2','a.zip','','completed','{}','{}','{}',1,300,'w1')")
    b = await svc.ingest(ADAPTERS["sca-scans"], "w1", "alice", OPEN)
    assert b["status"] == "failed" and b["counts"]["records_failed"] == 2 and len(b["errors"]) == 2


@pytest.mark.parametrize("aid,results", [("sast-scans", SAST), ("sca-scans", SCA), ("secrets-scans", SECRETS)])
async def test_only_the_workspaces_own_scans_are_read(svc, db, aid, results):
    table = ADAPTERS[aid].source_table
    await add_upload_scan(db, table, results, file_hash="mine")
    await add_upload_scan(db, table, results, file_hash="theirs", tenant="w2")
    await add_upload_scan(db, table, results, file_hash="legacy", tenant=None)
    assert await ADAPTERS[aid].available_count(db, "w1") == 1
    # `assign_unscoped` claims nothing here: rows without a workspace stay unread.
    b = await svc.ingest(ADAPTERS[aid], "w1", "alice", OPEN)
    assert b["status"] == "completed" and b["counts"]["records_ok"] == 1
    assert (await svc.list_assets("w1", asset_type="repository"))["items"][0]["canonical_key"] == "sha256:mine"
    # A second workspace reads its own rows without any source assignment.
    assert (await svc.ingest(ADAPTERS[aid], "w2", "bob", {}))["counts"]["records_ok"] == 1
    assert (await svc.list_assets("w2", asset_type="repository"))["items"][0]["canonical_key"] == "sha256:theirs"
    assert await svc.source_owner(table) is None


async def test_container_cspm_mobile_adapters_with_engine_shaped_rows(svc, db):
    from tests.intelligence.helpers import add_mode_scan
    await add_mode_scan(db, "container_scans", "image", {"image_findings": [SCA["findings"][0] | {"source_layer": "sha256:l1"}]}, file_hash="img1")
    await add_mode_scan(db, "container_scans", "dockerfile", {"dockerfile_findings": [{"rule_id": "user_root", "line": 3, "severity": "medium", "description": "root", "snippet": "USER root"}]}, file_hash="df1")
    await add_mode_scan(db, "container_scans", "nginx", {"anything": 1}, file_hash="ng1")
    b = await svc.ingest(ADAPTERS["container-scans"], "w1", "alice", OPEN)
    assert b["status"] == "completed" and b["counts"]["findings_created"] == 2 and b["counts"]["warnings"] == 1      # nginx mode reported, not guessed
    assert (await svc.list_assets("w1", asset_type="container_image"))["total"] == 1
    await add_mode_scan(db, "cspm_scans", "terraform", {"findings": [{"rule_id": "s3_public", "category": "storage", "severity": "high", "description": "public", "file": "main.tf", "resource_type": "aws_s3_bucket", "resource_name": "logs", "path": "acl", "snippet": "acl=public"}]}, file_hash="tf1")
    assert (await svc.ingest(ADAPTERS["cspm-scans"], "w1", "alice", OPEN))["counts"]["findings_created"] == 1
    assert (await svc.list_assets("w1", asset_type="cloud_resource"))["total"] == 1
    await add_mode_scan(db, "mobile_scans", "android", {"package_identifier": "com.x.app", "platform": "android", "version": "1.2", "permissions": ["CAMERA"], "findings": [{"rule_id": "debuggable", "category": "config", "severity": "high", "description": "d", "location": "manifest", "evidence": {"k": "v"}}]}, file_hash="ap1", owner="u-w1", tenant="w1")
    await add_mode_scan(db, "mobile_scans", "android", {"findings": []}, file_hash="ap2", updated=300.0, owner="u-w1", tenant="w1")
    # none of these may reach w1: another workspace's uploader, an ownerless row, a w1 member's scan made in w2, a scan with no workspace
    for fh, who, tenant in (("ap3", "u-w2", "w2"), ("ap4", None, "w1"), ("ap5", "u-w1", "w2"), ("ap6", "u-w1", None)):
        await add_mode_scan(db, "mobile_scans", "android", {"package_identifier": f"com.{fh}.app", "findings": []}, file_hash=fh, owner=who, tenant=tenant)
    await db.execute("INSERT INTO workspace_members VALUES ('w2','u-w1','member',1.0)")
    await db.execute("INSERT INTO workspace_members VALUES ('w1','u-w1','member',1.0)")
    await db.execute("INSERT INTO workspace_members VALUES ('w2','u-w2','member',1.0)")
    assert await ADAPTERS["mobile-scans"].available_count(db, "w1") == 2
    m = await svc.ingest(ADAPTERS["mobile-scans"], "w1", "alice", OPEN)
    assert (await svc.list_assets("w1", asset_type="mobile_application"))["total"] == 1
    assert m["counts"]["findings_created"] == 1 and m["counts"]["records_failed"] == 1 and "package_identifier" in m["errors"][0]["error"]
    assert (await svc.list_assets("w1", asset_type="mobile_application"))["items"][0]["canonical_key"] == "android:com.x.app:1.2"


async def test_identity_adapter_is_membership_scoped_and_reads_no_credentials(svc, db):
    import time
    await db.execute("INSERT INTO users VALUES ('u1','Alice','HASH-SHOULD-NEVER-APPEAR','operator',1,'{\"api\":\"secret\"}',1.0,2.0)")
    await db.execute("INSERT INTO users VALUES ('u2','bob','h','viewer',0,NULL,1.0,2.0)")
    await db.execute("INSERT INTO users VALUES ('u3','carol','h','viewer',1,NULL,1.0,2.0)")
    await db.execute("INSERT INTO workspace_members VALUES ('w1','u1','admin',5.0)")
    await db.execute("INSERT INTO workspace_members VALUES ('w1','u2','member',6.0)")
    await db.execute("INSERT INTO workspace_members VALUES ('w2','u3','member',6.0)")
    b = await svc.ingest(ADAPTERS["platform-identities"], "w1", "alice", {})
    assert b["status"] == "completed" and b["counts"]["records_ok"] == 2
    names = {a["display_name"] for a in (await svc.list_assets("w1", asset_type="identity"))["items"]}
    assert names == {"Alice", "bob"} and (await svc.list_assets("w2", asset_type="identity"))["total"] == 0   # carol is w2's, never w1's
    blob = str(await svc.db.fetchall("SELECT * FROM ic_assets")) + str(await svc.db.fetchall("SELECT * FROM ic_asset_observations")) + str(await svc.db.fetchall("SELECT * FROM ic_source_records"))
    assert "HASH-SHOULD-NEVER-APPEAR" not in blob and "secret" not in blob
    ov = await svc.identity_overview("w1")
    assert ov["total"] == 2 and ov["inactive"] == 1 and ov["by_workspace_role"] == {"admin": 1, "member": 1}


async def test_repository_via_package_correlation_over_real_adapter_output(svc, db):
    await run(svc, db, "sca-scans", SCA)
    await svc.run_correlation("w1")
    g = (await svc.list_correlations("w1", rule_id="repository-affected-via-package"))["items"]
    assert len(g) == 2 and all(x["status"] == "suggested" for x in g)
    inferred = (await svc.list_relationships("w1", rel_type="AFFECTED_BY", status="inferred"))["items"]
    assert len(inferred) == 2                                                                         # derived edges are INFERRED until a human confirms
